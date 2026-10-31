import csv
import queue
import socket
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import can

from can_scrutiny.acquisition.vcan import (
    interface_exists,
    interface_is_up,
)


@dataclass(frozen=True)
class QueuedCANFrame:
    """
    CAN frame waiting to be written to the raw capture.
    """

    message: can.Message
    monotonic_timestamp: float


@dataclass(frozen=True)
class CollectorStatistics:
    """
    Runtime statistics of one CAN capture.
    """

    received_frames: int
    written_frames: int
    maximum_queue_depth: int


class CANCollector:
    """
    Collect CAN traffic from a SocketCAN interface.

    CAN reception and CSV writing run on separate threads.

    The receiver thread reads CAN frames as quickly as
    possible and places them into a thread-safe queue.

    The writer thread consumes frames from the queue and
    writes them to the raw CSV file.

    This separation reduces the risk that CSV file I/O
    causes SocketCAN receive-buffer overflow.
    """

    FIELDNAMES = (
        "timestamp",
        "relative_time",
        "arbitration_id",
        "is_extended_id",
        "dlc",
        "data",
        "channel",
        "capture_id",
        "scenario",
    )

    RECEIVE_TIMEOUT = 0.05

    WRITER_TIMEOUT = 0.05

    SOCKET_RECEIVE_BUFFER_SIZE = 4 * 1024 * 1024

    def __init__(
        self,
        interface: str,
        capture_id: str,
        scenario: str,
        output_directory: str | Path = "data/raw",
    ) -> None:
        if not interface:
            raise ValueError("CAN interface must not be empty.")

        if not capture_id:
            raise ValueError("Capture ID must not be empty.")

        if not scenario:
            raise ValueError("Scenario must not be empty.")

        self.interface = interface
        self.capture_id = capture_id
        self.scenario = scenario

        self.output_directory = Path(output_directory)

        self.output_file = self.output_directory / f"{self.capture_id}.csv"

        self.first_timestamp: float | None = None

        self.first_monotonic_time: float | None = None

        self._frame_queue: queue.Queue[QueuedCANFrame] = queue.Queue()

        self._stop_event = threading.Event()

        self._receiver_error: BaseException | None = None

        self._writer_error: BaseException | None = None

        self._received_frames = 0
        self._written_frames = 0

        self._maximum_queue_depth = 0

    @property
    def statistics(
        self,
    ) -> CollectorStatistics:
        """
        Return runtime statistics of the current or
        most recent capture.
        """

        return CollectorStatistics(
            received_frames=(self._received_frames),
            written_frames=(self._written_frames),
            maximum_queue_depth=(self._maximum_queue_depth),
        )

    def start(self) -> Path:
        """
        Start collecting CAN traffic until interrupted.

        Returns the path of the raw capture file.
        """

        self._validate_interface()

        self.output_directory.mkdir(
            parents=True,
            exist_ok=True,
        )

        if self.output_file.exists():
            raise RuntimeError("Raw capture already exists: " f"{self.output_file}")

        self._reset_runtime_state()

        try:
            bus = can.interface.Bus(
                interface="socketcan",
                channel=self.interface,
            )

        except Exception as error:
            raise RuntimeError(
                "Unable to open CAN interface " f"'{self.interface}': " f"{error}"
            ) from error

        self._configure_socket_receive_buffer(bus)

        receiver_thread = threading.Thread(
            target=self._receive_loop,
            args=(bus,),
            name=(f"can-receiver-" f"{self.capture_id}"),
            daemon=False,
        )

        writer_thread: threading.Thread | None = None

        try:
            with self.output_file.open(
                "w",
                encoding="utf-8",
                newline="",
            ) as output:
                writer = csv.writer(output)

                writer.writerow(self.FIELDNAMES)

                writer_thread = threading.Thread(
                    target=self._write_loop,
                    args=(
                        writer,
                        receiver_thread,
                    ),
                    name=(f"can-writer-" f"{self.capture_id}"),
                    daemon=False,
                )

                receiver_thread.start()

                writer_thread.start()

                try:
                    while receiver_thread.is_alive() and writer_thread.is_alive():
                        time.sleep(0.05)

                except KeyboardInterrupt:
                    print("Capture stopped.")

                finally:
                    # Stop the receiver first.
                    #
                    # After this point no new CAN frames
                    # should be added to the queue.
                    self._stop_event.set()

                    receiver_thread.join()

                    # The writer continues until the
                    # receiver has stopped and the queue
                    # has been completely drained.
                    writer_thread.join()

                    output.flush()

        except Exception:
            self._stop_event.set()

            if receiver_thread.is_alive():
                receiver_thread.join()

            if writer_thread is not None and writer_thread.is_alive():
                writer_thread.join()

            raise

        finally:
            try:
                bus.shutdown()

            except Exception:
                pass

        if self._receiver_error is not None:
            raise RuntimeError(
                "CAN receiver failed: " f"{self._receiver_error}"
            ) from self._receiver_error

        if self._writer_error is not None:
            raise RuntimeError(
                "CAN writer failed: " f"{self._writer_error}"
            ) from self._writer_error

        if self._received_frames != self._written_frames:
            raise RuntimeError(
                "Collector frame-count mismatch: "
                f"received="
                f"{self._received_frames}, "
                f"written="
                f"{self._written_frames}."
            )

        print(
            "Collector statistics: "
            f"received="
            f"{self._received_frames}, "
            f"written="
            f"{self._written_frames}, "
            f"max_queue="
            f"{self._maximum_queue_depth}"
        )

        return self.output_file

    def _receive_loop(
        self,
        bus: can.BusABC,
    ) -> None:
        """
        Receive CAN frames as quickly as possible.

        CSV formatting and disk I/O are intentionally
        excluded from this thread.
        """

        try:
            while not (self._stop_event.is_set()):
                message = bus.recv(timeout=(self.RECEIVE_TIMEOUT))

                if message is None:
                    continue

                current_monotonic_time = time.monotonic()

                if self.first_timestamp is None:
                    self.first_timestamp = message.timestamp

                if self.first_monotonic_time is None:
                    self.first_monotonic_time = current_monotonic_time

                queued_frame = QueuedCANFrame(
                    message=message,
                    monotonic_timestamp=(current_monotonic_time),
                )

                self._frame_queue.put(queued_frame)

                self._received_frames += 1

                queue_depth = self._frame_queue.qsize()

                if queue_depth > self._maximum_queue_depth:
                    self._maximum_queue_depth = queue_depth

        except BaseException as error:
            self._receiver_error = error

            self._stop_event.set()

    def _write_loop(
        self,
        writer: Any,
        receiver_thread: threading.Thread,
    ) -> None:
        """
        Write queued CAN frames until the receiver has
        stopped and every queued frame has been written.
        """

        try:
            while receiver_thread.is_alive() or not self._frame_queue.empty():
                try:
                    queued_frame = self._frame_queue.get(timeout=(self.WRITER_TIMEOUT))

                except queue.Empty:
                    continue

                try:
                    self._write_frame(
                        writer,
                        queued_frame,
                    )

                finally:
                    self._frame_queue.task_done()

        except BaseException as error:
            self._writer_error = error

            self._stop_event.set()

    def _write_frame(
        self,
        writer: Any,
        frame: QueuedCANFrame | can.Message,
    ) -> None:
        """
        Write one CAN frame to the raw CSV file.

        During normal threaded collection this method
        receives a QueuedCANFrame.

        Direct can.Message input is also supported for
        backwards compatibility and unit testing.
        """

        if isinstance(
            frame,
            QueuedCANFrame,
        ):
            message = frame.message

            monotonic_timestamp = frame.monotonic_timestamp

        else:
            message = frame

            monotonic_timestamp = time.monotonic()

        if self.first_timestamp is None:
            self.first_timestamp = message.timestamp

        if self.first_monotonic_time is None:
            self.first_monotonic_time = monotonic_timestamp

        relative_time = monotonic_timestamp - self.first_monotonic_time

        writer.writerow(
            [
                f"{message.timestamp:.6f}",
                f"{relative_time:.6f}",
                message.arbitration_id,
                str(message.is_extended_id).lower(),
                message.dlc,
                bytes(message.data).hex().upper(),
                (message.channel or self.interface),
                self.capture_id,
                self.scenario,
            ]
        )

        self._written_frames += 1

    def _drain_queue(
        self,
        writer: Any,
    ) -> None:
        """
        Explicitly drain all remaining queued frames.

        Normal shutdown does not require this method
        because the writer thread already drains the queue.
        It is retained as a utility for testing and future
        recovery paths.
        """

        while True:
            try:
                queued_frame = self._frame_queue.get_nowait()

            except queue.Empty:
                break

            try:
                self._write_frame(
                    writer,
                    queued_frame,
                )

            finally:
                self._frame_queue.task_done()

    def _configure_socket_receive_buffer(
        self,
        bus: can.BusABC,
    ) -> None:
        """
        Increase the SocketCAN receive buffer.

        A larger kernel receive buffer reduces the chance
        of CAN frames being dropped before the receiver
        thread can read them.
        """

        raw_socket = getattr(
            bus,
            "socket",
            None,
        )

        if raw_socket is None:
            raise RuntimeError(
                "SocketCAN bus does not expose " "its underlying socket."
            )

        try:
            raw_socket.setsockopt(
                socket.SOL_SOCKET,
                socket.SO_RCVBUF,
                self.SOCKET_RECEIVE_BUFFER_SIZE,
            )

            actual_size = raw_socket.getsockopt(
                socket.SOL_SOCKET,
                socket.SO_RCVBUF,
            )

        except OSError as error:
            raise RuntimeError(
                "Unable to configure SocketCAN " "receive buffer: " f"{error}"
            ) from error

        print("SocketCAN receive buffer: " f"{actual_size} bytes")

    def _reset_runtime_state(
        self,
    ) -> None:
        """
        Reset per-capture runtime state.
        """

        self.first_timestamp = None
        self.first_monotonic_time = None

        self._frame_queue = queue.Queue()

        self._stop_event.clear()

        self._receiver_error = None
        self._writer_error = None

        self._received_frames = 0
        self._written_frames = 0

        self._maximum_queue_depth = 0

    def _validate_interface(
        self,
    ) -> None:
        """
        Verify that the selected CAN interface exists
        and is operational.
        """

        if not interface_exists(self.interface):
            raise RuntimeError("CAN interface " f"'{self.interface}' " "was not found.")

        if not interface_is_up(self.interface):
            raise RuntimeError("CAN interface " f"'{self.interface}' " "is not up.")
