import csv
import queue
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
    """CAN frame waiting to be written to the raw capture."""

    message: can.Message
    monotonic_timestamp: float


@dataclass(frozen=True)
class CollectorStatistics:
    """Runtime statistics of one CAN capture."""

    received_frames: int
    written_frames: int
    maximum_queue_depth: int


class CANCollector:
    """
    Collect CAN traffic from a SocketCAN interface.

    CAN reception and CSV writing are separated so that
    file I/O does not directly block CAN frame reception.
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

        self._received_frames = 0
        self._written_frames = 0
        self._maximum_queue_depth = 0

    @property
    def statistics(
        self,
    ) -> CollectorStatistics:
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
                "Unable to open CAN interface " f"'{self.interface}': {error}"
            ) from error

        receiver_thread = threading.Thread(
            target=self._receive_loop,
            args=(bus,),
            name=(f"can-receiver-" f"{self.capture_id}"),
            daemon=False,
        )

        try:
            with self.output_file.open(
                "w",
                encoding="utf-8",
                newline="",
            ) as output:
                writer = csv.writer(output)

                writer.writerow(self.FIELDNAMES)

                receiver_thread.start()

                try:
                    self._write_loop(
                        writer,
                        receiver_thread,
                    )

                except KeyboardInterrupt:
                    print("Capture stopped.")

                finally:
                    self._stop_event.set()

                    receiver_thread.join()

                    self._drain_queue(writer)

                    output.flush()

        except Exception:
            self._stop_event.set()

            if receiver_thread.is_alive():
                receiver_thread.join()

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

        No CSV formatting or file I/O is performed here.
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

                self._frame_queue.put(
                    QueuedCANFrame(
                        message=message,
                        monotonic_timestamp=(current_monotonic_time),
                    )
                )

                self._received_frames += 1

                queue_depth = self._frame_queue.qsize()

                if queue_depth > self._maximum_queue_depth:
                    self._maximum_queue_depth = queue_depth

        except BaseException as error:
            self._receiver_error = error
            self._stop_event.set()

    def _write_loop(
        self,
        writer: csv.DictWriter,
        receiver_thread: threading.Thread,
    ) -> None:
        """
        Write queued CAN frames while the receiver is active.
        """

        while receiver_thread.is_alive() or not self._frame_queue.empty():
            if self._receiver_error is not None:
                break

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

    def _drain_queue(
        self,
        writer: csv.DictWriter,
    ) -> None:
        """
        Write every CAN frame remaining after receiver shutdown.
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

    def _write_frame(
        self,
        writer: Any,
        frame: QueuedCANFrame | can.Message,
    ) -> None:
        """
        Write one CAN frame to the raw CSV file.

        During normal threaded collection the method receives
        a QueuedCANFrame. Direct can.Message input is also
        supported for backwards compatibility and unit tests.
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

    def _reset_runtime_state(
        self,
    ) -> None:
        self.first_timestamp = None
        self.first_monotonic_time = None

        self._frame_queue = queue.Queue()

        self._stop_event.clear()

        self._receiver_error = None

        self._received_frames = 0
        self._written_frames = 0
        self._maximum_queue_depth = 0

    def _validate_interface(
        self,
    ) -> None:
        if not interface_exists(self.interface):
            raise RuntimeError(
                f"CAN interface " f"'{self.interface}' " "was not found."
            )

        if not interface_is_up(self.interface):
            raise RuntimeError(f"CAN interface " f"'{self.interface}' " "is not up.")
