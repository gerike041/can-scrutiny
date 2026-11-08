from __future__ import annotations

import queue
import threading
import time
from collections.abc import Callable
from typing import Any

import can

from can_scrutiny.detection.live_detector import (
    LiveDetectionResult,
    LiveDetector,
)

ReceivedFrame = tuple[
    can.Message,
    float,
]


class SocketCANLiveRunner:
    """
    Receive CAN frames continuously on a dedicated receiver
    thread and process them in ML batches.

    Each CAN frame receives its monotonic timestamp immediately
    after reception. Therefore ML inference time does not affect
    temporal CAN features.
    """

    def __init__(
        self,
        *,
        detector: LiveDetector,
        interface: str = "vcan0",
        receive_timeout: float = 1.0,
        batch_size: int = 256,
        bus_factory: Callable[..., Any] | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if not interface:
            raise ValueError("interface must not be empty.")

        if receive_timeout <= 0.0:
            raise ValueError("receive_timeout must be greater than 0.")

        if batch_size <= 0:
            raise ValueError("batch_size must be greater than 0.")

        self._detector = detector
        self._interface = interface

        self._receive_timeout = float(receive_timeout)

        self._batch_size = int(batch_size)

        self._bus_factory = bus_factory if bus_factory is not None else can.Bus

        self._clock = clock if clock is not None else time.monotonic

    @property
    def interface(
        self,
    ) -> str:
        return self._interface

    def run(
        self,
        *,
        on_result: (
            Callable[
                [LiveDetectionResult],
                None,
            ]
            | None
        ) = None,
        max_messages: int | None = None,
    ) -> int:
        """
        Run live CAN detection.

        CAN reception and timestamping run on a dedicated
        producer thread. Feature extraction and ML prediction
        run on the calling thread.
        """

        if max_messages is not None and max_messages <= 0:
            raise ValueError("max_messages must be greater than 0.")

        try:
            bus = self._bus_factory(
                channel=self._interface,
                interface="socketcan",
            )

        except Exception as error:
            raise RuntimeError(
                "Could not open SocketCAN interface " f"'{self._interface}'."
            ) from error

        frame_queue: queue.Queue[ReceivedFrame] = queue.Queue()

        stop_event = threading.Event()

        receiver_errors: list[Exception] = []

        received_count = 0

        def receive_frames() -> None:
            nonlocal received_count

            try:
                while not stop_event.is_set():
                    message = bus.recv(timeout=(self._receive_timeout))

                    if message is None:
                        continue

                    timestamp = float(self._clock())

                    frame_queue.put(
                        (
                            message,
                            timestamp,
                        )
                    )

                    received_count += 1

                    if max_messages is not None and received_count >= max_messages:
                        break

            except Exception as error:
                if not stop_event.is_set():
                    receiver_errors.append(error)

                    stop_event.set()

        receiver_thread = threading.Thread(
            target=receive_frames,
            name="can-scrutiny-receiver",
            daemon=True,
        )

        receiver_thread.start()

        processed_count = 0

        try:
            while True:
                if max_messages is not None and processed_count >= max_messages:
                    break

                try:
                    first_frame = frame_queue.get(timeout=(self._receive_timeout))

                except queue.Empty:
                    if receiver_errors:
                        raise RuntimeError(
                            "SocketCAN receiver failed "
                            f"on interface "
                            f"'{self._interface}'."
                        ) from receiver_errors[0]

                    if not receiver_thread.is_alive() and frame_queue.empty():
                        break

                    continue

                remaining_limit = (
                    None if max_messages is None else (max_messages - processed_count)
                )

                batch_limit = (
                    self._batch_size
                    if remaining_limit is None
                    else min(
                        self._batch_size,
                        remaining_limit,
                    )
                )

                batch: list[ReceivedFrame] = [first_frame]

                while len(batch) < batch_limit:
                    try:
                        batch.append(frame_queue.get_nowait())

                    except queue.Empty:
                        break

                results = tuple(self._detector.process_batch(batch))

                if len(results) != len(batch):
                    raise RuntimeError(
                        "LiveDetector returned an " "unexpected number of results."
                    )

                processed_count += len(results)

                if on_result is not None:
                    for result in results:
                        on_result(result)

                if receiver_errors:
                    raise RuntimeError(
                        "SocketCAN receiver failed "
                        f"on interface "
                        f"'{self._interface}'."
                    ) from receiver_errors[0]

        finally:
            stop_event.set()

            receiver_thread.join(timeout=(self._receive_timeout + 0.1))

            bus.shutdown()

        return processed_count
