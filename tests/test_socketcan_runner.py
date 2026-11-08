from types import SimpleNamespace
import threading

import can
import pytest

from can_scrutiny.detection.socketcan_runner import (
    SocketCANLiveRunner,
)


def make_message(
    arbitration_id: int = 0x244,
) -> can.Message:
    return can.Message(
        arbitration_id=arbitration_id,
        is_extended_id=False,
        data=[
            0x10,
            0x20,
            0x30,
            0x40,
            0x50,
            0x60,
            0x70,
            0x80,
        ],
    )


def make_result(
    label: str = "normal",
):
    return SimpleNamespace(
        timestamp=1.0,
        arbitration_id=0x244,
        is_extended_id=False,
        dlc=8,
        label_id=0,
        label=label,
        is_attack=False,
        attack_probability=0.10,
    )


def test_runner_processes_can_messages():
    messages = [
        make_message(0x244),
        make_message(0x188),
    ]

    class FakeBus:
        def __init__(self):
            self.shutdown_called = False

        def recv(
            self,
            timeout,
        ):
            return messages.pop(0)

        def shutdown(self):
            self.shutdown_called = True

    bus = FakeBus()

    received_frames = []

    class FakeDetector:
        def process_batch(
            self,
            frames,
        ):
            received_frames.extend(frames)

            return tuple(make_result() for _ in frames)

    runner = SocketCANLiveRunner(
        detector=FakeDetector(),
        bus_factory=lambda **kwargs: bus,
    )

    processed = runner.run(max_messages=2)

    assert processed == 2

    assert len(received_frames) == 2

    assert received_frames[0][0].arbitration_id == 0x244

    assert received_frames[1][0].arbitration_id == 0x188

    assert bus.shutdown_called is True


def test_runner_calls_result_callback():
    message = make_message()

    class FakeBus:
        def recv(
            self,
            timeout,
        ):
            return message

        def shutdown(self):
            pass

    expected_result = make_result(label="spoofing")

    class FakeDetector:
        def process_batch(
            self,
            frames,
        ):
            return (expected_result,)

    results = []

    runner = SocketCANLiveRunner(
        detector=FakeDetector(),
        bus_factory=lambda **kwargs: FakeBus(),
    )

    processed = runner.run(
        max_messages=1,
        on_result=results.append,
    )

    assert processed == 1

    assert results == [expected_result]


def test_runner_ignores_receive_timeouts():
    responses = [
        None,
        None,
        make_message(),
    ]

    class FakeBus:
        def recv(
            self,
            timeout,
        ):
            if responses:
                return responses.pop(0)

            return None

        def shutdown(self):
            pass

    calls = []

    class FakeDetector:
        def process_batch(
            self,
            frames,
        ):
            calls.extend(frames)

            return tuple(make_result() for _ in frames)

    runner = SocketCANLiveRunner(
        detector=FakeDetector(),
        bus_factory=lambda **kwargs: FakeBus(),
    )

    processed = runner.run(max_messages=1)

    assert processed == 1

    assert len(calls) == 1


def test_runner_opens_requested_socketcan_interface():
    received_parameters = {}

    message = make_message()

    class FakeBus:
        def recv(
            self,
            timeout,
        ):
            return message

        def shutdown(self):
            pass

    def fake_bus_factory(
        **kwargs,
    ):
        received_parameters.update(kwargs)

        return FakeBus()

    class FakeDetector:
        def process_batch(
            self,
            frames,
        ):
            return tuple(make_result() for _ in frames)

    runner = SocketCANLiveRunner(
        detector=FakeDetector(),
        interface="vcan7",
        bus_factory=fake_bus_factory,
    )

    runner.run(max_messages=1)

    assert received_parameters == {
        "channel": "vcan7",
        "interface": "socketcan",
    }


def test_runner_rejects_invalid_max_messages():
    runner = SocketCANLiveRunner(
        detector=object(),
        bus_factory=lambda **kwargs: object(),
    )

    with pytest.raises(ValueError):
        runner.run(max_messages=0)


def test_runner_reports_bus_open_error():
    def failing_bus_factory(
        **kwargs,
    ):
        raise OSError("No such device")

    runner = SocketCANLiveRunner(
        detector=object(),
        interface="vcan99",
        bus_factory=failing_bus_factory,
    )

    with pytest.raises(RuntimeError) as error:
        runner.run(max_messages=1)

    assert "vcan99" in str(error.value)


def test_runner_uses_monotonic_receive_timestamp():
    message = can.Message(
        timestamp=999999.0,
        arbitration_id=0x244,
        is_extended_id=False,
        data=[0] * 8,
    )

    received = {}

    class FakeBus:
        def __init__(self):
            self.sent = False

        def recv(
            self,
            timeout,
        ):
            if self.sent:
                return None

            self.sent = True

            return message

        def shutdown(self):
            pass

    class FakeDetector:
        def process_batch(
            self,
            frames,
        ):
            received["timestamp"] = frames[0][1]

            return (make_result(),)

    runner = SocketCANLiveRunner(
        detector=FakeDetector(),
        bus_factory=lambda **kwargs: FakeBus(),
        clock=lambda: 123.456,
    )

    runner.run(max_messages=1)

    assert received["timestamp"] == pytest.approx(123.456)


def test_runner_timestamps_frames_at_reception():
    messages = [
        can.Message(
            arbitration_id=0x244,
            data=[0] * 8,
            is_extended_id=False,
        ),
        can.Message(
            arbitration_id=0x188,
            data=[0] * 8,
            is_extended_id=False,
        ),
    ]

    timestamps = iter(
        [
            10.000,
            10.001,
        ]
    )

    received_frames = []

    class FakeBus:
        def recv(
            self,
            timeout,
        ):
            if messages:
                return messages.pop(0)

            return None

        def shutdown(self):
            pass

    class FakeDetector:
        def process_batch(
            self,
            frames,
        ):
            received_frames.extend(frames)

            return tuple(make_result() for _ in frames)

    runner = SocketCANLiveRunner(
        detector=FakeDetector(),
        bus_factory=lambda **kwargs: FakeBus(),
        clock=lambda: next(timestamps),
    )

    processed = runner.run(max_messages=2)

    assert processed == 2

    assert received_frames[0][1] == (pytest.approx(10.000))

    assert received_frames[1][1] == (pytest.approx(10.001))


def test_receiver_continues_while_detector_processes():
    messages = [
        make_message(0x100),
        make_message(0x101),
        make_message(0x102),
    ]

    all_frames_received = threading.Event()

    received_by_bus = []

    class FakeBus:
        def recv(
            self,
            timeout,
        ):
            if messages:
                message = messages.pop(0)

                received_by_bus.append(message)

                if len(received_by_bus) == 3:
                    all_frames_received.set()

                return message

            return None

        def shutdown(
            self,
        ):
            pass

    detector_batches = []

    class FakeDetector:
        def process_batch(
            self,
            frames,
        ):
            assert all_frames_received.wait(timeout=1.0)

            detector_batches.append(tuple(frames))

            return tuple(make_result() for _ in frames)

    clock_values = iter(
        [
            10.000,
            10.001,
            10.002,
        ]
    )

    runner = SocketCANLiveRunner(
        detector=FakeDetector(),
        bus_factory=(lambda **kwargs: FakeBus()),
        clock=lambda: next(clock_values),
    )

    processed = runner.run(max_messages=3)

    assert processed == 3

    assert len(received_by_bus) == 3

    received_timestamps = [
        timestamp
        for batch in detector_batches
        for (
            _,
            timestamp,
        ) in batch
    ]

    assert received_timestamps == (
        pytest.approx(
            [
                10.000,
                10.001,
                10.002,
            ]
        )
    )


def test_receiver_error_is_propagated():
    class FakeBus:
        def recv(
            self,
            timeout,
        ):
            raise OSError("SocketCAN failed")

        def shutdown(
            self,
        ):
            pass

    class FakeDetector:
        def process_batch(
            self,
            frames,
        ):
            raise AssertionError("Detector should not run.")

    runner = SocketCANLiveRunner(
        detector=FakeDetector(),
        bus_factory=(lambda **kwargs: FakeBus()),
        receive_timeout=0.01,
    )

    with pytest.raises(
        RuntimeError,
        match="SocketCAN receiver failed",
    ):
        runner.run(max_messages=1)
