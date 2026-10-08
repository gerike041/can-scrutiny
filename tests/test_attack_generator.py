import can
import pytest

import can_scrutiny.attacks.base as base


class DummyAttack(base.AttackGenerator):
    """Minimal concrete AttackGenerator implementation for testing."""

    def run(self) -> None:
        pass


def create_attack(tmp_path):
    """Create a TestAttack instance with test-specific configuration."""

    return DummyAttack(
        interface="vcan0",
        capture_id="capture_001",
        attack_run_id="attack_001",
        attack_type="fuzzing",
        ground_truth_directory=str(tmp_path),
    )


def test_validate_interface_rejects_missing_interface(
    monkeypatch,
    tmp_path,
):
    attack = create_attack(tmp_path)

    def fake_if_nametoindex(interface):
        raise OSError("Interface not found")

    monkeypatch.setattr(
        base.socket,
        "if_nametoindex",
        fake_if_nametoindex,
    )

    with pytest.raises(RuntimeError) as error:
        attack._validate_interface()

    assert "does not exist" in str(error.value)


def test_start_opens_can_bus_and_ground_truth_logger(
    monkeypatch,
    tmp_path,
):
    attack = create_attack(tmp_path)

    fake_bus = object()

    monkeypatch.setattr(
        attack,
        "_validate_interface",
        lambda: None,
    )

    monkeypatch.setattr(
        base.can,
        "Bus",
        lambda **kwargs: fake_bus,
    )

    logger_started = {
        "value": False,
    }

    def fake_logger_start():
        logger_started["value"] = True

    monkeypatch.setattr(
        attack.ground_truth_logger,
        "start",
        fake_logger_start,
    )

    attack.start()

    assert attack.bus is fake_bus
    assert logger_started["value"] is True


def test_send_and_log_sends_frame_and_logs_it(
    monkeypatch,
    tmp_path,
):
    attack = create_attack(tmp_path)

    sent_messages = []
    logged_frames = []

    class FakeBus:
        def send(self, message):
            sent_messages.append(message)

    attack.bus = FakeBus()

    message = can.Message(
        arbitration_id=0x123,
        is_extended_id=False,
        data=[0x11, 0x22, 0x33],
    )

    monkeypatch.setattr(
        base.time,
        "time",
        lambda: 100.5,
    )

    def fake_log_frame(message, timestamp):
        logged_frames.append(
            (message, timestamp)
        )

    monkeypatch.setattr(
        attack.ground_truth_logger,
        "log_frame",
        fake_log_frame,
    )

    timestamp = attack._send_and_log(message)

    assert sent_messages == [message]

    assert logged_frames == [
        (message, 100.5)
    ]

    assert timestamp == 100.5


def test_send_and_log_rejects_when_not_started(tmp_path):
    attack = create_attack(tmp_path)

    message = can.Message(
        arbitration_id=0x123,
        is_extended_id=False,
        data=[0x11],
    )

    with pytest.raises(RuntimeError) as error:
        attack._send_and_log(message)

    assert "has not been started" in str(error.value)


def test_send_failure_is_not_logged(
    monkeypatch,
    tmp_path,
):
    attack = create_attack(tmp_path)

    class FakeBus:
        def send(self, message):
            raise can.CanError("Transmission failed")

    attack.bus = FakeBus()

    message = can.Message(
        arbitration_id=0x123,
        is_extended_id=False,
        data=[0x11],
    )

    log_called = {
        "value": False,
    }

    def fake_log_frame(message, timestamp):
        log_called["value"] = True

    monkeypatch.setattr(
        attack.ground_truth_logger,
        "log_frame",
        fake_log_frame,
    )

    with pytest.raises(RuntimeError) as error:
        attack._send_and_log(message)

    assert "transmission failed" in str(error.value).lower()
    assert log_called["value"] is False


def test_stop_closes_logger_and_can_bus(
    monkeypatch,
    tmp_path,
):
    attack = create_attack(tmp_path)

    state = {
        "logger_closed": False,
        "bus_shutdown": False,
    }

    class FakeBus:
        def shutdown(self):
            state["bus_shutdown"] = True

    attack.bus = FakeBus()

    def fake_close():
        state["logger_closed"] = True

    monkeypatch.setattr(
        attack.ground_truth_logger,
        "close",
        fake_close,
    )

    attack.stop()

    assert state["logger_closed"] is True
    assert state["bus_shutdown"] is True
    assert attack.bus is None


def test_execute_runs_complete_lifecycle(
    monkeypatch,
    tmp_path,
):
    attack = create_attack(tmp_path)

    events = []

    monkeypatch.setattr(
        attack,
        "start",
        lambda: events.append("start"),
    )

    monkeypatch.setattr(
        attack,
        "run",
        lambda: events.append("run"),
    )

    monkeypatch.setattr(
        attack,
        "stop",
        lambda: events.append("stop"),
    )

    attack.execute()

    assert events == [
        "start",
        "run",
        "stop",
    ]


def test_execute_stops_even_if_attack_fails(
    monkeypatch,
    tmp_path,
):
    attack = create_attack(tmp_path)

    events = []

    monkeypatch.setattr(
        attack,
        "start",
        lambda: events.append("start"),
    )

    def failing_run():
        events.append("run")
        raise RuntimeError("Attack failed")

    monkeypatch.setattr(
        attack,
        "run",
        failing_run,
    )

    monkeypatch.setattr(
        attack,
        "stop",
        lambda: events.append("stop"),
    )

    with pytest.raises(RuntimeError):
        attack.execute()

    assert events == [
        "start",
        "run",
        "stop",
    ]