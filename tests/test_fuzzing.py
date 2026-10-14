import pytest

import can_scrutiny.attacks.fuzzing as fuzzing
from can_scrutiny.attacks.fuzzing import FuzzingAttack


def create_attack(tmp_path, **kwargs):
    """Create a FuzzingAttack with test-specific configuration."""

    parameters = {
        "interface": "vcan0",
        "capture_id": "fuzzing_001",
        "attack_run_id": "fuzz_001",
        "ground_truth_directory": str(tmp_path),
    }

    parameters.update(kwargs)

    return FuzzingAttack(**parameters)


def test_generate_message_creates_valid_can_frame(tmp_path):
    attack = create_attack(
        tmp_path,
        id_min=0x123,
        id_max=0x123,
        payload_length=4,
        seed=42,
    )

    message = attack._generate_message()

    assert message.arbitration_id == 0x123
    assert message.is_extended_id is False
    assert len(message.data) == 4

    for byte in message.data:
        assert 0 <= byte <= 255


def test_same_seed_generates_same_frames(tmp_path):
    first_attack = create_attack(
        tmp_path,
        seed=42,
    )

    second_attack = create_attack(
        tmp_path,
        seed=42,
    )

    first_frames = []
    second_frames = []

    for _ in range(5):
        message = first_attack._generate_message()

        first_frames.append(
            (
                message.arbitration_id,
                bytes(message.data),
            )
        )

    for _ in range(5):
        message = second_attack._generate_message()

        second_frames.append(
            (
                message.arbitration_id,
                bytes(message.data),
            )
        )

    assert first_frames == second_frames


def test_run_sends_configured_number_of_frames(
    monkeypatch,
    tmp_path,
):
    attack = create_attack(
        tmp_path,
        frame_count=5,
        interval=0,
        seed=42,
    )

    sent_messages = []

    def fake_send_and_log(message):
        sent_messages.append(message)

    monkeypatch.setattr(
        attack,
        "_send_and_log",
        fake_send_and_log,
    )

    attack.run()

    assert len(sent_messages) == 5


def test_run_waits_between_frames(
    monkeypatch,
    tmp_path,
):
    attack = create_attack(
        tmp_path,
        frame_count=3,
        interval=0.25,
        seed=42,
    )

    sent_messages = []
    sleep_calls = []

    monkeypatch.setattr(
        attack,
        "_send_and_log",
        lambda message: sent_messages.append(message),
    )

    monkeypatch.setattr(
        fuzzing.time,
        "sleep",
        lambda seconds: sleep_calls.append(seconds),
    )

    attack.run()

    assert len(sent_messages) == 3

    assert sleep_calls == [
        0.25,
        0.25,
    ]


@pytest.mark.parametrize(
    "parameters",
    [
        {"frame_count": 0},
        {"interval": -0.01},
        {"id_min": -1},
        {"id_max": 0x800},
        {"id_min": 0x200, "id_max": 0x100},
        {"payload_length": 9},
    ],
)
def test_invalid_configuration_is_rejected(
    tmp_path,
    parameters,
):
    with pytest.raises(ValueError):
        create_attack(
            tmp_path,
            **parameters,
        )