import pytest

import can_scrutiny.attacks.spoofing as spoofing
from can_scrutiny.attacks.spoofing import SpoofingAttack


def create_attack(tmp_path, **kwargs):
    """Create a SpoofingAttack with test-specific configuration."""

    parameters = {
        "interface": "vcan0",
        "capture_id": "spoofing_001",
        "attack_run_id": "spoof_001",
        "arbitration_id": 0x244,
        "payload": bytes.fromhex("1122334455667788"),
        "ground_truth_directory": str(tmp_path),
    }

    parameters.update(kwargs)

    return SpoofingAttack(**parameters)


def test_create_message_creates_expected_standard_can_frame(tmp_path):
    attack = create_attack(
        tmp_path,
        arbitration_id=0x244,
        payload=bytes.fromhex("AABBCCDD"),
    )

    message = attack._create_message()

    assert message.arbitration_id == 0x244
    assert message.is_extended_id is False
    assert bytes(message.data) == bytes.fromhex("AABBCCDD")
    assert message.dlc == 4


def test_create_message_supports_extended_can_id(tmp_path):
    attack = create_attack(
        tmp_path,
        arbitration_id=0x123456,
        is_extended_id=True,
    )

    message = attack._create_message()

    assert message.arbitration_id == 0x123456
    assert message.is_extended_id is True


def test_run_sends_configured_number_of_frames(
    monkeypatch,
    tmp_path,
):
    attack = create_attack(
        tmp_path,
        frame_count=5,
        interval=0,
    )

    sent_messages = []

    monkeypatch.setattr(
        attack,
        "_send_and_log",
        lambda message: sent_messages.append(message),
    )

    attack.run()

    assert len(sent_messages) == 5

    for message in sent_messages:
        assert message.arbitration_id == 0x244
        assert bytes(message.data) == bytes.fromhex(
            "1122334455667788"
        )


def test_run_waits_between_frames(
    monkeypatch,
    tmp_path,
):
    attack = create_attack(
        tmp_path,
        frame_count=3,
        interval=0.25,
    )

    sent_messages = []
    sleep_calls = []

    monkeypatch.setattr(
        attack,
        "_send_and_log",
        lambda message: sent_messages.append(message),
    )

    monkeypatch.setattr(
        spoofing.time,
        "sleep",
        lambda seconds: sleep_calls.append(seconds),
    )

    attack.run()

    assert len(sent_messages) == 3

    assert sleep_calls == [
        0.25,
        0.25,
    ]


def test_bytearray_payload_is_converted_to_bytes(tmp_path):
    attack = create_attack(
        tmp_path,
        payload=bytearray(
            [
                0x11,
                0x22,
                0x33,
            ]
        ),
    )

    assert isinstance(
        attack.payload,
        bytes,
    )

    assert attack.payload == bytes.fromhex(
        "112233"
    )


@pytest.mark.parametrize(
    "parameters",
    [
        {"frame_count": 0},
        {"frame_count": -1},
        {"interval": -0.01},
        {"arbitration_id": -1},
        {"arbitration_id": 0x800},
        {"payload": bytes(range(9))},
    ],
)
def test_invalid_standard_configuration_is_rejected(
    tmp_path,
    parameters,
):
    with pytest.raises(ValueError):
        create_attack(
            tmp_path,
            **parameters,
        )


def test_invalid_extended_can_id_is_rejected(tmp_path):
    with pytest.raises(ValueError):
        create_attack(
            tmp_path,
            arbitration_id=0x20000000,
            is_extended_id=True,
        )


def test_non_byte_payload_is_rejected(tmp_path):
    with pytest.raises(TypeError) as error:
        create_attack(
            tmp_path,
            payload="112233",
        )

    assert "payload must be bytes or bytearray" in str(
        error.value
    )