import csv

import pytest

import can_scrutiny.attacks.replay as replay
from can_scrutiny.attacks.replay import ReplayAttack


def create_source_file(tmp_path, rows):
    """Create a valid CANCollector-style CSV file."""

    source_file = tmp_path / "source.csv"

    with source_file.open(
        "w",
        newline="",
    ) as csv_file:
        writer = csv.writer(csv_file)

        writer.writerow(
            [
                "timestamp",
                "relative_time",
                "arbitration_id",
                "is_extended_id",
                "dlc",
                "data",
                "channel",
                "capture_id",
                "scenario",
            ]
        )

        writer.writerows(rows)

    return source_file


def create_attack(
    tmp_path,
    source_file,
    **kwargs,
):
    """Create a ReplayAttack with test-specific configuration."""

    parameters = {
        "interface": "vcan0",
        "capture_id": "replay_001",
        "attack_run_id": "replay_attack_001",
        "source_file": str(source_file),
        "ground_truth_directory": str(tmp_path / "ground_truth"),
    }

    parameters.update(kwargs)

    return ReplayAttack(**parameters)


def test_read_source_frames(tmp_path):
    source_file = create_source_file(
        tmp_path,
        [
            [
                "100.000000",
                "0.000000",
                "291",
                "false",
                "3",
                "112233",
                "vcan0",
                "normal_001",
                "normal",
            ],
            [
                "100.100000",
                "0.100000",
                "801",
                "false",
                "2",
                "AABB",
                "vcan0",
                "normal_001",
                "normal",
            ],
        ],
    )

    attack = create_attack(
        tmp_path,
        source_file,
    )

    frames = list(
        attack._read_source_frames()
    )

    assert len(frames) == 2

    first_time, first_message = frames[0]

    assert first_time == 0.0
    assert first_message.arbitration_id == 291
    assert first_message.is_extended_id is False
    assert bytes(first_message.data) == bytes.fromhex("112233")

    second_time, second_message = frames[1]

    assert second_time == 0.1
    assert second_message.arbitration_id == 801
    assert bytes(second_message.data) == bytes.fromhex("AABB")


def test_run_replays_frames_in_order(
    monkeypatch,
    tmp_path,
):
    source_file = create_source_file(
        tmp_path,
        [
            [
                "100.000000",
                "0.000000",
                "100",
                "false",
                "1",
                "11",
                "vcan0",
                "normal_001",
                "normal",
            ],
            [
                "100.100000",
                "0.100000",
                "200",
                "false",
                "1",
                "22",
                "vcan0",
                "normal_001",
                "normal",
            ],
            [
                "100.250000",
                "0.250000",
                "300",
                "false",
                "1",
                "33",
                "vcan0",
                "normal_001",
                "normal",
            ],
        ],
    )

    attack = create_attack(
        tmp_path,
        source_file,
    )

    sent_messages = []

    monkeypatch.setattr(
        attack,
        "_send_and_log",
        lambda message: sent_messages.append(message),
    )

    monkeypatch.setattr(
        replay.time,
        "sleep",
        lambda seconds: None,
    )

    attack.run()

    assert [
        message.arbitration_id
        for message in sent_messages
    ] == [
        100,
        200,
        300,
    ]


def test_run_uses_original_timing(
    monkeypatch,
    tmp_path,
):
    source_file = create_source_file(
        tmp_path,
        [
            [
                "100.000000",
                "0.000000",
                "100",
                "false",
                "1",
                "11",
                "vcan0",
                "normal_001",
                "normal",
            ],
            [
                "100.100000",
                "0.100000",
                "200",
                "false",
                "1",
                "22",
                "vcan0",
                "normal_001",
                "normal",
            ],
            [
                "100.250000",
                "0.250000",
                "300",
                "false",
                "1",
                "33",
                "vcan0",
                "normal_001",
                "normal",
            ],
        ],
    )

    attack = create_attack(
        tmp_path,
        source_file,
    )

    sleep_calls = []

    monkeypatch.setattr(
        attack,
        "_send_and_log",
        lambda message: None,
    )

    monkeypatch.setattr(
        replay.time,
        "sleep",
        lambda seconds: sleep_calls.append(seconds),
    )

    attack.run()

    assert sleep_calls == pytest.approx(
        [
            0.1,
            0.15,
        ]
    )


def test_speed_changes_replay_timing(
    monkeypatch,
    tmp_path,
):
    source_file = create_source_file(
        tmp_path,
        [
            [
                "100.000000",
                "0.000000",
                "100",
                "false",
                "1",
                "11",
                "vcan0",
                "normal_001",
                "normal",
            ],
            [
                "100.200000",
                "0.200000",
                "200",
                "false",
                "1",
                "22",
                "vcan0",
                "normal_001",
                "normal",
            ],
        ],
    )

    attack = create_attack(
        tmp_path,
        source_file,
        speed=2.0,
    )

    sleep_calls = []

    monkeypatch.setattr(
        attack,
        "_send_and_log",
        lambda message: None,
    )

    monkeypatch.setattr(
        replay.time,
        "sleep",
        lambda seconds: sleep_calls.append(seconds),
    )

    attack.run()

    assert sleep_calls == pytest.approx(
        [
            0.1,
        ]
    )


def test_missing_source_file_is_rejected(tmp_path):
    source_file = tmp_path / "missing.csv"

    attack = create_attack(
        tmp_path,
        source_file,
    )

    with pytest.raises(RuntimeError) as error:
        list(attack._read_source_frames())

    assert "does not exist" in str(error.value)


def test_missing_required_column_is_rejected(tmp_path):
    source_file = tmp_path / "source.csv"

    with source_file.open(
        "w",
        newline="",
    ) as csv_file:
        writer = csv.writer(csv_file)

        writer.writerow(
            [
                "relative_time",
                "arbitration_id",
                "is_extended_id",
                "data",
            ]
        )

        writer.writerow(
            [
                "0.0",
                "291",
                "false",
                "112233",
            ]
        )

    attack = create_attack(
        tmp_path,
        source_file,
    )

    with pytest.raises(RuntimeError) as error:
        list(attack._read_source_frames())

    assert "missing required columns" in str(error.value)


def test_dlc_must_match_payload_length(tmp_path):
    source_file = create_source_file(
        tmp_path,
        [
            [
                "100.000000",
                "0.000000",
                "291",
                "false",
                "8",
                "112233",
                "vcan0",
                "normal_001",
                "normal",
            ],
        ],
    )

    attack = create_attack(
        tmp_path,
        source_file,
    )

    with pytest.raises(RuntimeError) as error:
        list(attack._read_source_frames())

    assert "DLC does not match payload length" in str(error.value)


def test_non_monotonic_relative_time_is_rejected(
    monkeypatch,
    tmp_path,
):
    source_file = create_source_file(
        tmp_path,
        [
            [
                "100.200000",
                "0.200000",
                "100",
                "false",
                "1",
                "11",
                "vcan0",
                "normal_001",
                "normal",
            ],
            [
                "100.100000",
                "0.100000",
                "200",
                "false",
                "1",
                "22",
                "vcan0",
                "normal_001",
                "normal",
            ],
        ],
    )

    attack = create_attack(
        tmp_path,
        source_file,
    )

    monkeypatch.setattr(
        attack,
        "_send_and_log",
        lambda message: None,
    )

    with pytest.raises(RuntimeError) as error:
        attack.run()

    assert "monotonically increasing" in str(error.value)


@pytest.mark.parametrize(
    "speed",
    [
        0,
        -1,
        -0.5,
    ],
)
def test_invalid_speed_is_rejected(
    tmp_path,
    speed,
):
    source_file = tmp_path / "source.csv"

    with pytest.raises(ValueError):
        create_attack(
            tmp_path,
            source_file,
            speed=speed,
        )