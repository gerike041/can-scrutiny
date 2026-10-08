import csv

import can
import pytest

from can_scrutiny.attacks.ground_truth import GroundTruthLogger


def test_ground_truth_logger_creates_file_and_header(tmp_path):
    logger = GroundTruthLogger(
        attack_run_id="fuzz_001",
        capture_id="capture_001",
        attack_type="fuzzing",
        interface="vcan0",
        output_directory=str(tmp_path),
    )

    logger.start()
    logger.close()

    output_file = tmp_path / "fuzz_001.csv"

    assert output_file.exists()

    with output_file.open(newline="") as csv_file:
        rows = list(csv.reader(csv_file))

    assert rows[0] == [
        "timestamp",
        "attack_run_id",
        "capture_id",
        "attack_type",
        "sequence_number",
        "arbitration_id",
        "is_extended_id",
        "dlc",
        "data",
        "channel",
    ]


def test_ground_truth_logger_logs_frame(tmp_path):
    logger = GroundTruthLogger(
        attack_run_id="fuzz_001",
        capture_id="capture_001",
        attack_type="fuzzing",
        interface="vcan0",
        output_directory=str(tmp_path),
    )

    message = can.Message(
        arbitration_id=0x123,
        is_extended_id=False,
        data=[0x11, 0x22, 0x33],
    )

    logger.start()
    logger.log_frame(
        message=message,
        timestamp=100.5,
    )
    logger.close()

    output_file = tmp_path / "fuzz_001.csv"

    with output_file.open(newline="") as csv_file:
        rows = list(csv.reader(csv_file))

    assert rows[1] == [
        "100.500000",
        "fuzz_001",
        "capture_001",
        "fuzzing",
        "1",
        "291",
        "false",
        "3",
        "112233",
        "vcan0",
    ]


def test_ground_truth_logger_increments_sequence_number(tmp_path):
    logger = GroundTruthLogger(
        attack_run_id="fuzz_001",
        capture_id="capture_001",
        attack_type="fuzzing",
        interface="vcan0",
        output_directory=str(tmp_path),
    )

    first_message = can.Message(
        arbitration_id=0x123,
        is_extended_id=False,
        data=[0x11],
    )

    second_message = can.Message(
        arbitration_id=0x321,
        is_extended_id=False,
        data=[0x22],
    )

    logger.start()

    logger.log_frame(
        message=first_message,
        timestamp=100.0,
    )

    logger.log_frame(
        message=second_message,
        timestamp=101.0,
    )

    logger.close()

    output_file = tmp_path / "fuzz_001.csv"

    with output_file.open(newline="") as csv_file:
        rows = list(csv.reader(csv_file))

    assert rows[1][4] == "1"
    assert rows[2][4] == "2"


def test_ground_truth_logger_rejects_existing_file(tmp_path):
    existing_file = tmp_path / "fuzz_001.csv"
    existing_file.write_text("existing data")

    logger = GroundTruthLogger(
        attack_run_id="fuzz_001",
        capture_id="capture_001",
        attack_type="fuzzing",
        interface="vcan0",
        output_directory=str(tmp_path),
    )

    with pytest.raises(RuntimeError) as error:
        logger.start()

    assert "already exists" in str(error.value)


def test_ground_truth_logger_rejects_log_before_start(tmp_path):
    logger = GroundTruthLogger(
        attack_run_id="fuzz_001",
        capture_id="capture_001",
        attack_type="fuzzing",
        interface="vcan0",
        output_directory=str(tmp_path),
    )

    message = can.Message(
        arbitration_id=0x123,
        is_extended_id=False,
        data=[0x11],
    )

    with pytest.raises(RuntimeError) as error:
        logger.log_frame(
            message=message,
            timestamp=100.0,
        )

    assert "has not been started" in str(error.value)


def test_ground_truth_logger_close_resets_state(tmp_path):
    logger = GroundTruthLogger(
        attack_run_id="fuzz_001",
        capture_id="capture_001",
        attack_type="fuzzing",
        interface="vcan0",
        output_directory=str(tmp_path),
    )

    logger.start()
    logger.close()

    assert logger.csv_file is None
    assert logger.writer is None