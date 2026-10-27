import csv

import pytest

from can_scrutiny.features.extractor import FeatureExtractor
from can_scrutiny.features.processor import FeatureProcessor


RAW_HEADER = [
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


def create_capture(
    tmp_path,
    filename="capture.csv",
    rows=None,
    header=None,
):
    """Create a CANCollector-style CSV file."""

    if rows is None:
        rows = []

    if header is None:
        header = RAW_HEADER

    source_file = tmp_path / filename

    with source_file.open(
        "w",
        newline="",
    ) as csv_file:
        writer = csv.writer(csv_file)

        writer.writerow(header)
        writer.writerows(rows)

    return source_file


def read_csv(path):
    """Read a CSV file into a list of dictionaries."""

    with path.open(
        newline="",
    ) as csv_file:
        return list(
            csv.DictReader(csv_file)
        )


def test_process_file_creates_default_output(tmp_path):
    source_file = create_capture(
        tmp_path,
        rows=[
            [
                "100.000000",
                "0.000000",
                "580",
                "false",
                "3",
                "112233",
                "vcan0",
                "normal_001",
                "normal",
            ],
        ],
    )

    output_directory = tmp_path / "processed"

    processor = FeatureProcessor(
        output_directory=str(output_directory),
    )

    output_file = processor.process_file(
        str(source_file)
    )

    assert output_file == (
        output_directory
        / "capture_features.csv"
    )

    assert output_file.exists()


def test_processed_file_contains_expected_columns(tmp_path):
    source_file = create_capture(
        tmp_path,
        rows=[
            [
                "100.000000",
                "0.000000",
                "580",
                "false",
                "3",
                "112233",
                "vcan0",
                "normal_001",
                "normal",
            ],
        ],
    )

    processor = FeatureProcessor(
        output_directory=str(tmp_path / "processed"),
    )

    output_file = processor.process_file(
        str(source_file)
    )

    with output_file.open(
        newline="",
    ) as csv_file:
        reader = csv.DictReader(csv_file)

        assert reader.fieldnames == (
            list(FeatureProcessor.METADATA_COLUMNS)
            + list(FeatureExtractor.FEATURE_NAMES)
        )


def test_process_file_extracts_expected_features(tmp_path):
    source_file = create_capture(
        tmp_path,
        rows=[
            [
                "100.000000",
                "0.000000",
                "580",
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
                "580",
                "false",
                "3",
                "11FF33",
                "vcan0",
                "normal_001",
                "normal",
            ],
        ],
    )

    processor = FeatureProcessor(
        output_directory=str(tmp_path / "processed"),
    )

    output_file = processor.process_file(
        str(source_file)
    )

    rows = read_csv(output_file)

    assert len(rows) == 2

    first_row = rows[0]

    assert first_row["arbitration_id"] == "580"
    assert first_row["is_extended_id"] == "0"
    assert first_row["dlc"] == "3"

    assert first_row["byte_0"] == "17"
    assert first_row["byte_1"] == "34"
    assert first_row["byte_2"] == "51"

    assert first_row["byte_3"] == "0"
    assert first_row["byte_4"] == "0"
    assert first_row["byte_5"] == "0"
    assert first_row["byte_6"] == "0"
    assert first_row["byte_7"] == "0"

    assert float(
        first_row["inter_arrival_time"]
    ) == pytest.approx(0.0)

    assert float(
        first_row["id_inter_arrival_time"]
    ) == pytest.approx(0.0)

    assert (
        first_row["same_payload_as_previous_id"]
        == "0"
    )

    assert first_row["changed_byte_count"] == "0"

    second_row = rows[1]

    assert float(
        second_row["inter_arrival_time"]
    ) == pytest.approx(0.1)

    assert float(
        second_row["id_inter_arrival_time"]
    ) == pytest.approx(0.1)

    assert (
        second_row["same_payload_as_previous_id"]
        == "0"
    )

    assert second_row["changed_byte_count"] == "1"


def test_process_file_preserves_metadata(tmp_path):
    source_file = create_capture(
        tmp_path,
        rows=[
            [
                "100.500000",
                "0.250000",
                "291",
                "false",
                "3",
                "112233",
                "vcan0",
                "capture_001",
                "fuzzing",
            ],
        ],
    )

    processor = FeatureProcessor(
        output_directory=str(tmp_path / "processed"),
    )

    output_file = processor.process_file(
        str(source_file)
    )

    rows = read_csv(output_file)

    assert rows[0]["timestamp"] == "100.500000"
    assert rows[0]["relative_time"] == "0.250000"
    assert rows[0]["channel"] == "vcan0"
    assert rows[0]["capture_id"] == "capture_001"
    assert rows[0]["scenario"] == "fuzzing"


def test_processor_resets_extractor_between_files(tmp_path):
    first_source = create_capture(
        tmp_path,
        filename="first.csv",
        rows=[
            [
                "100.000000",
                "0.000000",
                "580",
                "false",
                "1",
                "11",
                "vcan0",
                "first_capture",
                "normal",
            ],
        ],
    )

    second_source = create_capture(
        tmp_path,
        filename="second.csv",
        rows=[
            [
                "200.000000",
                "0.000000",
                "580",
                "false",
                "1",
                "11",
                "vcan0",
                "second_capture",
                "normal",
            ],
        ],
    )

    processor = FeatureProcessor(
        output_directory=str(tmp_path / "processed"),
    )

    processor.process_file(
        str(first_source)
    )

    second_output = processor.process_file(
        str(second_source)
    )

    rows = read_csv(second_output)

    assert float(
        rows[0]["inter_arrival_time"]
    ) == pytest.approx(0.0)

    assert float(
        rows[0]["id_inter_arrival_time"]
    ) == pytest.approx(0.0)

    assert (
        rows[0]["same_payload_as_previous_id"]
        == "0"
    )

    assert rows[0]["changed_byte_count"] == "0"


def test_custom_output_file_is_supported(tmp_path):
    source_file = create_capture(
        tmp_path,
        rows=[
            [
                "100.000000",
                "0.000000",
                "291",
                "false",
                "1",
                "11",
                "vcan0",
                "capture_001",
                "normal",
            ],
        ],
    )

    custom_output = (
        tmp_path
        / "custom"
        / "features.csv"
    )

    processor = FeatureProcessor()

    output_file = processor.process_file(
        source_file=str(source_file),
        output_file=str(custom_output),
    )

    assert output_file == custom_output
    assert custom_output.exists()


def test_missing_source_file_is_rejected(tmp_path):
    processor = FeatureProcessor(
        output_directory=str(tmp_path / "processed"),
    )

    missing_file = tmp_path / "missing.csv"

    with pytest.raises(RuntimeError) as error:
        processor.process_file(
            str(missing_file)
        )

    assert "does not exist" in str(error.value)


def test_existing_output_file_is_not_overwritten(tmp_path):
    source_file = create_capture(
        tmp_path,
        rows=[
            [
                "100.000000",
                "0.000000",
                "291",
                "false",
                "1",
                "11",
                "vcan0",
                "capture_001",
                "normal",
            ],
        ],
    )

    output_file = tmp_path / "existing.csv"
    output_file.write_text("important data")

    processor = FeatureProcessor()

    with pytest.raises(RuntimeError) as error:
        processor.process_file(
            source_file=str(source_file),
            output_file=str(output_file),
        )

    assert "already exists" in str(error.value)

    assert output_file.read_text() == "important data"


def test_invalid_row_removes_partial_output(tmp_path):
    source_file = create_capture(
        tmp_path,
        rows=[
            [
                "100.000000",
                "0.000000",
                "291",
                "false",
                "1",
                "11",
                "vcan0",
                "capture_001",
                "normal",
            ],
            [
                "100.100000",
                "0.100000",
                "291",
                "false",
                "8",
                "112233",
                "vcan0",
                "capture_001",
                "normal",
            ],
        ],
    )

    output_directory = tmp_path / "processed"

    processor = FeatureProcessor(
        output_directory=str(output_directory),
    )

    expected_output = (
        output_directory
        / "capture_features.csv"
    )

    with pytest.raises(RuntimeError) as error:
        processor.process_file(
            str(source_file)
        )

    assert "Invalid CAN data" in str(error.value)

    assert not expected_output.exists()


def test_empty_capture_is_rejected_and_output_removed(tmp_path):
    source_file = create_capture(
        tmp_path,
        rows=[],
    )

    output_directory = tmp_path / "processed"

    processor = FeatureProcessor(
        output_directory=str(output_directory),
    )

    expected_output = (
        output_directory
        / "capture_features.csv"
    )

    with pytest.raises(RuntimeError) as error:
        processor.process_file(
            str(source_file)
        )

    assert "does not contain any CAN frames" in str(
        error.value
    )

    assert not expected_output.exists()


def test_missing_required_column_is_rejected(tmp_path):
    header = [
        "timestamp",
        "relative_time",
        "arbitration_id",
        "is_extended_id",
        "data",
        "channel",
        "capture_id",
        "scenario",
    ]

    source_file = create_capture(
        tmp_path,
        header=header,
        rows=[
            [
                "100.000000",
                "0.000000",
                "291",
                "false",
                "11",
                "vcan0",
                "capture_001",
                "normal",
            ],
        ],
    )

    output_directory = tmp_path / "processed"

    processor = FeatureProcessor(
        output_directory=str(output_directory),
    )

    expected_output = (
        output_directory
        / "capture_features.csv"
    )

    with pytest.raises(RuntimeError) as error:
        processor.process_file(
            str(source_file)
        )

    assert "missing required columns" in str(
        error.value
    )

    assert not expected_output.exists()

def test_feature_timing_uses_relative_time_when_can_timestamp_goes_backwards(
    tmp_path,
):
    source_file = (
        tmp_path
        / "timestamp_regression.csv"
    )

    output_file = (
        tmp_path
        / "timestamp_regression_features.csv"
    )

    with source_file.open(
        "w",
        newline="",
    ) as csv_file:
        writer = csv.DictWriter(
            csv_file,
            fieldnames=[
                "timestamp",
                "relative_time",
                "arbitration_id",
                "is_extended_id",
                "dlc",
                "data",
                "channel",
                "capture_id",
                "scenario",
            ],
        )

        writer.writeheader()

        writer.writerow(
            {
                "timestamp": "1000.000001",
                "relative_time": "0.000000",
                "arbitration_id": "580",
                "is_extended_id": "false",
                "dlc": "3",
                "data": "112233",
                "channel": "vcan0",
                "capture_id": "test_capture",
                "scenario": "normal",
            }
        )

        writer.writerow(
            {
                # Original SocketCAN timestamp goes backwards.
                "timestamp": "1000.000000",
                "relative_time": "0.010000",
                "arbitration_id": "580",
                "is_extended_id": "false",
                "dlc": "3",
                "data": "445566",
                "channel": "vcan0",
                "capture_id": "test_capture",
                "scenario": "normal",
            }
        )

    processor = FeatureProcessor()

    result = processor.process_file(
        source_file=str(source_file),
        output_file=str(output_file),
    )

    assert result == output_file

    with output_file.open(
        newline="",
    ) as csv_file:
        rows = list(
            csv.DictReader(csv_file)
        )

    assert len(rows) == 2

    # Original CAN timestamps remain unchanged for traceability
    # and Ground Truth matching.
    assert (
        rows[0]["timestamp"]
        == "1000.000001"
    )

    assert (
        rows[1]["timestamp"]
        == "1000.000000"
    )

    # Relative time remains monotonic.
    assert float(
        rows[0]["relative_time"]
    ) == pytest.approx(
        0.0
    )

    assert float(
        rows[1]["relative_time"]
    ) == pytest.approx(
        0.01
    )

    # Timing features must use relative_time,
    # not the backwards SocketCAN timestamp.
    assert float(
        rows[0]["inter_arrival_time"]
    ) == pytest.approx(
        0.0
    )

    assert float(
        rows[1]["inter_arrival_time"]
    ) == pytest.approx(
        0.01
    )

    assert float(
        rows[0]["id_inter_arrival_time"]
    ) == pytest.approx(
        0.0
    )

    assert float(
        rows[1]["id_inter_arrival_time"]
    ) == pytest.approx(
        0.01
    )