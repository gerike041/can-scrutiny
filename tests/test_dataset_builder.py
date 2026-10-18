import csv

import pytest

from can_scrutiny.dataset.builder import DatasetBuilder
from can_scrutiny.features.extractor import FeatureExtractor
from can_scrutiny.features.processor import FeatureProcessor


PROCESSED_HEADER = (
    list(FeatureProcessor.METADATA_COLUMNS)
    + list(FeatureExtractor.FEATURE_NAMES)
)

GROUND_TRUTH_HEADER = [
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


def make_processed_row(
    timestamp=100.0,
    capture_id="capture_001",
    scenario="normal",
    arbitration_id=0x123,
    is_extended_id=False,
    data=b"\x11\x22\x33",
    channel="vcan0",
):
    """Create one valid processed feature row."""

    padded_data = (
        list(data)
        + [0] * (8 - len(data))
    )

    return {
        "timestamp": str(timestamp),
        "relative_time": "0.0",
        "channel": channel,
        "capture_id": capture_id,
        "scenario": scenario,
        "arbitration_id": str(
            arbitration_id
        ),
        "is_extended_id": (
            "1"
            if is_extended_id
            else "0"
        ),
        "dlc": str(len(data)),
        "byte_0": str(padded_data[0]),
        "byte_1": str(padded_data[1]),
        "byte_2": str(padded_data[2]),
        "byte_3": str(padded_data[3]),
        "byte_4": str(padded_data[4]),
        "byte_5": str(padded_data[5]),
        "byte_6": str(padded_data[6]),
        "byte_7": str(padded_data[7]),
        "inter_arrival_time": "0.0",
        "id_inter_arrival_time": "0.0",
        "same_payload_as_previous_id": "0",
        "changed_byte_count": "0",
    }


def make_ground_truth_row(
    timestamp=100.0,
    attack_run_id="attack_001",
    capture_id="capture_001",
    attack_type="fuzzing",
    sequence_number=0,
    arbitration_id=0x123,
    is_extended_id=False,
    data=b"\x11\x22\x33",
    channel="vcan0",
):
    """Create one valid ground-truth row."""

    return {
        "timestamp": str(timestamp),
        "attack_run_id": attack_run_id,
        "capture_id": capture_id,
        "attack_type": attack_type,
        "sequence_number": str(
            sequence_number
        ),
        "arbitration_id": str(
            arbitration_id
        ),
        "is_extended_id": (
            "true"
            if is_extended_id
            else "false"
        ),
        "dlc": str(len(data)),
        "data": data.hex().upper(),
        "channel": channel,
    }


def create_processed_file(
    tmp_path,
    filename="capture_features.csv",
    rows=None,
    header=None,
):
    """Create a processed feature CSV file."""

    if rows is None:
        rows = []

    if header is None:
        header = PROCESSED_HEADER

    path = tmp_path / filename

    with path.open(
        "w",
        newline="",
    ) as csv_file:
        writer = csv.DictWriter(
            csv_file,
            fieldnames=header,
        )

        writer.writeheader()

        for row in rows:
            writer.writerow(row)

    return path


def create_ground_truth_file(
    tmp_path,
    filename="attack.csv",
    rows=None,
):
    """Create a ground-truth CSV file."""

    if rows is None:
        rows = []

    path = tmp_path / filename

    with path.open(
        "w",
        newline="",
    ) as csv_file:
        writer = csv.DictWriter(
            csv_file,
            fieldnames=GROUND_TRUTH_HEADER,
        )

        writer.writeheader()

        for row in rows:
            writer.writerow(row)

    return path


def read_csv(path):
    """Read CSV rows as dictionaries."""

    with path.open(
        newline="",
    ) as csv_file:
        return list(
            csv.DictReader(csv_file)
        )


def test_build_normal_dataset_without_ground_truth(
    tmp_path,
):
    processed_file = create_processed_file(
        tmp_path,
        rows=[
            make_processed_row(
                timestamp=100.0,
                scenario="fuzzing",
            ),
            make_processed_row(
                timestamp=100.1,
                scenario="fuzzing",
                arbitration_id=0x200,
            ),
        ],
    )

    builder = DatasetBuilder(
        output_directory=str(
            tmp_path / "datasets"
        ),
    )

    output_file = builder.build(
        processed_file=str(
            processed_file
        ),
        ground_truth_files=[],
    )

    rows = read_csv(
        output_file
    )

    assert len(rows) == 2

    assert rows[0]["scenario"] == "fuzzing"
    assert rows[0]["label"] == "normal"
    assert rows[0]["attack_run_id"] == ""

    assert rows[1]["label"] == "normal"
    assert rows[1]["attack_run_id"] == ""


def test_build_labels_matching_attack_frame(
    tmp_path,
):
    processed_file = create_processed_file(
        tmp_path,
        rows=[
            make_processed_row(
                timestamp=100.0,
                scenario="fuzzing",
                arbitration_id=0x100,
                data=b"\x01",
            ),
            make_processed_row(
                timestamp=100.1,
                scenario="fuzzing",
                arbitration_id=0x244,
                data=b"\xAA\xBB",
            ),
            make_processed_row(
                timestamp=100.2,
                scenario="fuzzing",
                arbitration_id=0x300,
                data=b"\x02",
            ),
        ],
    )

    ground_truth_file = (
        create_ground_truth_file(
            tmp_path,
            rows=[
                make_ground_truth_row(
                    timestamp=100.101,
                    attack_run_id="fuzz_001",
                    attack_type="fuzzing",
                    arbitration_id=0x244,
                    data=b"\xAA\xBB",
                ),
            ],
        )
    )

    builder = DatasetBuilder(
        output_directory=str(
            tmp_path / "datasets"
        ),
    )

    output_file = builder.build(
        processed_file=str(
            processed_file
        ),
        ground_truth_files=[
            str(ground_truth_file)
        ],
    )

    rows = read_csv(
        output_file
    )

    assert rows[0]["label"] == "normal"

    assert rows[1]["label"] == "fuzzing"
    assert (
        rows[1]["attack_run_id"]
        == "fuzz_001"
    )

    assert rows[2]["label"] == "normal"


def test_multiple_ground_truth_files_support_multiple_attack_types(
    tmp_path,
):
    processed_file = create_processed_file(
        tmp_path,
        rows=[
            make_processed_row(
                timestamp=100.0,
                scenario="spoofing",
                arbitration_id=0x100,
                data=b"\x01",
            ),
            make_processed_row(
                timestamp=100.1,
                scenario="spoofing",
                arbitration_id=0x200,
                data=b"\xAA",
            ),
            make_processed_row(
                timestamp=100.2,
                scenario="spoofing",
                arbitration_id=0x300,
                data=b"\xBB",
            ),
        ],
    )

    fuzzing_file = (
        create_ground_truth_file(
            tmp_path,
            filename="fuzz.csv",
            rows=[
                make_ground_truth_row(
                    timestamp=100.1,
                    attack_run_id="fuzz_001",
                    attack_type="fuzzing",
                    arbitration_id=0x200,
                    data=b"\xAA",
                ),
            ],
        )
    )

    spoofing_file = (
        create_ground_truth_file(
            tmp_path,
            filename="spoof.csv",
            rows=[
                make_ground_truth_row(
                    timestamp=100.2,
                    attack_run_id="spoof_001",
                    attack_type="spoofing",
                    arbitration_id=0x300,
                    data=b"\xBB",
                ),
            ],
        )
    )

    builder = DatasetBuilder(
        output_directory=str(
            tmp_path / "datasets"
        ),
    )

    output_file = builder.build(
        processed_file=str(
            processed_file
        ),
        ground_truth_files=[
            str(fuzzing_file),
            str(spoofing_file),
        ],
    )

    rows = read_csv(
        output_file
    )

    assert rows[0]["label"] == "normal"

    assert rows[1]["label"] == "fuzzing"
    assert (
        rows[1]["attack_run_id"]
        == "fuzz_001"
    )

    assert rows[2]["label"] == "spoofing"
    assert (
        rows[2]["attack_run_id"]
        == "spoof_001"
    )


def test_default_output_name_removes_features_suffix(
    tmp_path,
):
    processed_file = create_processed_file(
        tmp_path,
        filename="normal_001_features.csv",
        rows=[
            make_processed_row(),
        ],
    )

    output_directory = (
        tmp_path / "datasets"
    )

    builder = DatasetBuilder(
        output_directory=str(
            output_directory
        ),
    )

    output_file = builder.build(
        processed_file=str(
            processed_file
        ),
    )

    assert output_file == (
        output_directory
        / "normal_001_dataset.csv"
    )

    assert output_file.exists()


def test_custom_output_file_is_supported(
    tmp_path,
):
    processed_file = create_processed_file(
        tmp_path,
        rows=[
            make_processed_row(),
        ],
    )

    custom_output = (
        tmp_path
        / "custom"
        / "dataset.csv"
    )

    builder = DatasetBuilder()

    output_file = builder.build(
        processed_file=str(
            processed_file
        ),
        output_file=str(
            custom_output
        ),
    )

    assert output_file == custom_output
    assert custom_output.exists()


def test_missing_processed_file_is_rejected(
    tmp_path,
):
    builder = DatasetBuilder()

    missing_file = (
        tmp_path / "missing.csv"
    )

    with pytest.raises(
        RuntimeError
    ) as error:
        builder.build(
            processed_file=str(
                missing_file
            ),
        )

    assert "does not exist" in str(
        error.value
    )


def test_missing_ground_truth_file_is_rejected(
    tmp_path,
):
    processed_file = create_processed_file(
        tmp_path,
        rows=[
            make_processed_row(),
        ],
    )

    missing_ground_truth = (
        tmp_path / "missing_gt.csv"
    )

    builder = DatasetBuilder(
        output_directory=str(
            tmp_path / "datasets"
        ),
    )

    with pytest.raises(
        RuntimeError
    ) as error:
        builder.build(
            processed_file=str(
                processed_file
            ),
            ground_truth_files=[
                str(
                    missing_ground_truth
                )
            ],
        )

    assert "does not exist" in str(
        error.value
    )


def test_capture_id_mismatch_is_rejected(
    tmp_path,
):
    processed_file = create_processed_file(
        tmp_path,
        rows=[
            make_processed_row(
                capture_id="capture_001",
            ),
        ],
    )

    ground_truth_file = (
        create_ground_truth_file(
            tmp_path,
            rows=[
                make_ground_truth_row(
                    capture_id="capture_999",
                ),
            ],
        )
    )

    builder = DatasetBuilder(
        output_directory=str(
            tmp_path / "datasets"
        ),
    )

    with pytest.raises(
        RuntimeError
    ) as error:
        builder.build(
            processed_file=str(
                processed_file
            ),
            ground_truth_files=[
                str(ground_truth_file)
            ],
        )

    assert "does not match" in str(
        error.value
    )


def test_existing_output_file_is_not_overwritten(
    tmp_path,
):
    processed_file = create_processed_file(
        tmp_path,
        rows=[
            make_processed_row(),
        ],
    )

    output_file = (
        tmp_path / "existing.csv"
    )

    output_file.write_text(
        "important data"
    )

    builder = DatasetBuilder()

    with pytest.raises(
        RuntimeError
    ):
        builder.build(
            processed_file=str(
                processed_file
            ),
            output_file=str(
                output_file
            ),
        )

    assert output_file.read_text() == (
        "important data"
    )


def test_unmatched_ground_truth_frame_is_rejected_and_no_output_created(
    tmp_path,
):
    processed_file = create_processed_file(
        tmp_path,
        rows=[
            make_processed_row(
                timestamp=100.0,
                arbitration_id=0x100,
                data=b"\x01",
            ),
        ],
    )

    ground_truth_file = (
        create_ground_truth_file(
            tmp_path,
            rows=[
                make_ground_truth_row(
                    timestamp=100.0,
                    arbitration_id=0x200,
                    data=b"\xAA",
                ),
            ],
        )
    )

    output_directory = (
        tmp_path / "datasets"
    )

    expected_output = (
        output_directory
        / "capture_dataset.csv"
    )

    builder = DatasetBuilder(
        output_directory=str(
            output_directory
        ),
    )

    with pytest.raises(
        RuntimeError
    ):
        builder.build(
            processed_file=str(
                processed_file
            ),
            ground_truth_files=[
                str(ground_truth_file)
            ],
        )

    assert not expected_output.exists()


def test_processed_file_with_multiple_capture_ids_is_rejected(
    tmp_path,
):
    processed_file = create_processed_file(
        tmp_path,
        rows=[
            make_processed_row(
                timestamp=100.0,
                capture_id="capture_001",
            ),
            make_processed_row(
                timestamp=100.1,
                capture_id="capture_002",
            ),
        ],
    )

    builder = DatasetBuilder(
        output_directory=str(
            tmp_path / "datasets"
        ),
    )

    with pytest.raises(
        RuntimeError
    ) as error:
        builder.build(
            processed_file=str(
                processed_file
            ),
        )

    assert "multiple capture_id" in str(
        error.value
    )


def test_empty_processed_file_is_rejected(
    tmp_path,
):
    processed_file = create_processed_file(
        tmp_path,
        rows=[],
    )

    builder = DatasetBuilder(
        output_directory=str(
            tmp_path / "datasets"
        ),
    )

    with pytest.raises(
        RuntimeError
    ) as error:
        builder.build(
            processed_file=str(
                processed_file
            ),
        )

    assert "does not contain any CAN frames" in str(
        error.value
    )


def test_missing_processed_column_is_rejected(
    tmp_path,
):
    header = [
        column
        for column in PROCESSED_HEADER
        if column != "byte_7"
    ]

    processed_file = create_processed_file(
        tmp_path,
        rows=[],
        header=header,
    )

    builder = DatasetBuilder(
        output_directory=str(
            tmp_path / "datasets"
        ),
    )

    with pytest.raises(
        RuntimeError
    ) as error:
        builder.build(
            processed_file=str(
                processed_file
            ),
        )

    assert "missing required columns" in str(
        error.value
    )


def test_duplicate_ground_truth_sequence_is_rejected(
    tmp_path,
):
    processed_file = create_processed_file(
        tmp_path,
        rows=[
            make_processed_row(
                timestamp=100.0,
                arbitration_id=0x100,
                data=b"\x01",
            ),
            make_processed_row(
                timestamp=100.1,
                arbitration_id=0x200,
                data=b"\x02",
            ),
        ],
    )

    first_gt = create_ground_truth_file(
        tmp_path,
        filename="first_gt.csv",
        rows=[
            make_ground_truth_row(
                timestamp=100.0,
                attack_run_id="attack_001",
                sequence_number=0,
                arbitration_id=0x100,
                data=b"\x01",
            ),
        ],
    )

    second_gt = create_ground_truth_file(
        tmp_path,
        filename="second_gt.csv",
        rows=[
            make_ground_truth_row(
                timestamp=100.1,
                attack_run_id="attack_001",
                sequence_number=0,
                arbitration_id=0x200,
                data=b"\x02",
            ),
        ],
    )

    builder = DatasetBuilder(
        output_directory=str(
            tmp_path / "datasets"
        ),
    )

    with pytest.raises(
        RuntimeError
    ) as error:
        builder.build(
            processed_file=str(
                processed_file
            ),
            ground_truth_files=[
                str(first_gt),
                str(second_gt),
            ],
        )

    assert "Duplicate ground-truth" in str(
        error.value
    )


def test_duplicate_ground_truth_file_paths_are_rejected(
    tmp_path,
):
    processed_file = create_processed_file(
        tmp_path,
        rows=[
            make_processed_row(),
        ],
    )

    ground_truth_file = (
        create_ground_truth_file(
            tmp_path,
            rows=[
                make_ground_truth_row(),
            ],
        )
    )

    builder = DatasetBuilder()

    with pytest.raises(
        ValueError
    ) as error:
        builder.build(
            processed_file=str(
                processed_file
            ),
            ground_truth_files=[
                str(ground_truth_file),
                str(ground_truth_file),
            ],
        )

    assert "must be unique" in str(
        error.value
    )


def test_empty_ground_truth_file_is_rejected(
    tmp_path,
):
    processed_file = create_processed_file(
        tmp_path,
        rows=[
            make_processed_row(),
        ],
    )

    ground_truth_file = (
        create_ground_truth_file(
            tmp_path,
            rows=[],
        )
    )

    builder = DatasetBuilder(
        output_directory=str(
            tmp_path / "datasets"
        ),
    )

    with pytest.raises(
        RuntimeError
    ) as error:
        builder.build(
            processed_file=str(
                processed_file
            ),
            ground_truth_files=[
                str(ground_truth_file)
            ],
        )

    assert "does not contain any CAN frames" in str(
        error.value
    )


def test_unsupported_attack_type_is_rejected(
    tmp_path,
):
    processed_file = create_processed_file(
        tmp_path,
        rows=[
            make_processed_row(),
        ],
    )

    ground_truth_file = (
        create_ground_truth_file(
            tmp_path,
            rows=[
                make_ground_truth_row(
                    attack_type="unknown_attack",
                ),
            ],
        )
    )

    builder = DatasetBuilder(
        output_directory=str(
            tmp_path / "datasets"
        ),
    )

    with pytest.raises(
        RuntimeError
    ) as error:
        builder.build(
            processed_file=str(
                processed_file
            ),
            ground_truth_files=[
                str(ground_truth_file)
            ],
        )

    assert "Invalid ground-truth CAN data" in str(
        error.value
    )


def test_invalid_processed_padding_is_rejected(
    tmp_path,
):
    row = make_processed_row(
        data=b"\x11",
    )

    row["byte_7"] = "99"

    processed_file = create_processed_file(
        tmp_path,
        rows=[
            row
        ],
    )

    builder = DatasetBuilder(
        output_directory=str(
            tmp_path / "datasets"
        ),
    )

    with pytest.raises(
        RuntimeError
    ) as error:
        builder.build(
            processed_file=str(
                processed_file
            ),
        )

    assert "Invalid processed CAN data" in str(
        error.value
    )


def test_processed_file_already_containing_label_is_rejected(
    tmp_path,
):
    header = (
        PROCESSED_HEADER
        + ["label"]
    )

    row = make_processed_row()
    row["label"] = "normal"

    processed_file = create_processed_file(
        tmp_path,
        rows=[
            row
        ],
        header=header,
    )

    builder = DatasetBuilder(
        output_directory=str(
            tmp_path / "datasets"
        ),
    )

    with pytest.raises(
        RuntimeError
    ) as error:
        builder.build(
            processed_file=str(
                processed_file
            ),
        )

    assert "already contains dataset column" in str(
        error.value
    )