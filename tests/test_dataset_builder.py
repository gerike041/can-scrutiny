import csv
from pathlib import Path

import pytest

from can_scrutiny.dataset.builder import (
    DatasetBuilder,
)

BASE_PROCESSED_FIELDS = [
    "timestamp",
    "relative_time",
    "arbitration_id",
    "is_extended_id",
    "dlc",
    "byte_0",
    "byte_1",
    "byte_2",
    "byte_3",
    "byte_4",
    "byte_5",
    "byte_6",
    "byte_7",
    "inter_arrival_time",
    "id_inter_arrival_time",
    "same_payload_as_previous_id",
    "changed_byte_count",
    "channel",
    "capture_id",
    "scenario",
]


HISTORY_FEATURES = {
    "payload_repeat_count_last_20": "3",
    "payload_unique_ratio_last_20": "0.25",
    "id_seen_before": "1",
    "id_count_last_100": "17",
}


GROUND_TRUTH_FIELDS = [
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
    *,
    timestamp=1.0,
    relative_time=0.0,
    arbitration_id=0x244,
    is_extended_id=False,
    payload=None,
    dlc=None,
    channel="vcan0",
    capture_id="capture_001",
    scenario="normal",
    extra=None,
):
    if payload is None:
        payload = bytes(
            [
                1,
                2,
                3,
                4,
                5,
                6,
                7,
                8,
            ]
        )

    if dlc is None:
        dlc = len(payload)

    padded = list(payload)

    padded.extend([0] * (8 - len(padded)))

    row = {
        "timestamp": str(timestamp),
        "relative_time": str(relative_time),
        "arbitration_id": str(arbitration_id),
        "is_extended_id": str(is_extended_id),
        "dlc": str(dlc),
        "byte_0": str(padded[0]),
        "byte_1": str(padded[1]),
        "byte_2": str(padded[2]),
        "byte_3": str(padded[3]),
        "byte_4": str(padded[4]),
        "byte_5": str(padded[5]),
        "byte_6": str(padded[6]),
        "byte_7": str(padded[7]),
        "inter_arrival_time": "0.01",
        "id_inter_arrival_time": "0.02",
        "same_payload_as_previous_id": "0",
        "changed_byte_count": "2",
        "channel": channel,
        "capture_id": capture_id,
        "scenario": scenario,
    }

    if extra:
        row.update(extra)

    return row


def make_ground_truth_row(
    *,
    timestamp=1.0,
    attack_run_id="attack_001",
    capture_id="capture_001",
    attack_type="spoofing",
    sequence_number=0,
    arbitration_id=0x244,
    is_extended_id=False,
    payload=None,
    channel="vcan0",
):
    if payload is None:
        payload = bytes(
            [
                1,
                2,
                3,
                4,
                5,
                6,
                7,
                8,
            ]
        )

    return {
        "timestamp": str(timestamp),
        "attack_run_id": attack_run_id,
        "capture_id": capture_id,
        "attack_type": attack_type,
        "sequence_number": str(sequence_number),
        "arbitration_id": str(arbitration_id),
        "is_extended_id": str(is_extended_id),
        "dlc": str(len(payload)),
        "data": payload.hex().upper(),
        "channel": channel,
    }


def write_processed(
    path: Path,
    rows,
):
    rows = list(rows)

    if not rows:
        raise ValueError("Use write_empty_processed " "for an empty processed file.")

    fieldnames = list(rows[0].keys())

    with path.open(
        "w",
        encoding="utf-8",
        newline="",
    ) as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=fieldnames,
        )

        writer.writeheader()

        writer.writerows(rows)


def write_empty_processed(
    path: Path,
):
    with path.open(
        "w",
        encoding="utf-8",
        newline="",
    ) as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=(BASE_PROCESSED_FIELDS),
        )

        writer.writeheader()


def write_ground_truth(
    path: Path,
    rows,
):
    with path.open(
        "w",
        encoding="utf-8",
        newline="",
    ) as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=(GROUND_TRUTH_FIELDS),
        )

        writer.writeheader()

        writer.writerows(rows)


def read_dataset(
    path: Path,
):
    with path.open(
        "r",
        encoding="utf-8",
        newline="",
    ) as handle:
        reader = csv.DictReader(handle)

        return (
            list(reader.fieldnames or []),
            list(reader),
        )


def test_legacy_processed_schema_is_supported(
    tmp_path,
):
    processed = tmp_path / "normal_001_features.csv"

    write_processed(
        processed,
        [
            make_processed_row(
                capture_id="normal_001",
                scenario="normal",
            )
        ],
    )

    builder = DatasetBuilder(output_directory=tmp_path / "datasets")

    output = builder.build(processed)

    fieldnames, rows = read_dataset(output)

    assert len(rows) == 1

    assert rows[0]["label"] == "normal"

    assert rows[0]["attack_run_id"] == ""

    assert fieldnames[-2:] == [
        "label",
        "attack_run_id",
    ]


def test_history_features_are_preserved(
    tmp_path,
):
    processed = tmp_path / "capture_001_features.csv"

    write_processed(
        processed,
        [make_processed_row(extra=(HISTORY_FEATURES))],
    )

    output = DatasetBuilder(output_directory=(tmp_path / "datasets")).build(processed)

    _, rows = read_dataset(output)

    for (
        feature_name,
        value,
    ) in HISTORY_FEATURES.items():
        assert rows[0][feature_name] == value


def test_unknown_future_feature_is_preserved(
    tmp_path,
):
    processed = tmp_path / "capture_001_features.csv"

    write_processed(
        processed,
        [make_processed_row(extra={"future_feature_001": "123.456"})],
    )

    output = DatasetBuilder(output_directory=(tmp_path / "datasets")).build(processed)

    fieldnames, rows = read_dataset(output)

    assert "future_feature_001" in fieldnames

    assert rows[0]["future_feature_001"] == "123.456"


def test_scenario_does_not_define_label(
    tmp_path,
):
    processed = tmp_path / "capture_001_features.csv"

    write_processed(
        processed,
        [make_processed_row(scenario="spoofing")],
    )

    output = DatasetBuilder(output_directory=(tmp_path / "datasets")).build(processed)

    _, rows = read_dataset(output)

    assert rows[0]["scenario"] == "spoofing"

    assert rows[0]["label"] == "normal"


def test_matching_ground_truth_labels_attack_frame(
    tmp_path,
):
    processed = tmp_path / "capture_001_features.csv"

    ground_truth = tmp_path / "spoof_001.csv"

    payload = bytes.fromhex("AA55AA55AA55AA55")

    write_processed(
        processed,
        [
            make_processed_row(
                timestamp=10.0,
                payload=payload,
                capture_id=("capture_001"),
                scenario="spoofing",
            )
        ],
    )

    write_ground_truth(
        ground_truth,
        [
            make_ground_truth_row(
                timestamp=10.0,
                payload=payload,
                capture_id=("capture_001"),
                attack_run_id=("spoof_001"),
                attack_type=("spoofing"),
            )
        ],
    )

    output = DatasetBuilder(output_directory=(tmp_path / "datasets")).build(
        processed_file=processed,
        ground_truth_files=[ground_truth],
    )

    _, rows = read_dataset(output)

    assert rows[0]["label"] == "spoofing"

    assert rows[0]["attack_run_id"] == "spoof_001"


def test_only_matched_frame_receives_attack_label(
    tmp_path,
):
    processed = tmp_path / "capture_001_features.csv"

    ground_truth = tmp_path / "fuzz_001.csv"

    normal_payload = bytes.fromhex("0102030405060708")

    attack_payload = bytes.fromhex("FFFFFFFFFFFFFFFF")

    write_processed(
        processed,
        [
            make_processed_row(
                timestamp=1.0,
                relative_time=0.0,
                payload=normal_payload,
                capture_id=("capture_001"),
                scenario="fuzzing",
            ),
            make_processed_row(
                timestamp=2.0,
                relative_time=1.0,
                payload=attack_payload,
                capture_id=("capture_001"),
                scenario="fuzzing",
            ),
        ],
    )

    write_ground_truth(
        ground_truth,
        [
            make_ground_truth_row(
                timestamp=2.0,
                payload=attack_payload,
                capture_id=("capture_001"),
                attack_run_id=("fuzz_001"),
                attack_type="fuzzing",
            )
        ],
    )

    output = DatasetBuilder(output_directory=(tmp_path / "datasets")).build(
        processed,
        [ground_truth],
    )

    _, rows = read_dataset(output)

    assert rows[0]["label"] == "normal"

    assert rows[1]["label"] == "fuzzing"

    assert rows[1]["attack_run_id"] == "fuzz_001"


def test_multiple_ground_truth_files_are_supported(
    tmp_path,
):
    processed = tmp_path / "capture_007_features.csv"

    fuzz_gt = tmp_path / "fuzz_007.csv"

    spoof_gt = tmp_path / "spoof_003.csv"

    normal_payload = bytes.fromhex("0101010101010101")

    fuzz_payload = bytes.fromhex("0202020202020202")

    spoof_payload = bytes.fromhex("0303030303030303")

    write_processed(
        processed,
        [
            make_processed_row(
                timestamp=1.0,
                payload=normal_payload,
                capture_id="capture_007",
            ),
            make_processed_row(
                timestamp=2.0,
                payload=fuzz_payload,
                capture_id="capture_007",
            ),
            make_processed_row(
                timestamp=3.0,
                payload=spoof_payload,
                capture_id="capture_007",
            ),
        ],
    )

    write_ground_truth(
        fuzz_gt,
        [
            make_ground_truth_row(
                timestamp=2.0,
                payload=fuzz_payload,
                capture_id="capture_007",
                attack_run_id="fuzz_007",
                attack_type="fuzzing",
            )
        ],
    )

    write_ground_truth(
        spoof_gt,
        [
            make_ground_truth_row(
                timestamp=3.0,
                payload=spoof_payload,
                capture_id="capture_007",
                attack_run_id="spoof_003",
                attack_type="spoofing",
            )
        ],
    )

    output = DatasetBuilder(output_directory=(tmp_path / "datasets")).build(
        processed,
        [
            fuzz_gt,
            spoof_gt,
        ],
    )

    _, rows = read_dataset(output)

    assert [row["label"] for row in rows] == [
        "normal",
        "fuzzing",
        "spoofing",
    ]


def test_default_output_filename(
    tmp_path,
):
    processed = tmp_path / "capture_123_features.csv"

    write_processed(
        processed,
        [make_processed_row(capture_id=("capture_123"))],
    )

    output_directory = tmp_path / "datasets"

    output = DatasetBuilder(output_directory=(output_directory)).build(processed)

    assert output == (output_directory / "capture_123_dataset.csv")

    assert output.is_file()


def test_custom_output_file(
    tmp_path,
):
    processed = tmp_path / "capture_001_features.csv"

    write_processed(
        processed,
        [make_processed_row()],
    )

    custom = tmp_path / "custom" / "dataset.csv"

    output = DatasetBuilder().build(
        processed_file=processed,
        output_file=custom,
    )

    assert output == custom
    assert custom.is_file()


def test_existing_output_is_not_overwritten(
    tmp_path,
):
    processed = tmp_path / "capture_001_features.csv"

    output = tmp_path / "dataset.csv"

    write_processed(
        processed,
        [make_processed_row()],
    )

    output.write_text(
        "existing",
        encoding="utf-8",
    )

    with pytest.raises(RuntimeError) as error:
        DatasetBuilder().build(
            processed,
            output_file=output,
        )

    assert "already exists" in str(error.value)

    assert output.read_text(encoding="utf-8") == "existing"


def test_missing_processed_file_is_rejected(
    tmp_path,
):
    with pytest.raises(RuntimeError) as error:
        DatasetBuilder().build(tmp_path / "missing.csv")

    assert "does not exist" in str(error.value)


def test_missing_required_processed_column_is_rejected(
    tmp_path,
):
    processed = tmp_path / "capture_001_features.csv"

    row = make_processed_row()

    del row["channel"]

    write_processed(
        processed,
        [row],
    )

    with pytest.raises(ValueError) as error:
        DatasetBuilder().build(
            processed,
            output_file=(tmp_path / "dataset.csv"),
        )

    assert "channel" in str(error.value)


def test_empty_processed_file_is_rejected(
    tmp_path,
):
    processed = tmp_path / "capture_001_features.csv"

    write_empty_processed(processed)

    with pytest.raises(ValueError) as error:
        DatasetBuilder().build(
            processed,
            output_file=(tmp_path / "dataset.csv"),
        )

    assert "no CAN frames" in str(error.value)


def test_multiple_capture_ids_are_rejected(
    tmp_path,
):
    processed = tmp_path / "capture_features.csv"

    write_processed(
        processed,
        [
            make_processed_row(
                capture_id="capture_001",
            ),
            make_processed_row(
                timestamp=2.0,
                capture_id="capture_002",
            ),
        ],
    )

    with pytest.raises(ValueError) as error:
        DatasetBuilder().build(
            processed,
            output_file=(tmp_path / "dataset.csv"),
        )

    assert "exactly one capture_id" in str(error.value)


def test_invalid_dlc_is_rejected(
    tmp_path,
):
    processed = tmp_path / "capture_001_features.csv"

    row = make_processed_row()

    row["dlc"] = "9"

    write_processed(
        processed,
        [row],
    )

    with pytest.raises(ValueError) as error:
        DatasetBuilder().build(
            processed,
            output_file=(tmp_path / "dataset.csv"),
        )

    assert "DLC" in str(error.value)


def test_non_zero_padding_outside_dlc_is_rejected(
    tmp_path,
):
    processed = tmp_path / "capture_001_features.csv"

    row = make_processed_row(
        payload=bytes(
            [
                1,
                2,
            ]
        ),
        dlc=2,
    )

    row["byte_2"] = "99"

    write_processed(
        processed,
        [row],
    )

    with pytest.raises(ValueError) as error:
        DatasetBuilder().build(
            processed,
            output_file=(tmp_path / "dataset.csv"),
        )

    assert "padding" in str(error.value)


def test_missing_ground_truth_file_is_rejected(
    tmp_path,
):
    processed = tmp_path / "capture_001_features.csv"

    write_processed(
        processed,
        [make_processed_row()],
    )

    with pytest.raises(RuntimeError) as error:
        DatasetBuilder().build(
            processed,
            [tmp_path / "missing_gt.csv"],
            output_file=(tmp_path / "dataset.csv"),
        )

    assert "Ground Truth file does not exist" in str(error.value)


def test_ground_truth_capture_id_mismatch_is_rejected(
    tmp_path,
):
    processed = tmp_path / "capture_001_features.csv"

    ground_truth = tmp_path / "attack.csv"

    write_processed(
        processed,
        [
            make_processed_row(
                capture_id="capture_001",
            )
        ],
    )

    write_ground_truth(
        ground_truth,
        [
            make_ground_truth_row(
                capture_id="capture_999",
            )
        ],
    )

    with pytest.raises(ValueError) as error:
        DatasetBuilder().build(
            processed,
            [ground_truth],
            output_file=(tmp_path / "dataset.csv"),
        )

    assert "does not match" in str(error.value)


def test_duplicate_ground_truth_paths_are_rejected(
    tmp_path,
):
    processed = tmp_path / "capture_001_features.csv"

    ground_truth = tmp_path / "attack.csv"

    write_processed(
        processed,
        [make_processed_row()],
    )

    write_ground_truth(
        ground_truth,
        [make_ground_truth_row()],
    )

    with pytest.raises(ValueError) as error:
        DatasetBuilder().build(
            processed,
            [
                ground_truth,
                ground_truth,
            ],
            output_file=(tmp_path / "dataset.csv"),
        )

    assert "unique" in str(error.value)


def test_duplicate_ground_truth_sequence_is_rejected(
    tmp_path,
):
    processed = tmp_path / "capture_001_features.csv"

    gt_one = tmp_path / "attack_1.csv"

    gt_two = tmp_path / "attack_2.csv"

    write_processed(
        processed,
        [make_processed_row()],
    )

    write_ground_truth(
        gt_one,
        [
            make_ground_truth_row(
                attack_run_id=("attack_001"),
                sequence_number=0,
            )
        ],
    )

    write_ground_truth(
        gt_two,
        [
            make_ground_truth_row(
                attack_run_id=("attack_001"),
                sequence_number=0,
            )
        ],
    )

    with pytest.raises(ValueError) as error:
        DatasetBuilder().build(
            processed,
            [
                gt_one,
                gt_two,
            ],
            output_file=(tmp_path / "dataset.csv"),
        )

    assert "Duplicate Ground Truth" in str(error.value)


def test_invalid_attack_type_is_rejected(
    tmp_path,
):
    processed = tmp_path / "capture_001_features.csv"

    ground_truth = tmp_path / "attack.csv"

    write_processed(
        processed,
        [make_processed_row()],
    )

    write_ground_truth(
        ground_truth,
        [make_ground_truth_row(attack_type=("invalid"))],
    )

    with pytest.raises(ValueError) as error:
        DatasetBuilder().build(
            processed,
            [ground_truth],
            output_file=(tmp_path / "dataset.csv"),
        )

    assert "Unsupported" in str(error.value)


def test_ground_truth_payload_length_must_match_dlc(
    tmp_path,
):
    processed = tmp_path / "capture_001_features.csv"

    ground_truth = tmp_path / "attack.csv"

    write_processed(
        processed,
        [make_processed_row()],
    )

    row = make_ground_truth_row()

    row["dlc"] = "8"

    row["data"] = "AABBCC"

    write_ground_truth(
        ground_truth,
        [row],
    )

    with pytest.raises(ValueError) as error:
        DatasetBuilder().build(
            processed,
            [ground_truth],
            output_file=(tmp_path / "dataset.csv"),
        )

    assert "payload length" in str(error.value)


def test_unmatched_ground_truth_fails_without_partial_output(
    tmp_path,
):
    processed = tmp_path / "capture_001_features.csv"

    ground_truth = tmp_path / "attack.csv"

    output = tmp_path / "dataset.csv"

    write_processed(
        processed,
        [make_processed_row(payload=bytes.fromhex("AAAAAAAAAAAAAAAA"))],
    )

    write_ground_truth(
        ground_truth,
        [make_ground_truth_row(payload=bytes.fromhex("BBBBBBBBBBBBBBBB"))],
    )

    with pytest.raises(RuntimeError):
        DatasetBuilder().build(
            processed,
            [ground_truth],
            output_file=output,
        )

    assert not output.exists()


@pytest.mark.parametrize(
    "timestamp_tolerance",
    [
        -0.001,
        float("nan"),
        float("inf"),
    ],
)
def test_invalid_timestamp_tolerance_is_rejected(
    timestamp_tolerance,
):
    with pytest.raises(ValueError):
        DatasetBuilder(timestamp_tolerance=(timestamp_tolerance))
