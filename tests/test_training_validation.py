import csv
from pathlib import Path

import pytest

from can_scrutiny.experiments.training_data import (
    CaptureSeriesPlan,
    FuzzingCapturePlan,
    ReplayCapturePlan,
    SpoofingCapturePlan,
    TrainingDataPlan,
)
from can_scrutiny.experiments.training_validation import (
    TrainingDataValidator,
)


def write_dataset(
    path: Path,
    rows: list[dict[str, str]],
) -> None:
    path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    with path.open(
        "w",
        encoding="utf-8",
        newline="",
    ) as file:
        writer = csv.DictWriter(
            file,
            fieldnames=[
                "capture_id",
                "label",
                "attack_run_id",
            ],
        )

        writer.writeheader()
        writer.writerows(rows)


def write_ground_truth(
    path: Path,
    row_count: int,
) -> None:
    path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    with path.open(
        "w",
        encoding="utf-8",
        newline="",
    ) as file:
        writer = csv.DictWriter(
            file,
            fieldnames=[
                "timestamp",
                "arbitration_id",
            ],
        )

        writer.writeheader()

        for index in range(row_count):
            writer.writerow(
                {
                    "timestamp": str(index),
                    "arbitration_id": "0x244",
                }
            )


def create_plan() -> TrainingDataPlan:
    return TrainingDataPlan(
        normal=CaptureSeriesPlan(
            prefix="normal",
            capture_count=1,
            duration=60.0,
        ),
        replay_sources=CaptureSeriesPlan(
            prefix="replay_source",
            capture_count=1,
            duration=20.0,
        ),
        fuzzing=(
            FuzzingCapturePlan(
                capture_id="fuzzing_001",
                attack_run_id="fuzzing_run_001",
                duration=60.0,
                attack_start=10.0,
                attack_duration=20.0,
                interval=0.02,
                id_min=0,
                id_max=0x7FF,
                payload_length=8,
                seed=101,
            ),
        ),
        spoofing=(
            SpoofingCapturePlan(
                capture_id="spoofing_001",
                attack_run_id="spoofing_run_001",
                duration=60.0,
                attack_start=10.0,
                attack_duration=20.0,
                arbitration_id=0x244,
                data="FFFFFFFFFFFFFFFF",
                interval=0.1,
            ),
        ),
        replay=(
            ReplayCapturePlan(
                capture_id="replay_001",
                attack_run_id="replay_run_001",
                source_capture_id="replay_source_001",
                duration=60.0,
                attack_start=10.0,
                speed=1.0,
            ),
        ),
    )


def test_training_data_validator_accepts_valid_data(
    tmp_path: Path,
):
    dataset_directory = tmp_path / "datasets"

    ground_truth_directory = tmp_path / "ground_truth"

    write_dataset(
        dataset_directory / "normal_001_dataset.csv",
        [
            {
                "capture_id": "normal_001",
                "label": "normal",
                "attack_run_id": "",
            },
            {
                "capture_id": "normal_001",
                "label": "normal",
                "attack_run_id": "",
            },
        ],
    )

    write_dataset(
        dataset_directory / "replay_source_001_dataset.csv",
        [
            {
                "capture_id": "replay_source_001",
                "label": "normal",
                "attack_run_id": "",
            },
        ],
    )

    write_dataset(
        dataset_directory / "fuzzing_001_dataset.csv",
        [
            {
                "capture_id": "fuzzing_001",
                "label": "normal",
                "attack_run_id": "",
            },
            {
                "capture_id": "fuzzing_001",
                "label": "fuzzing",
                "attack_run_id": ("fuzzing_run_001"),
            },
            {
                "capture_id": "fuzzing_001",
                "label": "fuzzing",
                "attack_run_id": ("fuzzing_run_001"),
            },
        ],
    )

    write_ground_truth(
        ground_truth_directory / "fuzzing_run_001.csv",
        row_count=2,
    )

    write_dataset(
        dataset_directory / "spoofing_001_dataset.csv",
        [
            {
                "capture_id": "spoofing_001",
                "label": "normal",
                "attack_run_id": "",
            },
            {
                "capture_id": "spoofing_001",
                "label": "spoofing",
                "attack_run_id": ("spoofing_run_001"),
            },
        ],
    )

    write_ground_truth(
        ground_truth_directory / "spoofing_run_001.csv",
        row_count=1,
    )

    write_dataset(
        dataset_directory / "replay_001_dataset.csv",
        [
            {
                "capture_id": "replay_001",
                "label": "normal",
                "attack_run_id": "",
            },
            {
                "capture_id": "replay_001",
                "label": "replay",
                "attack_run_id": ("replay_run_001"),
            },
            {
                "capture_id": "replay_001",
                "label": "replay",
                "attack_run_id": ("replay_run_001"),
            },
            {
                "capture_id": "replay_001",
                "label": "replay",
                "attack_run_id": ("replay_run_001"),
            },
        ],
    )

    write_ground_truth(
        ground_truth_directory / "replay_run_001.csv",
        row_count=3,
    )

    validator = TrainingDataValidator(
        dataset_directory=(dataset_directory),
        ground_truth_directory=(ground_truth_directory),
    )

    result = validator.validate(create_plan())

    assert len(result.captures) == 5

    assert result.ml_capture_count == 4

    assert result.replay_source_count == 1

    assert result.total_frame_count == 12

    assert result.total_attack_frame_count == 6


def test_training_data_validator_rejects_missing_dataset(
    tmp_path: Path,
):
    validator = TrainingDataValidator(
        dataset_directory=(tmp_path / "datasets"),
        ground_truth_directory=(tmp_path / "ground_truth"),
    )

    with pytest.raises(
        FileNotFoundError,
        match="Training dataset does not exist",
    ):
        validator.validate(create_plan())


def test_training_data_validator_rejects_empty_dataset(
    tmp_path: Path,
):
    dataset_directory = tmp_path / "datasets"

    dataset_file = dataset_directory / "normal_001_dataset.csv"

    dataset_file.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    dataset_file.write_text(
        "capture_id,label,attack_run_id\n",
        encoding="utf-8",
    )

    validator = TrainingDataValidator(
        dataset_directory=(dataset_directory),
        ground_truth_directory=(tmp_path / "ground_truth"),
    )

    with pytest.raises(
        ValueError,
        match="contains no frames",
    ):
        validator.validate(create_plan())


def test_training_data_validator_rejects_wrong_normal_label(
    tmp_path: Path,
):
    dataset_directory = tmp_path / "datasets"

    write_dataset(
        dataset_directory / "normal_001_dataset.csv",
        [
            {
                "capture_id": "normal_001",
                "label": "fuzzing",
                "attack_run_id": "",
            },
        ],
    )

    validator = TrainingDataValidator(
        dataset_directory=(dataset_directory),
        ground_truth_directory=(tmp_path / "ground_truth"),
    )

    with pytest.raises(
        ValueError,
        match="unexpected labels",
    ):
        validator.validate(create_plan())


def test_training_data_validator_rejects_attack_run_id_in_normal_capture(
    tmp_path: Path,
):
    dataset_directory = tmp_path / "datasets"

    write_dataset(
        dataset_directory / "normal_001_dataset.csv",
        [
            {
                "capture_id": "normal_001",
                "label": "normal",
                "attack_run_id": ("unexpected_run"),
            },
        ],
    )

    validator = TrainingDataValidator(
        dataset_directory=(dataset_directory),
        ground_truth_directory=(tmp_path / "ground_truth"),
    )

    with pytest.raises(
        ValueError,
        match="contains attack_run_id",
    ):
        validator.validate(create_plan())


def test_training_data_validator_rejects_wrong_capture_id(
    tmp_path: Path,
):
    dataset_directory = tmp_path / "datasets"

    write_dataset(
        dataset_directory / "normal_001_dataset.csv",
        [
            {
                "capture_id": "wrong_capture",
                "label": "normal",
                "attack_run_id": "",
            },
        ],
    )

    validator = TrainingDataValidator(
        dataset_directory=(dataset_directory),
        ground_truth_directory=(tmp_path / "ground_truth"),
    )

    with pytest.raises(
        ValueError,
        match="unexpected capture IDs",
    ):
        validator.validate(create_plan())


def test_training_data_validator_rejects_missing_attack_label(
    tmp_path: Path,
):
    dataset_directory = tmp_path / "datasets"

    ground_truth_directory = tmp_path / "ground_truth"

    write_dataset(
        dataset_directory / "normal_001_dataset.csv",
        [
            {
                "capture_id": "normal_001",
                "label": "normal",
                "attack_run_id": "",
            },
        ],
    )

    write_dataset(
        dataset_directory / "replay_source_001_dataset.csv",
        [
            {
                "capture_id": "replay_source_001",
                "label": "normal",
                "attack_run_id": "",
            },
        ],
    )

    write_dataset(
        dataset_directory / "fuzzing_001_dataset.csv",
        [
            {
                "capture_id": "fuzzing_001",
                "label": "normal",
                "attack_run_id": "",
            },
        ],
    )

    validator = TrainingDataValidator(
        dataset_directory=(dataset_directory),
        ground_truth_directory=(ground_truth_directory),
    )

    with pytest.raises(
        ValueError,
        match="contains no 'fuzzing' frames",
    ):
        validator.validate(create_plan())


def test_training_data_validator_rejects_missing_normal_frames_in_attack_capture(
    tmp_path: Path,
):
    dataset_directory = tmp_path / "datasets"

    ground_truth_directory = tmp_path / "ground_truth"

    write_dataset(
        dataset_directory / "normal_001_dataset.csv",
        [
            {
                "capture_id": "normal_001",
                "label": "normal",
                "attack_run_id": "",
            },
        ],
    )

    write_dataset(
        dataset_directory / "replay_source_001_dataset.csv",
        [
            {
                "capture_id": "replay_source_001",
                "label": "normal",
                "attack_run_id": "",
            },
        ],
    )

    write_dataset(
        dataset_directory / "fuzzing_001_dataset.csv",
        [
            {
                "capture_id": "fuzzing_001",
                "label": "fuzzing",
                "attack_run_id": ("fuzzing_run_001"),
            },
        ],
    )

    write_ground_truth(
        ground_truth_directory / "fuzzing_run_001.csv",
        row_count=1,
    )

    validator = TrainingDataValidator(
        dataset_directory=(dataset_directory),
        ground_truth_directory=(ground_truth_directory),
    )

    with pytest.raises(
        ValueError,
        match="contains no normal frames",
    ):
        validator.validate(create_plan())


def test_training_data_validator_rejects_wrong_attack_run_id(
    tmp_path: Path,
):
    dataset_directory = tmp_path / "datasets"

    ground_truth_directory = tmp_path / "ground_truth"

    write_dataset(
        dataset_directory / "normal_001_dataset.csv",
        [
            {
                "capture_id": "normal_001",
                "label": "normal",
                "attack_run_id": "",
            },
        ],
    )

    write_dataset(
        dataset_directory / "replay_source_001_dataset.csv",
        [
            {
                "capture_id": "replay_source_001",
                "label": "normal",
                "attack_run_id": "",
            },
        ],
    )

    write_dataset(
        dataset_directory / "fuzzing_001_dataset.csv",
        [
            {
                "capture_id": "fuzzing_001",
                "label": "normal",
                "attack_run_id": "",
            },
            {
                "capture_id": "fuzzing_001",
                "label": "fuzzing",
                "attack_run_id": ("wrong_run"),
            },
        ],
    )

    write_ground_truth(
        ground_truth_directory / "fuzzing_run_001.csv",
        row_count=1,
    )

    validator = TrainingDataValidator(
        dataset_directory=(dataset_directory),
        ground_truth_directory=(ground_truth_directory),
    )

    with pytest.raises(
        ValueError,
        match="unexpected attack_run_id",
    ):
        validator.validate(create_plan())


def test_training_data_validator_rejects_missing_ground_truth(
    tmp_path: Path,
):
    dataset_directory = tmp_path / "datasets"

    write_dataset(
        dataset_directory / "normal_001_dataset.csv",
        [
            {
                "capture_id": "normal_001",
                "label": "normal",
                "attack_run_id": "",
            },
        ],
    )

    write_dataset(
        dataset_directory / "replay_source_001_dataset.csv",
        [
            {
                "capture_id": "replay_source_001",
                "label": "normal",
                "attack_run_id": "",
            },
        ],
    )

    write_dataset(
        dataset_directory / "fuzzing_001_dataset.csv",
        [
            {
                "capture_id": "fuzzing_001",
                "label": "normal",
                "attack_run_id": "",
            },
            {
                "capture_id": "fuzzing_001",
                "label": "fuzzing",
                "attack_run_id": ("fuzzing_run_001"),
            },
        ],
    )

    validator = TrainingDataValidator(
        dataset_directory=(dataset_directory),
        ground_truth_directory=(tmp_path / "ground_truth"),
    )

    with pytest.raises(
        FileNotFoundError,
        match="Ground-truth file does not exist",
    ):
        validator.validate(create_plan())


def test_training_data_validator_rejects_ground_truth_count_mismatch(
    tmp_path: Path,
):
    dataset_directory = tmp_path / "datasets"

    ground_truth_directory = tmp_path / "ground_truth"

    write_dataset(
        dataset_directory / "normal_001_dataset.csv",
        [
            {
                "capture_id": "normal_001",
                "label": "normal",
                "attack_run_id": "",
            },
        ],
    )

    write_dataset(
        dataset_directory / "replay_source_001_dataset.csv",
        [
            {
                "capture_id": "replay_source_001",
                "label": "normal",
                "attack_run_id": "",
            },
        ],
    )

    write_dataset(
        dataset_directory / "fuzzing_001_dataset.csv",
        [
            {
                "capture_id": "fuzzing_001",
                "label": "normal",
                "attack_run_id": "",
            },
            {
                "capture_id": "fuzzing_001",
                "label": "fuzzing",
                "attack_run_id": ("fuzzing_run_001"),
            },
            {
                "capture_id": "fuzzing_001",
                "label": "fuzzing",
                "attack_run_id": ("fuzzing_run_001"),
            },
        ],
    )

    write_ground_truth(
        ground_truth_directory / "fuzzing_run_001.csv",
        row_count=1,
    )

    validator = TrainingDataValidator(
        dataset_directory=(dataset_directory),
        ground_truth_directory=(ground_truth_directory),
    )

    with pytest.raises(
        ValueError,
        match="does not match ground truth",
    ):
        validator.validate(create_plan())


def test_training_data_validator_rejects_missing_required_column(
    tmp_path: Path,
):
    dataset_directory = tmp_path / "datasets"

    dataset_file = dataset_directory / "normal_001_dataset.csv"

    dataset_file.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    dataset_file.write_text(
        "capture_id,label\n" "normal_001,normal\n",
        encoding="utf-8",
    )

    validator = TrainingDataValidator(
        dataset_directory=(dataset_directory),
        ground_truth_directory=(tmp_path / "ground_truth"),
    )

    with pytest.raises(
        ValueError,
        match="missing required columns",
    ):
        validator.validate(create_plan())
