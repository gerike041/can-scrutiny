import csv
from dataclasses import dataclass
from pathlib import Path

from can_scrutiny.experiments.training_data import (
    CaptureSeriesPlan,
    TrainingDataPlan,
)


@dataclass(frozen=True)
class CaptureValidationResult:
    """Validation result for one collected capture."""

    capture_id: str
    expected_label: str
    dataset_file: Path
    ground_truth_file: Path | None
    frame_count: int
    normal_count: int
    attack_count: int


@dataclass(frozen=True)
class TrainingDataValidationResult:
    """Summary of a complete training-data validation."""

    captures: tuple[CaptureValidationResult, ...]

    ml_capture_count: int
    replay_source_count: int
    total_frame_count: int
    total_attack_frame_count: int


class TrainingDataValidator:
    """
    Validate datasets produced by a TrainingDataPlan.

    Validation checks include:
    - expected dataset files exist,
    - datasets are non-empty,
    - capture IDs are correct,
    - labels match the expected scenario,
    - attack captures contain normal and attack traffic,
    - attack_run_id values are consistent,
    - ground-truth frame counts match attack labels.
    """

    REQUIRED_COLUMNS = {
        "capture_id",
        "label",
        "attack_run_id",
    }

    def __init__(
        self,
        dataset_directory: Path = Path("data/datasets"),
        ground_truth_directory: Path = Path("data/ground_truth"),
    ) -> None:
        self.dataset_directory = Path(dataset_directory)

        self.ground_truth_directory = Path(ground_truth_directory)

    def validate(
        self,
        plan: TrainingDataPlan,
    ) -> TrainingDataValidationResult:
        results: list[CaptureValidationResult] = []

        for capture_id in self._capture_ids(plan.normal):
            results.append(self._validate_normal_capture(capture_id))

        replay_source_count = 0

        for capture_id in self._capture_ids(plan.replay_sources):
            results.append(self._validate_normal_capture(capture_id))

            replay_source_count += 1

        for capture in plan.fuzzing:
            results.append(
                self._validate_attack_capture(
                    capture_id=(capture.capture_id),
                    attack_run_id=(capture.attack_run_id),
                    attack_label="fuzzing",
                )
            )

        for capture in plan.spoofing:
            results.append(
                self._validate_attack_capture(
                    capture_id=(capture.capture_id),
                    attack_run_id=(capture.attack_run_id),
                    attack_label="spoofing",
                )
            )

        for capture in plan.replay:
            results.append(
                self._validate_attack_capture(
                    capture_id=(capture.capture_id),
                    attack_run_id=(capture.attack_run_id),
                    attack_label="replay",
                )
            )

        ml_capture_count = (
            plan.normal.capture_count
            + len(plan.fuzzing)
            + len(plan.spoofing)
            + len(plan.replay)
        )

        return TrainingDataValidationResult(
            captures=tuple(results),
            ml_capture_count=(ml_capture_count),
            replay_source_count=(replay_source_count),
            total_frame_count=sum(result.frame_count for result in results),
            total_attack_frame_count=sum(result.attack_count for result in results),
        )

    def _validate_normal_capture(
        self,
        capture_id: str,
    ) -> CaptureValidationResult:
        dataset_file = self._dataset_file(capture_id)

        rows = self._read_dataset(dataset_file)

        self._validate_capture_ids(
            rows,
            capture_id,
        )

        labels = {row["label"] for row in rows}

        if labels != {"normal"}:
            raise ValueError(
                "Normal capture contains unexpected "
                f"labels: {capture_id}: "
                f"{sorted(labels)}"
            )

        non_empty_attack_run_ids = [
            row["attack_run_id"] for row in rows if row["attack_run_id"].strip()
        ]

        if non_empty_attack_run_ids:
            raise ValueError(
                "Normal capture contains attack_run_id " f"values: {capture_id}"
            )

        return CaptureValidationResult(
            capture_id=capture_id,
            expected_label="normal",
            dataset_file=dataset_file,
            ground_truth_file=None,
            frame_count=len(rows),
            normal_count=len(rows),
            attack_count=0,
        )

    def _validate_attack_capture(
        self,
        *,
        capture_id: str,
        attack_run_id: str,
        attack_label: str,
    ) -> CaptureValidationResult:
        dataset_file = self._dataset_file(capture_id)

        ground_truth_file = self.ground_truth_directory / f"{attack_run_id}.csv"

        rows = self._read_dataset(dataset_file)

        self._validate_capture_ids(
            rows,
            capture_id,
        )

        labels = {row["label"] for row in rows}

        expected_labels = {
            "normal",
            attack_label,
        }

        unexpected_labels = labels - expected_labels

        if unexpected_labels:
            raise ValueError(
                f"Capture '{capture_id}' contains "
                "unexpected labels: "
                f"{sorted(unexpected_labels)}"
            )

        if "normal" not in labels:
            raise ValueError(
                f"Attack capture '{capture_id}' " "contains no normal frames."
            )

        if attack_label not in labels:
            raise ValueError(
                f"Attack capture '{capture_id}' "
                f"contains no '{attack_label}' frames."
            )

        normal_rows = [row for row in rows if row["label"] == "normal"]

        attack_rows = [row for row in rows if row["label"] == attack_label]

        for row in normal_rows:
            if row["attack_run_id"].strip():
                raise ValueError(
                    f"Normal frame in '{capture_id}' " "contains an attack_run_id."
                )

        for row in attack_rows:
            actual_attack_run_id = row["attack_run_id"].strip()

            if actual_attack_run_id != attack_run_id:
                raise ValueError(
                    f"Attack frame in '{capture_id}' "
                    "contains an unexpected "
                    "attack_run_id: "
                    f"'{actual_attack_run_id}'."
                )

        ground_truth_count = self._ground_truth_row_count(ground_truth_file)

        attack_count = len(attack_rows)

        if attack_count != ground_truth_count:
            raise ValueError(
                f"Attack frame count does not match "
                f"ground truth for '{capture_id}': "
                f"dataset={attack_count}, "
                f"ground_truth={ground_truth_count}."
            )

        non_empty_attack_run_id_count = sum(
            1 for row in rows if row["attack_run_id"].strip()
        )

        if non_empty_attack_run_id_count != attack_count:
            raise ValueError(
                f"attack_run_id count does not match "
                f"attack frame count for "
                f"'{capture_id}': "
                f"attack_run_id="
                f"{non_empty_attack_run_id_count}, "
                f"attack={attack_count}."
            )

        return CaptureValidationResult(
            capture_id=capture_id,
            expected_label=attack_label,
            dataset_file=dataset_file,
            ground_truth_file=(ground_truth_file),
            frame_count=len(rows),
            normal_count=len(normal_rows),
            attack_count=attack_count,
        )

    def _read_dataset(
        self,
        dataset_file: Path,
    ) -> list[dict[str, str]]:
        if not dataset_file.exists():
            raise FileNotFoundError(
                "Training dataset does not exist: " f"{dataset_file}"
            )

        if not dataset_file.is_file():
            raise ValueError("Training dataset path is not a file: " f"{dataset_file}")

        with dataset_file.open(
            "r",
            encoding="utf-8",
            newline="",
        ) as file:
            reader = csv.DictReader(file)

            fieldnames = reader.fieldnames

            if fieldnames is None:
                raise ValueError("Training dataset has no header: " f"{dataset_file}")

            missing_columns = self.REQUIRED_COLUMNS - set(fieldnames)

            if missing_columns:
                raise ValueError(
                    "Training dataset is missing "
                    "required columns: "
                    f"{dataset_file}: "
                    f"{sorted(missing_columns)}"
                )

            rows = list(reader)

        if not rows:
            raise ValueError("Training dataset contains no " f"frames: {dataset_file}")

        return rows

    @staticmethod
    def _validate_capture_ids(
        rows: list[dict[str, str]],
        expected_capture_id: str,
    ) -> None:
        capture_ids = {row["capture_id"].strip() for row in rows}

        if capture_ids != {expected_capture_id}:
            raise ValueError(
                "Dataset contains unexpected "
                "capture IDs for "
                f"'{expected_capture_id}': "
                f"{sorted(capture_ids)}"
            )

    @staticmethod
    def _ground_truth_row_count(
        ground_truth_file: Path,
    ) -> int:
        if not ground_truth_file.exists():
            raise FileNotFoundError(
                "Ground-truth file does not exist: " f"{ground_truth_file}"
            )

        if not ground_truth_file.is_file():
            raise ValueError("Ground-truth path is not a file: " f"{ground_truth_file}")

        with ground_truth_file.open(
            "r",
            encoding="utf-8",
            newline="",
        ) as file:
            reader = csv.DictReader(file)

            if reader.fieldnames is None:
                raise ValueError(
                    "Ground-truth file has no header: " f"{ground_truth_file}"
                )

            row_count = sum(1 for _ in reader)

        if row_count <= 0:
            raise ValueError(
                "Ground-truth file contains no " f"frames: {ground_truth_file}"
            )

        return row_count

    def _dataset_file(
        self,
        capture_id: str,
    ) -> Path:
        return self.dataset_directory / f"{capture_id}_dataset.csv"

    @staticmethod
    def _capture_ids(
        series: CaptureSeriesPlan,
    ) -> list[str]:
        return [
            f"{series.prefix}_{index:03d}"
            for index in range(
                series.start_index,
                (series.start_index + series.capture_count),
            )
        ]
