from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from can_scrutiny.ml.hybrid_predictor import (
    HYBRID_FEATURE_COLUMNS,
)
from can_scrutiny.ml.hybrid_trainer import (
    LABEL_TO_ID,
    HybridTrainer,
)


@dataclass(frozen=True)
class HybridTrainingRunResult:
    """
    Summary of one production hybrid training run.
    """

    manifest_file: Path
    capture_ids: tuple[str, ...]
    dataset_files: tuple[Path, ...]

    training_frames: int
    attack_training_frames: int

    stage1_model_file: Path
    stage2_model_file: Path


class HybridTrainingRunner:
    """
    Load the training split and execute production hybrid training.

    Only captures belonging to the manifest's training split are used.

    Validation, test and challenge captures are intentionally excluded
    from model fitting.
    """

    def __init__(
        self,
        dataset_directory: str | Path = "data/datasets",
        trainer: HybridTrainer | None = None,
    ) -> None:
        self.dataset_directory = Path(dataset_directory)

        self.trainer = trainer if trainer is not None else HybridTrainer()

    def run(
        self,
        manifest_file: str | Path,
        output_directory: str | Path,
        overwrite: bool = False,
    ) -> HybridTrainingRunResult:
        """
        Train the two-stage hybrid model using the manifest train split.
        """

        manifest_path = Path(manifest_file)

        capture_ids = self._load_training_capture_ids(manifest_path)

        (
            X,
            y,
            dataset_files,
        ) = self._load_training_data(capture_ids)

        training_result = self.trainer.train(
            X,
            y,
        )

        (
            stage1_model_file,
            stage2_model_file,
        ) = self.trainer.save_models(
            result=training_result,
            output_directory=output_directory,
            overwrite=overwrite,
        )

        return HybridTrainingRunResult(
            manifest_file=manifest_path,
            capture_ids=tuple(capture_ids),
            dataset_files=tuple(dataset_files),
            training_frames=(training_result.training_frames),
            attack_training_frames=(training_result.attack_training_frames),
            stage1_model_file=stage1_model_file,
            stage2_model_file=stage2_model_file,
        )

    def _load_training_capture_ids(
        self,
        manifest_path: Path,
    ) -> list[str]:
        if not manifest_path.is_file():
            raise FileNotFoundError(
                "Split manifest does not exist: " f"{manifest_path}"
            )

        try:
            with manifest_path.open(
                "r",
                encoding="utf-8",
            ) as handle:
                manifest = json.load(handle)

        except json.JSONDecodeError as error:
            raise ValueError("Split manifest is not valid JSON.") from error

        if not isinstance(
            manifest,
            dict,
        ):
            raise ValueError("Split manifest root must be an object.")

        if "train" not in manifest:
            raise ValueError("Split manifest does not contain " "a train split.")

        capture_ids = self._parse_split(manifest["train"])

        if not capture_ids:
            raise ValueError("Training split must contain " "at least one capture.")

        duplicates = self._find_duplicates(capture_ids)

        if duplicates:
            raise ValueError(
                "Training split contains duplicate "
                "capture IDs: " + ", ".join(duplicates)
            )

        return capture_ids

    def _parse_split(
        self,
        split: Any,
    ) -> list[str]:
        """
        Parse supported manifest split representations.

        Supported:

        "train": [
            "normal_001",
            "fuzzing_001"
        ]

        or class-grouped:

        "train": {
            "normal": [...],
            "fuzzing": [...],
            "replay": [...],
            "spoofing": [...]
        }

        Individual entries may also be objects containing capture_id.
        """

        if isinstance(
            split,
            list,
        ):
            return [self._parse_capture_entry(entry) for entry in split]

        if isinstance(
            split,
            dict,
        ):
            capture_ids: list[str] = []

            for value in split.values():
                if not isinstance(
                    value,
                    list,
                ):
                    raise ValueError(
                        "Class-grouped training split " "values must be lists."
                    )

                capture_ids.extend(self._parse_capture_entry(entry) for entry in value)

            return capture_ids

        raise ValueError(
            "Training split must be a list " "or an object containing lists."
        )

    @staticmethod
    def _parse_capture_entry(
        entry: Any,
    ) -> str:
        """
        Convert a manifest entry into a capture ID.

        Supported examples:

            normal_001

            data/datasets/normal_001_dataset.csv

            {"capture_id": "normal_001"}
        """

        if isinstance(
            entry,
            str,
        ):
            value = entry.strip()

        elif isinstance(
            entry,
            dict,
        ):
            value = entry.get("capture_id")

            if not isinstance(
                value,
                str,
            ):
                raise ValueError(
                    "Training split object entries " "must contain capture_id."
                )

            value = value.strip()

        else:
            raise ValueError(
                "Training split entries must be "
                "capture IDs, dataset paths, "
                "or capture objects."
            )

        if not value:
            raise ValueError("Training capture ID must not be empty.")

        # The real v2 split manifest stores dataset paths:
        #
        # data/datasets/normal_001_dataset.csv
        #
        # Convert these back into:
        #
        # normal_001
        if value.lower().endswith(".csv"):
            stem = Path(value).stem

            if not stem.endswith("_dataset"):
                raise ValueError(
                    "Dataset path in training split "
                    "must end with '_dataset.csv': "
                    f"{value}"
                )

            capture_id = stem.removesuffix("_dataset")

        else:
            capture_id = value

        if not capture_id:
            raise ValueError("Training capture ID must not be empty.")

        return capture_id

    def _load_training_data(
        self,
        capture_ids: list[str],
    ) -> tuple[
        np.ndarray,
        np.ndarray,
        list[Path],
    ]:
        feature_blocks: list[np.ndarray] = []

        label_blocks: list[np.ndarray] = []

        dataset_files: list[Path] = []

        required_columns = [
            *HYBRID_FEATURE_COLUMNS,
            "label",
        ]

        for capture_id in capture_ids:
            dataset_file = self.dataset_directory / f"{capture_id}_dataset.csv"

            if not dataset_file.is_file():
                raise FileNotFoundError(
                    "Training dataset does not exist "
                    f"for capture '{capture_id}': "
                    f"{dataset_file}"
                )

            try:
                header = pd.read_csv(
                    dataset_file,
                    nrows=0,
                )

            except Exception as error:
                raise RuntimeError(
                    "Could not read training dataset: " f"{dataset_file}"
                ) from error

            missing_columns = [
                column for column in required_columns if column not in header.columns
            ]

            if missing_columns:
                raise ValueError(
                    "Training dataset "
                    f"'{dataset_file}' is missing "
                    "required columns: " + ", ".join(missing_columns)
                )

            frame = pd.read_csv(
                dataset_file,
                usecols=required_columns,
                low_memory=False,
            )

            if frame.empty:
                raise ValueError("Training dataset is empty: " f"{dataset_file}")

            try:
                features = frame[list(HYBRID_FEATURE_COLUMNS)].to_numpy(
                    dtype=np.float32
                )

            except (
                TypeError,
                ValueError,
            ) as error:
                raise ValueError(
                    "Training dataset contains "
                    "non-numeric feature values: "
                    f"{dataset_file}"
                ) from error

            if not np.all(np.isfinite(features)):
                raise ValueError(
                    "Training dataset contains "
                    "non-finite feature values: "
                    f"{dataset_file}"
                )

            labels = self._convert_labels(
                frame["label"],
                dataset_file,
            )

            if len(features) != len(labels):
                raise RuntimeError(
                    "Training dataset feature and "
                    "label counts differ: "
                    f"{dataset_file}"
                )

            feature_blocks.append(features)

            label_blocks.append(labels)

            dataset_files.append(dataset_file)

        if len(feature_blocks) == 1:
            X = feature_blocks[0]
            y = label_blocks[0]

        else:
            X = np.concatenate(
                feature_blocks,
                axis=0,
            )

            y = np.concatenate(
                label_blocks,
                axis=0,
            )

        return (
            X,
            y,
            dataset_files,
        )

    @staticmethod
    def _convert_labels(
        labels: pd.Series,
        dataset_file: Path,
    ) -> np.ndarray:
        normalised = labels.astype(str).str.strip().str.lower()

        mapped = normalised.map(LABEL_TO_ID)

        invalid_mask = mapped.isna()

        if invalid_mask.any():
            invalid_labels = sorted(set(normalised[invalid_mask].tolist()))

            raise ValueError(
                "Training dataset contains "
                "unsupported labels in "
                f"'{dataset_file}': " + ", ".join(invalid_labels)
            )

        return mapped.to_numpy(dtype=np.uint8)

    @staticmethod
    def _find_duplicates(
        values: list[str],
    ) -> list[str]:
        seen: set[str] = set()
        duplicates: set[str] = set()

        for value in values:
            if value in seen:
                duplicates.add(value)

            seen.add(value)

        return sorted(duplicates)
