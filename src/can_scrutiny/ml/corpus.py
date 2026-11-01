from dataclasses import dataclass
from pathlib import Path

import numpy as np
import pandas as pd

FEATURE_COLUMNS = (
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
)


SUPPORTED_LABELS = (
    "normal",
    "fuzzing",
    "replay",
    "spoofing",
)


@dataclass(frozen=True)
class LoadedArrayPartition:
    """
    Memory-efficient ML partition.

    Features are stored as float32 NumPy arrays.
    Labels are stored as integer class codes.
    """

    features: np.ndarray
    labels: np.ndarray
    feature_names: tuple[str, ...]
    label_names: tuple[str, ...]

    @property
    def sample_count(self) -> int:
        return int(self.features.shape[0])

    @property
    def feature_count(self) -> int:
        return int(self.features.shape[1])


class NumpyPartitionLoader:
    """
    Load already selected dataset CSV files into compact
    NumPy arrays.

    This loader intentionally operates on one ML partition
    at a time. Capture-level splitting must therefore be
    completed before this loader is called.
    """

    LABEL_TO_CODE = {
        "normal": 0,
        "fuzzing": 1,
        "replay": 2,
        "spoofing": 3,
    }

    CODE_TO_LABEL = (
        "normal",
        "fuzzing",
        "replay",
        "spoofing",
    )

    def load(
        self,
        dataset_files: list[Path],
    ) -> LoadedArrayPartition:
        if not dataset_files:
            raise ValueError("Dataset file list must not be empty.")

        normalized_files = [Path(path) for path in dataset_files]

        for path in normalized_files:
            if not path.exists():
                raise FileNotFoundError(f"Dataset file does not exist: {path}")

            if not path.is_file():
                raise ValueError(f"Dataset path is not a file: {path}")

        frame_counts = [self._count_frames(path) for path in normalized_files]

        total_frames = sum(frame_counts)

        if total_frames <= 0:
            raise ValueError("Selected datasets contain no frames.")

        features = np.empty(
            (
                total_frames,
                len(FEATURE_COLUMNS),
            ),
            dtype=np.float32,
        )

        labels = np.empty(
            total_frames,
            dtype=np.uint8,
        )

        offset = 0

        for path, frame_count in zip(
            normalized_files,
            frame_counts,
        ):
            next_offset = offset + frame_count

            frame = pd.read_csv(
                path,
                usecols=[
                    *FEATURE_COLUMNS,
                    "label",
                ],
            )

            if len(frame) != frame_count:
                raise RuntimeError(
                    "Dataset frame count changed " f"while loading: {path}"
                )

            self._validate_columns(
                frame,
                path,
            )

            feature_values = frame[list(FEATURE_COLUMNS)].to_numpy(
                dtype=np.float32,
                copy=False,
            )

            if not np.isfinite(feature_values).all():
                raise ValueError(
                    "Dataset contains non-finite " f"feature values: {path}"
                )

            encoded_labels = frame["label"].map(self.LABEL_TO_CODE)

            if encoded_labels.isna().any():
                invalid_labels = sorted(
                    set(
                        frame.loc[
                            encoded_labels.isna(),
                            "label",
                        ].astype(str)
                    )
                )

                raise ValueError(
                    "Dataset contains unsupported "
                    f"labels: {path}: "
                    f"{invalid_labels}"
                )

            features[offset:next_offset] = feature_values

            labels[offset:next_offset] = encoded_labels.to_numpy(
                dtype=np.uint8,
                copy=False,
            )

            offset = next_offset

        return LoadedArrayPartition(
            features=features,
            labels=labels,
            feature_names=(FEATURE_COLUMNS),
            label_names=(self.CODE_TO_LABEL),
        )

    @staticmethod
    def _count_frames(
        path: Path,
    ) -> int:
        with path.open(
            "r",
            encoding="utf-8",
        ) as file:
            # Header is not a data frame.
            row_count = sum(1 for _ in file) - 1

        if row_count <= 0:
            raise ValueError(f"Dataset contains no frames: {path}")

        return row_count

    @staticmethod
    def _validate_columns(
        frame: pd.DataFrame,
        path: Path,
    ) -> None:
        expected = {
            *FEATURE_COLUMNS,
            "label",
        }

        missing = expected - set(frame.columns)

        if missing:
            raise ValueError(
                "Dataset is missing required " f"columns: {path}: " f"{sorted(missing)}"
            )
