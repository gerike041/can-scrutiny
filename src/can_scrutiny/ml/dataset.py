import csv
import math
from dataclasses import dataclass
from pathlib import Path

from can_scrutiny.features.extractor import FeatureExtractor

@dataclass(frozen=True)
class LoadedDataset:
    """Machine-learning-ready dataset loaded from labeled CSV files."""

    features: list[list[float]]
    labels: list[str]
    capture_ids: list[str]
    feature_names: tuple[str, ...]

class MLDatasetLoader:
    """Load labeled CAN datasets for machine-learning processing."""

    SUPPORTED_LABELS = {
        "normal",
        "fuzzing",
        "replay",
        "spoofing",
    }

    REQUIRED_METADATA_COLUMNS = {
        "capture_id",
        "label",
    }

    def load(
        self,
        dataset_files: list[str]
    )-> LoadedDataset:
        """Load one or more labeled dataset CSV files."""

        if not dataset_files:
            raise ValueError(
                "At least one dataset file must be provided."
            )

        dataset_paths = [
            Path(path)
            for path in dataset_files
        ]

        if len(set(dataset_paths)) != len(dataset_paths):
            raise ValueError(
                "Dataset file paths must be unique."
            )

        features: list[
            list[float]
        ] = []

        labels: list[str] = []

        capture_ids: list[str] = []

        for dataset_path in dataset_paths:
            (
                file_features,
                file_labels,
                file_capture_ids,
            ) = self._read_dataset_file(
                dataset_path
            )

            features.extend(
                file_features
            )

            labels.extend(
                file_labels
            )

            capture_ids.extend(
                file_capture_ids
            )
        if not features:
            raise RuntimeError(
                "No machine-learning samples were loaded."
            )

        return LoadedDataset(
            features=features,
            labels=labels,
            capture_ids=capture_ids,
            feature_names=(
                FeatureExtractor.FEATURE_NAMES
            ),
        )

    def _read_dataset_file(
        self,
        dataset_path: Path,
    ) -> tuple[
        list[list[float]],
        list[str],
        list[str],
    ]:
        """Read one labeled dataset file."""

        if not dataset_path.exists():
            raise RuntimeError(
                f"Dataset file does not exist: "
                f"{dataset_path}"
            )

        required_columns = (
            set(
                FeatureExtractor.FEATURE_NAMES
            )
            | self.REQUIRED_METADATA_COLUMNS
        )

        with dataset_path.open(
            newline="",
        ) as csv_file:

            reader = csv.DictReader(
                csv_file
            )

            if reader.fieldnames is None:
                raise RuntimeError(
                    "Dataset file does not contain "
                    f"a CSV header: {dataset_path}"
                )

            if len(
                reader.fieldnames
            ) != len(
                set(reader.fieldnames)
            ):
                raise RuntimeError(
                    "Dataset file contains duplicate "
                    f"column names: {dataset_path}"
                )

            missing_columns = (
                required_columns
                - set(reader.fieldnames)
            )

            if missing_columns:
                raise RuntimeError(
                    "Dataset file is missing "
                    "required columns: "
                    + ", ".join(
                        sorted(missing_columns)
                    )
                )

            features: list[
                list[float]
            ] = []

            labels: list[str] = []

            capture_ids: list[str] = []

            frame_found = False

            file_capture_id: str | None = None

            for row_number, row in enumerate(
                reader,
                start=2,
            ):
                try:
                    feature_vector = (
                        self._parse_feature_vector(
                            row
                        )
                    )

                    label = (
                        self._parse_label(
                            row["label"]
                        )
                    )

                    capture_id = (
                        self._parse_capture_id(
                            row["capture_id"]
                        )
                    )

                except (
                    ValueError,
                    TypeError,
                ) as error:
                    raise RuntimeError(
                        "Invalid machine-learning data "
                        f"in '{dataset_path}' at row "
                        f"{row_number}."
                    ) from error

                if file_capture_id is None:
                    file_capture_id = (
                        capture_id
                    )

                elif (
                    capture_id
                    != file_capture_id
                ):
                    raise RuntimeError(
                        "Dataset file contains "
                        "multiple capture_id values: "
                        f"{dataset_path}"
                    )

                features.append(
                    feature_vector
                )

                labels.append(
                    label
                )

                capture_ids.append(
                    capture_id
                )

                frame_found = True

            if not frame_found:
                raise RuntimeError(
                    "Dataset file does not contain "
                    f"any samples: {dataset_path}"
                )

            return (
                features,
                labels,
                capture_ids,
            )

    def _parse_feature_vector(
        self,
        row: dict[str, str],
    ) -> list[float]:
        """Convert one dataset row into an ML feature vector."""

        feature_vector: list[
            float
        ] = []

        for feature_name in (
            FeatureExtractor.FEATURE_NAMES
        ):
            value = float(
                row[feature_name]
            )

            if not math.isfinite(
                value
            ):
                raise ValueError(
                    f"Feature '{feature_name}' "
                    "must be finite."
                )

            feature_vector.append(
                value
            )

        return feature_vector

    def _parse_label(
        self,
        value: str,
    ) -> str:
        """Validate and normalize one dataset label."""

        label = (
            value
            .strip()
            .lower()
        )

        if (
            label
            not in self.SUPPORTED_LABELS
        ):
            raise ValueError(
                f"Unsupported label: '{value}'."
            )

        return label

    @staticmethod
    def _parse_capture_id(
        value: str,
    ) -> str:
        """Validate one capture identifier."""

        capture_id = (
            value.strip()
        )

        if not capture_id:
            raise ValueError(
                "capture_id cannot be empty."
            )

        return capture_id
