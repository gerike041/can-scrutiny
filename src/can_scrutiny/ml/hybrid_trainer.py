from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier

from can_scrutiny.ml.hybrid_predictor import (
    HYBRID_FEATURE_COLUMNS,
)

LABEL_TO_ID = {
    "normal": 0,
    "fuzzing": 1,
    "replay": 2,
    "spoofing": 3,
}

REQUIRED_LABEL_IDS = {
    0,
    1,
    2,
    3,
}

STAGE1_MODEL_FILENAME = "stage1-attack-detector.joblib"

STAGE2_MODEL_FILENAME = "stage2-attack-classifier.joblib"


@dataclass(frozen=True)
class HybridTrainingResult:
    """
    Result of a two-stage hybrid model training run.
    """

    stage1_model: RandomForestClassifier
    stage2_model: RandomForestClassifier

    stage1_class_weights: dict[int, float]
    stage2_class_weights: dict[int, float]

    training_frames: int
    attack_training_frames: int


class HybridTrainer:
    """
    Train the two-stage CAN intrusion-detection model.

    Stage 1:
        normal (0) vs attack (1)

    Stage 2:
        fuzzing (1)
        replay (2)
        spoofing (3)

    The Random Forest configuration defaults to the configuration
    selected during the CAN Scrutiny hybrid-model experiments.
    """

    def __init__(
        self,
        n_estimators: int = 100,
        max_depth: int | None = 16,
        min_samples_leaf: int = 5,
        max_features: str | int | float | None = "sqrt",
        max_samples: int | float | None = 0.5,
        bootstrap: bool = True,
        n_jobs: int | None = 2,
        random_state: int = 42,
    ) -> None:
        if n_estimators <= 0:
            raise ValueError("n_estimators must be greater than zero.")

        if min_samples_leaf <= 0:
            raise ValueError("min_samples_leaf must be greater than zero.")

        if (
            max_samples is not None
            and isinstance(max_samples, float)
            and not 0.0 < max_samples <= 1.0
        ):
            raise ValueError("Float max_samples must be between " "0.0 and 1.0.")

        if max_samples is not None and not bootstrap:
            raise ValueError("max_samples requires bootstrap=True.")

        self.n_estimators = n_estimators
        self.max_depth = max_depth
        self.min_samples_leaf = min_samples_leaf
        self.max_features = max_features
        self.max_samples = max_samples
        self.bootstrap = bootstrap
        self.n_jobs = n_jobs
        self.random_state = random_state

    def train(
        self,
        X: np.ndarray,
        y: Sequence[str | int] | np.ndarray,
    ) -> HybridTrainingResult:
        """
        Train both stages of the hybrid classifier.
        """

        features = self._validate_features(X)

        labels = self._normalise_labels(y)

        if len(features) != len(labels):
            raise ValueError("Feature and label row counts must match.")

        self._validate_required_classes(labels)

        # -----------------------------------------------------
        # Stage 1
        #
        # normal -> 0
        # every attack type -> 1
        # -----------------------------------------------------

        stage1_labels = (labels != 0).astype(np.uint8)

        stage1_class_weights = self._calculate_sqrt_class_weights(stage1_labels)

        stage1_model = self._create_model(class_weight=stage1_class_weights)

        stage1_model.fit(
            features,
            stage1_labels,
        )

        # -----------------------------------------------------
        # Stage 2
        #
        # Only attack frames are used.
        #
        # fuzzing  -> 1
        # replay   -> 2
        # spoofing -> 3
        # -----------------------------------------------------

        attack_mask = labels != 0

        stage2_features = features[attack_mask]

        stage2_labels = labels[attack_mask]

        stage2_class_weights = self._calculate_sqrt_class_weights(stage2_labels)

        stage2_model = self._create_model(class_weight=stage2_class_weights)

        stage2_model.fit(
            stage2_features,
            stage2_labels,
        )

        return HybridTrainingResult(
            stage1_model=stage1_model,
            stage2_model=stage2_model,
            stage1_class_weights=(stage1_class_weights),
            stage2_class_weights=(stage2_class_weights),
            training_frames=len(features),
            attack_training_frames=len(stage2_features),
        )

    def save_models(
        self,
        result: HybridTrainingResult,
        output_directory: str | Path,
        overwrite: bool = False,
    ) -> tuple[Path, Path]:
        """
        Save both trained models as joblib files.
        """

        output_path = Path(output_directory)

        stage1_path = output_path / STAGE1_MODEL_FILENAME

        stage2_path = output_path / STAGE2_MODEL_FILENAME

        if not overwrite:
            existing = [
                path
                for path in (
                    stage1_path,
                    stage2_path,
                )
                if path.exists()
            ]

            if existing:
                raise FileExistsError(
                    "Hybrid model output already exists: "
                    + ", ".join(str(path) for path in existing)
                )

        output_path.mkdir(
            parents=True,
            exist_ok=True,
        )

        stage1_temp = output_path / ("." + STAGE1_MODEL_FILENAME + ".tmp")

        stage2_temp = output_path / ("." + STAGE2_MODEL_FILENAME + ".tmp")

        try:
            joblib.dump(
                result.stage1_model,
                stage1_temp,
            )

            joblib.dump(
                result.stage2_model,
                stage2_temp,
            )

            stage1_temp.replace(stage1_path)

            stage2_temp.replace(stage2_path)

        finally:
            stage1_temp.unlink(missing_ok=True)

            stage2_temp.unlink(missing_ok=True)

        return (
            stage1_path,
            stage2_path,
        )

    def _create_model(
        self,
        class_weight: dict[int, float],
    ) -> RandomForestClassifier:
        return RandomForestClassifier(
            n_estimators=self.n_estimators,
            max_depth=self.max_depth,
            min_samples_leaf=(self.min_samples_leaf),
            max_features=self.max_features,
            max_samples=self.max_samples,
            class_weight=class_weight,
            bootstrap=self.bootstrap,
            n_jobs=self.n_jobs,
            random_state=self.random_state,
        )

    @staticmethod
    def _validate_features(
        X: np.ndarray,
    ) -> np.ndarray:
        try:
            features = np.asarray(
                X,
                dtype=np.float32,
            )

        except (
            TypeError,
            ValueError,
        ) as error:
            raise ValueError("Training features must be numeric.") from error

        if features.ndim != 2:
            raise ValueError("Training features must be " "a two-dimensional matrix.")

        expected_feature_count = len(HYBRID_FEATURE_COLUMNS)

        if features.shape[1] != expected_feature_count:
            raise ValueError(
                "Hybrid training requires exactly "
                f"{expected_feature_count} features, "
                f"received {features.shape[1]}."
            )

        if features.shape[0] == 0:
            raise ValueError("Training data must contain frames.")

        if not np.all(np.isfinite(features)):
            raise ValueError("Training features must contain " "only finite values.")

        return features

    @staticmethod
    def _normalise_labels(
        y: Sequence[str | int] | np.ndarray,
    ) -> np.ndarray:
        labels_array = np.asarray(
            y,
            dtype=object,
        )

        if labels_array.ndim != 1:
            raise ValueError("Training labels must be " "one-dimensional.")

        if len(labels_array) == 0:
            raise ValueError("Training labels must not be empty.")

        normalised: list[int] = []

        for value in labels_array.tolist():
            if isinstance(
                value,
                str,
            ):
                label_name = value.strip().lower()

                if label_name not in LABEL_TO_ID:
                    raise ValueError("Unsupported training label: " f"{value}")

                normalised.append(LABEL_TO_ID[label_name])

                continue

            if isinstance(
                value,
                (
                    int,
                    np.integer,
                ),
            ):
                label_id = int(value)

                if label_id not in REQUIRED_LABEL_IDS:
                    raise ValueError("Unsupported training label ID: " f"{label_id}")

                normalised.append(label_id)

                continue

            raise ValueError(
                "Training labels must contain " "supported label names or IDs."
            )

        return np.asarray(
            normalised,
            dtype=np.uint8,
        )

    @staticmethod
    def _validate_required_classes(
        labels: np.ndarray,
    ) -> None:
        present = {int(value) for value in np.unique(labels)}

        missing = REQUIRED_LABEL_IDS - present

        if missing:
            missing_names = [
                name for name, label_id in LABEL_TO_ID.items() if label_id in missing
            ]

            raise ValueError(
                "Hybrid training data is missing "
                "required classes: " + ", ".join(missing_names)
            )

    @staticmethod
    def _calculate_sqrt_class_weights(
        labels: np.ndarray,
    ) -> dict[int, float]:
        """
        Calculate square-root inverse-frequency class weights.

        The largest class receives weight 1.0.

        weight(class) =
            sqrt(max_class_count / class_count)
        """

        classes, counts = np.unique(
            labels,
            return_counts=True,
        )

        maximum_count = int(counts.max())

        return {
            int(class_id): float(np.sqrt(maximum_count / int(class_count)))
            for class_id, class_count in zip(
                classes,
                counts,
                strict=True,
            )
        }
