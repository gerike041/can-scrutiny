from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

import joblib
import numpy as np

HYBRID_FEATURE_COLUMNS = (
    "arbitration_id",
    "is_extended_id",
    "dlc",
    "inter_arrival_time",
    "id_inter_arrival_time",
    "same_payload_as_previous_id",
    "changed_byte_count",
    "payload_repeat_count_last_20",
    "payload_unique_ratio_last_20",
    "id_seen_before",
    "id_count_last_100",
)


LABEL_NAMES = {
    0: "normal",
    1: "fuzzing",
    2: "replay",
    3: "spoofing",
}


ATTACK_LABEL_IDS = {
    1,
    2,
    3,
}


@dataclass(frozen=True)
class HybridPrediction:
    """
    Result of one hybrid intrusion-detection prediction.
    """

    label_id: int
    label: str
    is_attack: bool
    attack_probability: float


class HybridPredictor:
    """
    Two-stage CAN intrusion-detection predictor.

    Stage 1:
        normal vs attack

    Stage 2:
        fuzzing vs replay vs spoofing

    Stage 2 is executed only when the Stage 1 attack probability
    reaches or exceeds the configured threshold.
    """

    def __init__(
        self,
        stage1_model: Any,
        stage2_model: Any,
        attack_threshold: float = 0.50,
    ) -> None:
        if not (0.0 <= attack_threshold <= 1.0):
            raise ValueError("attack_threshold must be " "between 0.0 and 1.0.")

        self.stage1_model = stage1_model

        self.stage2_model = stage2_model

        self.attack_threshold = float(attack_threshold)

    @classmethod
    def from_files(
        cls,
        stage1_model_file: str | Path,
        stage2_model_file: str | Path,
        attack_threshold: float = 0.50,
    ) -> "HybridPredictor":
        """
        Load both trained models from joblib files.
        """

        stage1_path = Path(stage1_model_file)

        stage2_path = Path(stage2_model_file)

        if not stage1_path.is_file():
            raise FileNotFoundError(
                "Stage 1 model file does not exist: " f"{stage1_path}"
            )

        if not stage2_path.is_file():
            raise FileNotFoundError(
                "Stage 2 model file does not exist: " f"{stage2_path}"
            )

        stage1_model = joblib.load(stage1_path)

        stage2_model = joblib.load(stage2_path)

        return cls(
            stage1_model=stage1_model,
            stage2_model=stage2_model,
            attack_threshold=attack_threshold,
        )

    def predict(
        self,
        features: Mapping[
            str,
            int | float,
        ],
    ) -> HybridPrediction:
        """
        Predict the class of one already extracted CAN frame.
        """

        X = self._build_feature_vector(features)

        attack_probability = self._predict_attack_probability(X)

        if attack_probability < self.attack_threshold:
            return HybridPrediction(
                label_id=0,
                label="normal",
                is_attack=False,
                attack_probability=(attack_probability),
            )

        attack_label_id = self._predict_attack_type(X)

        return HybridPrediction(
            label_id=attack_label_id,
            label=LABEL_NAMES[attack_label_id],
            is_attack=True,
            attack_probability=(attack_probability),
        )

    @staticmethod
    def _build_feature_vector(
        features: Mapping[
            str,
            int | float,
        ],
    ) -> np.ndarray:
        """
        Convert a feature mapping into the exact feature order used
        during hybrid model training.
        """

        missing_features = [
            feature_name
            for feature_name in HYBRID_FEATURE_COLUMNS
            if feature_name not in features
        ]

        if missing_features:
            raise ValueError(
                "Missing hybrid model features: " + ", ".join(missing_features)
            )

        values = [features[feature_name] for feature_name in HYBRID_FEATURE_COLUMNS]

        try:
            X = np.asarray(
                [values],
                dtype=np.float32,
            )

        except (
            TypeError,
            ValueError,
        ) as error:
            raise ValueError(
                "Hybrid model features " "must contain numeric values."
            ) from error

        if not np.all(np.isfinite(X)):
            raise ValueError("Hybrid model features " "must contain finite values.")

        return X

    def _predict_attack_probability(
        self,
        X: np.ndarray,
    ) -> float:
        """
        Return Stage 1 probability for the ATTACK class.
        """

        if not hasattr(
            self.stage1_model,
            "predict_proba",
        ):
            raise RuntimeError("Stage 1 model does not support " "predict_proba().")

        if not hasattr(
            self.stage1_model,
            "classes_",
        ):
            raise RuntimeError("Stage 1 model does not expose classes_.")

        classes = np.asarray(self.stage1_model.classes_)

        attack_indexes = np.where(classes == 1)[0]

        if len(attack_indexes) != 1:
            raise RuntimeError(
                "Stage 1 model must contain " "exactly one attack class with ID 1."
            )

        probabilities = self.stage1_model.predict_proba(X)

        probabilities = np.asarray(probabilities)

        if probabilities.ndim != 2 or probabilities.shape[0] != 1:
            raise RuntimeError(
                "Stage 1 model returned an " "unexpected probability shape."
            )

        attack_probability = float(
            probabilities[
                0,
                int(attack_indexes[0]),
            ]
        )

        if not np.isfinite(attack_probability):
            raise RuntimeError(
                "Stage 1 model returned a " "non-finite attack probability."
            )

        return attack_probability

    def _predict_attack_type(
        self,
        X: np.ndarray,
    ) -> int:
        """
        Run Stage 2 attack-type classification.
        """

        prediction = self.stage2_model.predict(X)

        prediction = np.asarray(prediction)

        if prediction.ndim != 1 or len(prediction) != 1:
            raise RuntimeError(
                "Stage 2 model returned an " "unexpected prediction shape."
            )

        label_id = int(prediction[0])

        if label_id not in ATTACK_LABEL_IDS:
            raise RuntimeError(
                "Stage 2 model returned an " "invalid attack class: " f"{label_id}"
            )

        return label_id
