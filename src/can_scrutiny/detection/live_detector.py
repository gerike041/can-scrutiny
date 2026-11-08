from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Callable
from pathlib import Path
from collections.abc import Sequence

import can

from can_scrutiny.features.extractor import (
    FeatureExtractor,
)
from can_scrutiny.ml.hybrid_predictor import (
    HYBRID_FEATURE_COLUMNS,
    LABEL_NAMES,
    HybridPredictor,
)

STAGE1_MODEL_FILENAME = "stage1-attack-detector.joblib"

STAGE2_MODEL_FILENAME = "stage2-attack-classifier.joblib"


@dataclass(frozen=True)
class LiveDetectionResult:
    """
    Result of one live CAN-frame classification.
    """

    timestamp: float

    arbitration_id: int

    is_extended_id: bool

    dlc: int

    label_id: int

    label: str

    is_attack: bool

    attack_probability: float


class LiveDetector:
    """
    Stateful online CAN intrusion detector.

    Processing flow:

        can.Message
            ->
        FeatureExtractor
            ->
        hybrid feature selection
            ->
        HybridPredictor
            ->
        LiveDetectionResult

    One LiveDetector instance represents one continuous
    detection session.
    """

    @classmethod
    def from_model_directory(
        cls,
        models_directory: str | Path,
        *,
        attack_threshold: float = 0.50,
        feature_extractor: FeatureExtractor | None = None,
        clock: Callable[[], float] | None = None,
    ) -> "LiveDetector":
        """
        Create a live detector from the saved production
        hybrid Random Forest model files.
        """

        models_path = Path(models_directory)

        predictor = HybridPredictor.from_files(
            stage1_model_file=(models_path / STAGE1_MODEL_FILENAME),
            stage2_model_file=(models_path / STAGE2_MODEL_FILENAME),
            attack_threshold=(attack_threshold),
        )

        return cls(
            predictor=predictor,
            feature_extractor=(feature_extractor),
            clock=clock,
        )

    def __init__(
        self,
        *,
        predictor: HybridPredictor,
        feature_extractor: FeatureExtractor | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._predictor = predictor

        self._feature_extractor = (
            feature_extractor if feature_extractor is not None else FeatureExtractor()
        )

        self._clock = clock if clock is not None else time.monotonic

    def process_message(
        self,
        message: can.Message,
        *,
        timestamp: float | None = None,
    ) -> LiveDetectionResult:
        """
        Process and classify one CAN frame.

        If no timestamp is provided, a monotonic runtime
        timestamp is used.
        """

        if timestamp is None:
            timestamp = self._clock()

        timestamp = float(timestamp)

        extracted_features = self._feature_extractor.extract(
            message,
            timestamp,
        )

        missing_features = [
            feature_name
            for feature_name in HYBRID_FEATURE_COLUMNS
            if feature_name not in extracted_features
        ]

        if missing_features:
            raise RuntimeError(
                "FeatureExtractor did not return "
                "all required hybrid features: " + ", ".join(missing_features)
            )

        model_features = {
            feature_name: extracted_features[feature_name]
            for feature_name in HYBRID_FEATURE_COLUMNS
        }

        prediction = self._predictor.predict(model_features)

        return LiveDetectionResult(
            timestamp=timestamp,
            arbitration_id=int(message.arbitration_id),
            is_extended_id=bool(message.is_extended_id),
            dlc=int(message.dlc),
            label_id=int(prediction.label_id),
            label=str(prediction.label),
            is_attack=bool(prediction.is_attack),
            attack_probability=float(prediction.attack_probability),
        )

    def reset(self) -> None:
        """
        Reset temporal feature history.

        This starts a logically new detection session.
        """

        self._feature_extractor.reset()

    def process_batch(
        self,
        frames: Sequence[
            tuple[
                can.Message,
                float,
            ]
        ],
    ) -> tuple[
        LiveDetectionResult,
        ...,
    ]:
        """
        Process multiple CAN frames using one vectorized
        hybrid-model prediction.

        Feature extraction remains sequential because its
        history is stateful and causal.
        """

        if not frames:
            return ()

        messages: list[can.Message] = []

        timestamps: list[float] = []

        feature_rows: list[list[int | float]] = []

        for (
            message,
            timestamp,
        ) in frames:
            timestamp = float(timestamp)

            extracted_features = self._feature_extractor.extract(
                message,
                timestamp,
            )

            row = [
                extracted_features[feature_name]
                for feature_name in HYBRID_FEATURE_COLUMNS
            ]

            messages.append(message)

            timestamps.append(timestamp)

            feature_rows.append(row)

        prediction = self._predictor.predict_batch(feature_rows)

        if len(prediction.label_ids) != len(frames):
            raise RuntimeError("HybridPredictor returned an " "unexpected batch size.")

        results = []

        for index, message in enumerate(messages):
            label_id = int(prediction.label_ids[index])

            attack_probability = float(prediction.attack_probabilities[index])

            results.append(
                LiveDetectionResult(
                    timestamp=(timestamps[index]),
                    arbitration_id=int(message.arbitration_id),
                    is_extended_id=bool(message.is_extended_id),
                    dlc=int(message.dlc),
                    label_id=label_id,
                    label=LABEL_NAMES[label_id],
                    is_attack=(label_id != 0),
                    attack_probability=(attack_probability),
                )
            )

        return tuple(results)
