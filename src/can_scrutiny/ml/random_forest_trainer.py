import math
from dataclasses import dataclass

import numpy as np

from sklearn.ensemble import (
    RandomForestClassifier,
)
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    precision_recall_fscore_support,
)

from can_scrutiny.ml.trainer import (
    ClassMetrics,
    EvaluationResult,
)

LABEL_NAMES = (
    "normal",
    "fuzzing",
    "replay",
    "spoofing",
)

LABEL_CODES = (
    0,
    1,
    2,
    3,
)


@dataclass(frozen=True)
class RandomForestTrainingResult:
    model: RandomForestClassifier
    class_weights: dict[int, float]
    validation: EvaluationResult | None
    test: EvaluationResult | None


class RandomForestTrainer:
    """
    Train the selected CAN Scrutiny Random Forest model.

    Class weights are derived exclusively from the
    training partition using square-root balancing.

    Validation and test data never influence training
    or class-weight calculation.
    """

    def __init__(
        self,
        *,
        n_estimators: int = 100,
        max_depth: int = 16,
        min_samples_leaf: int = 5,
        max_samples: float = 0.5,
        n_jobs: int = 2,
        random_state: int = 42,
    ) -> None:
        if n_estimators <= 0:
            raise ValueError("n_estimators must be greater than zero.")

        if max_depth <= 0:
            raise ValueError("max_depth must be greater than zero.")

        if min_samples_leaf <= 0:
            raise ValueError("min_samples_leaf must be greater than zero.")

        if not (0.0 < max_samples <= 1.0):
            raise ValueError("max_samples must be in the interval " "(0, 1].")

        self.n_estimators = n_estimators
        self.max_depth = max_depth
        self.min_samples_leaf = min_samples_leaf
        self.max_samples = max_samples
        self.n_jobs = n_jobs
        self.random_state = random_state

    def train(
        self,
        *,
        train_features: np.ndarray,
        train_labels: np.ndarray,
        validation_features: np.ndarray | None = None,
        validation_labels: np.ndarray | None = None,
        test_features: np.ndarray | None = None,
        test_labels: np.ndarray | None = None,
    ) -> RandomForestTrainingResult:
        self._validate_partition(
            train_features,
            train_labels,
            partition_name="training",
        )

        validation_available = self._partition_was_supplied(
            validation_features,
            validation_labels,
            partition_name="validation",
        )

        if validation_available:
            self._validate_partition(
                validation_features,
                validation_labels,
                partition_name="validation",
                expected_feature_count=(train_features.shape[1]),
            )

        test_available = self._partition_was_supplied(
            test_features,
            test_labels,
            partition_name="test",
        )

        if test_available:
            self._validate_partition(
                test_features,
                test_labels,
                partition_name="test",
                expected_feature_count=(train_features.shape[1]),
            )

        class_weights = self.calculate_class_weights(train_labels)

        model = RandomForestClassifier(
            n_estimators=(self.n_estimators),
            max_depth=(self.max_depth),
            min_samples_leaf=(self.min_samples_leaf),
            max_features="sqrt",
            max_samples=(self.max_samples),
            class_weight=(class_weights),
            bootstrap=True,
            n_jobs=(self.n_jobs),
            random_state=(self.random_state),
        )

        model.fit(
            train_features,
            train_labels,
        )

        validation_result = None

        if validation_available:
            validation_result = self.evaluate(
                model=model,
                features=validation_features,
                labels=validation_labels,
            )

        test_result = None

        if test_available:
            test_result = self.evaluate(
                model=model,
                features=test_features,
                labels=test_labels,
            )

        return RandomForestTrainingResult(
            model=model,
            class_weights=(class_weights),
            validation=(validation_result),
            test=(test_result),
        )

    @staticmethod
    def calculate_class_weights(
        labels: np.ndarray,
    ) -> dict[int, float]:
        """
        Calculate square-root class weights.

        The normal class is the reference class:

            weight(class)
            =
            sqrt(
                normal_count
                /
                class_count
            )
        """

        labels = np.asarray(labels)

        RandomForestTrainer._validate_labels(
            labels,
            partition_name="training",
        )

        counts = np.bincount(
            labels.astype(
                np.int64,
                copy=False,
            ),
            minlength=len(LABEL_CODES),
        )

        missing_classes = [
            LABEL_NAMES[index] for index, count in enumerate(counts) if count == 0
        ]

        if missing_classes:
            raise ValueError(
                "Training data must contain every "
                "supported class. Missing: "
                f"{missing_classes}"
            )

        normal_count = int(counts[0])

        return {
            code: math.sqrt(normal_count / int(counts[code])) for code in LABEL_CODES
        }

    def evaluate(
        self,
        *,
        model: RandomForestClassifier,
        features: np.ndarray,
        labels: np.ndarray,
    ) -> EvaluationResult:
        self._validate_partition(
            features,
            labels,
            partition_name="evaluation",
        )

        predictions = model.predict(features)

        accuracy = accuracy_score(
            labels,
            predictions,
        )

        (
            macro_precision,
            macro_recall,
            macro_f1,
            _,
        ) = precision_recall_fscore_support(
            labels,
            predictions,
            labels=LABEL_CODES,
            average="macro",
            zero_division=0,
        )

        (
            precision,
            recall,
            f1,
            support,
        ) = precision_recall_fscore_support(
            labels,
            predictions,
            labels=LABEL_CODES,
            average=None,
            zero_division=0,
        )

        matrix = confusion_matrix(
            labels,
            predictions,
            labels=LABEL_CODES,
        )

        per_class = tuple(
            ClassMetrics(
                label=LABEL_NAMES[index],
                precision=float(precision[index]),
                recall=float(recall[index]),
                f1=float(f1[index]),
                support=int(support[index]),
            )
            for index in LABEL_CODES
        )

        return EvaluationResult(
            accuracy=float(accuracy),
            macro_precision=float(macro_precision),
            macro_recall=float(macro_recall),
            macro_f1=float(macro_f1),
            sample_count=len(labels),
            labels=LABEL_NAMES,
            per_class=per_class,
            confusion_matrix=tuple(
                tuple(int(value) for value in row) for row in matrix
            ),
        )

    @staticmethod
    def _partition_was_supplied(
        features,
        labels,
        *,
        partition_name: str,
    ) -> bool:
        if features is None and labels is None:
            return False

        if features is None or labels is None:
            raise ValueError(
                f"{partition_name.capitalize()} "
                "features and labels must be "
                "provided together."
            )

        return True

    @staticmethod
    def _validate_partition(
        features: np.ndarray,
        labels: np.ndarray,
        *,
        partition_name: str,
        expected_feature_count: int | None = None,
    ) -> None:
        if not isinstance(
            features,
            np.ndarray,
        ):
            raise TypeError(
                f"{partition_name.capitalize()} " "features must be a NumPy array."
            )

        if not isinstance(
            labels,
            np.ndarray,
        ):
            raise TypeError(
                f"{partition_name.capitalize()} " "labels must be a NumPy array."
            )

        if features.ndim != 2:
            raise ValueError(
                f"{partition_name.capitalize()} " "features must be two-dimensional."
            )

        if labels.ndim != 1:
            raise ValueError(
                f"{partition_name.capitalize()} " "labels must be one-dimensional."
            )

        if len(features) == 0:
            raise ValueError(
                f"{partition_name.capitalize()} " "data must not be empty."
            )

        if len(features) != len(labels):
            raise ValueError(
                f"{partition_name.capitalize()} "
                "feature and label counts "
                "do not match."
            )

        if (
            expected_feature_count is not None
            and features.shape[1] != expected_feature_count
        ):
            raise ValueError(
                f"{partition_name.capitalize()} "
                "feature count does not match "
                "the training feature count."
            )

        if not np.isfinite(features).all():
            raise ValueError(
                f"{partition_name.capitalize()} " "contains non-finite features."
            )

        RandomForestTrainer._validate_labels(
            labels,
            partition_name=(partition_name),
        )

    @staticmethod
    def _validate_labels(
        labels: np.ndarray,
        *,
        partition_name: str,
    ) -> None:
        labels = np.asarray(labels)

        if labels.ndim != 1:
            raise ValueError(
                f"{partition_name.capitalize()} " "labels must be one-dimensional."
            )

        unique = np.unique(labels)

        invalid = [int(value) for value in unique if int(value) not in LABEL_CODES]

        if invalid:
            raise ValueError(
                f"{partition_name.capitalize()} "
                "contains unsupported labels: "
                f"{invalid}"
            )
