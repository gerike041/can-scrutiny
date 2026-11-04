from dataclasses import dataclass
from numbers import Integral
from typing import Any, Sequence

import numpy as np

from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    precision_recall_fscore_support,
)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

SUPPORTED_LABELS = (
    "normal",
    "fuzzing",
    "replay",
    "spoofing",
)

SUPPORTED_LABEL_CODES = (
    0,
    1,
    2,
    3,
)


FeatureMatrix = Sequence[Sequence[float]]

LabelVector = Sequence[str | int]


@dataclass(frozen=True)
class ClassMetrics:
    """Classification metrics for one CAN traffic class."""

    label: str
    precision: float
    recall: float
    f1: float
    support: int


@dataclass(frozen=True)
class EvaluationResult:
    """Evaluation metrics for one dataset partition."""

    accuracy: float
    macro_precision: float
    macro_recall: float
    macro_f1: float
    sample_count: int

    labels: tuple[str, ...]

    per_class: tuple[ClassMetrics, ...]

    confusion_matrix: tuple[tuple[int, ...], ...]


@dataclass(frozen=True)
class TrainingResult:
    """Result of Logistic Regression model training."""

    model: Pipeline

    validation: EvaluationResult | None

    test: EvaluationResult | None


def evaluate_predictions(
    *,
    labels,
    predictions,
    evaluation_classes,
    display_labels,
) -> EvaluationResult:
    """
    Calculate classification metrics from already
    generated predictions.

    This function is shared by single-model and
    hybrid-model evaluation.
    """

    labels_array = np.asarray(labels)

    predictions_array = np.asarray(predictions)

    if labels_array.ndim != 1:
        raise ValueError("Evaluation labels must be " "one-dimensional.")

    if predictions_array.ndim != 1:
        raise ValueError("Evaluation predictions must be " "one-dimensional.")

    if len(labels_array) != len(predictions_array):
        raise ValueError("Evaluation label and prediction " "counts do not match.")

    if len(labels_array) == 0:
        raise ValueError("Evaluation data must not be empty.")

    evaluation_classes = tuple(evaluation_classes)

    display_labels = tuple(display_labels)

    if not evaluation_classes:
        raise ValueError("Evaluation classes must not be empty.")

    if len(evaluation_classes) != len(display_labels):
        raise ValueError(
            "Evaluation classes and display " "labels must have the same length."
        )

    accuracy = accuracy_score(
        labels_array,
        predictions_array,
    )

    (
        macro_precision,
        macro_recall,
        macro_f1,
        _,
    ) = precision_recall_fscore_support(
        labels_array,
        predictions_array,
        labels=evaluation_classes,
        average="macro",
        zero_division=0,
    )

    (
        class_precision,
        class_recall,
        class_f1,
        class_support,
    ) = precision_recall_fscore_support(
        labels_array,
        predictions_array,
        labels=evaluation_classes,
        average=None,
        zero_division=0,
    )

    matrix = confusion_matrix(
        labels_array,
        predictions_array,
        labels=evaluation_classes,
    )

    per_class = tuple(
        ClassMetrics(
            label=display_labels[index],
            precision=float(class_precision[index]),
            recall=float(class_recall[index]),
            f1=float(class_f1[index]),
            support=int(class_support[index]),
        )
        for index in range(len(evaluation_classes))
    )

    matrix_tuple = tuple(tuple(int(value) for value in row) for row in matrix)

    return EvaluationResult(
        accuracy=float(accuracy),
        macro_precision=float(macro_precision),
        macro_recall=float(macro_recall),
        macro_f1=float(macro_f1),
        sample_count=len(labels_array),
        labels=display_labels,
        per_class=per_class,
        confusion_matrix=(matrix_tuple),
    )


class LogisticRegressionTrainer:
    """
    Train and evaluate the Logistic Regression baseline.

    The trainer supports both:

    - string labels:
      normal / fuzzing / replay / spoofing

    - compact numeric labels:
      0 / 1 / 2 / 3

    Validation and test data are never used during fitting.
    """

    def __init__(
        self,
        *,
        max_iter: int = 1000,
        random_state: int = 42,
    ) -> None:
        if max_iter <= 0:
            raise ValueError("max_iter must be greater than zero.")

        self.max_iter = max_iter
        self.random_state = random_state

    def train(
        self,
        *,
        train_features,
        train_labels,
        validation_features=None,
        validation_labels=None,
        test_features=None,
        test_labels=None,
    ) -> TrainingResult:
        """
        Train the Logistic Regression baseline.
        """

        feature_count = self._validate_partition(
            features=train_features,
            labels=train_labels,
            partition_name="training",
            allow_empty=False,
        )

        self._validate_labels(
            train_labels,
            partition_name="training",
        )

        unique_train_labels = np.unique(np.asarray(train_labels))

        if len(unique_train_labels) < 2:
            raise ValueError("Training data must contain " "at least two labels.")

        validation_available = self._partition_was_supplied(
            validation_features,
            validation_labels,
            partition_name="validation",
        )

        if validation_available:
            self._validate_partition(
                features=validation_features,
                labels=validation_labels,
                partition_name="validation",
                allow_empty=False,
                expected_feature_count=(feature_count),
            )

            self._validate_labels(
                validation_labels,
                partition_name="validation",
            )

        test_available = self._partition_was_supplied(
            test_features,
            test_labels,
            partition_name="test",
        )

        if test_available:
            self._validate_partition(
                features=test_features,
                labels=test_labels,
                partition_name="test",
                allow_empty=False,
                expected_feature_count=(feature_count),
            )

            self._validate_labels(
                test_labels,
                partition_name="test",
            )

        model = Pipeline(
            steps=[
                (
                    "scaler",
                    StandardScaler(),
                ),
                (
                    "classifier",
                    LogisticRegression(
                        solver="saga",
                        max_iter=self.max_iter,
                        random_state=(self.random_state),
                    ),
                ),
            ]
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

        return TrainingResult(
            model=model,
            validation=(validation_result),
            test=test_result,
        )

    def evaluate(
        self,
        *,
        model: Pipeline,
        features,
        labels,
    ) -> EvaluationResult:
        """
        Evaluate a fitted classifier.
        """

        self._validate_partition(
            features=features,
            labels=labels,
            partition_name="evaluation",
            allow_empty=False,
        )

        self._validate_labels(
            labels,
            partition_name="evaluation",
        )

        predictions = model.predict(features)

        evaluation_classes = self._evaluation_classes(model)

        display_labels = tuple(
            self._display_label(value) for value in evaluation_classes
        )

        return evaluate_predictions(
            labels=labels,
            predictions=predictions,
            evaluation_classes=(evaluation_classes),
            display_labels=(display_labels),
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
        *,
        features,
        labels,
        partition_name: str,
        allow_empty: bool,
        expected_feature_count: int | None = None,
    ) -> int:
        sample_count = len(features)

        if sample_count != len(labels):
            raise ValueError(
                f"{partition_name.capitalize()} "
                "feature and label counts "
                "do not match."
            )

        if not allow_empty and sample_count == 0:
            raise ValueError(
                f"{partition_name.capitalize()} " "data must not be empty."
            )

        if sample_count == 0:
            return expected_feature_count or 0

        if isinstance(
            features,
            np.ndarray,
        ):
            if features.ndim != 2:
                raise ValueError(
                    f"{partition_name.capitalize()} "
                    "features must be a "
                    "two-dimensional array."
                )

            feature_count = int(features.shape[1])

            if feature_count <= 0:
                raise ValueError(
                    f"{partition_name.capitalize()} " "feature rows must not be empty."
                )

            if (
                expected_feature_count is not None
                and feature_count != expected_feature_count
            ):
                raise ValueError(
                    f"{partition_name.capitalize()} "
                    "feature count does not match "
                    "the training feature count."
                )

            return feature_count

        feature_count = len(features[0])

        if feature_count <= 0:
            raise ValueError(
                f"{partition_name.capitalize()} " "feature rows must not be empty."
            )

        if (
            expected_feature_count is not None
            and feature_count != expected_feature_count
        ):
            raise ValueError(
                f"{partition_name.capitalize()} "
                "feature count does not match "
                "the training feature count."
            )

        for row in features:
            if len(row) != feature_count:
                raise ValueError(
                    f"{partition_name.capitalize()} "
                    "contains inconsistent "
                    "feature row lengths."
                )

        return feature_count

    @staticmethod
    def _validate_labels(
        labels,
        *,
        partition_name: str,
    ) -> None:
        array = np.asarray(labels)

        if array.ndim != 1:
            raise ValueError(
                f"{partition_name.capitalize()} " "labels must be one-dimensional."
            )

        if array.size == 0:
            return

        # np.unique avoids converting millions of labels
        # into Python objects.
        unique_values = np.unique(array).tolist()

        if all(
            isinstance(
                value,
                str,
            )
            for value in unique_values
        ):
            invalid_labels = set(unique_values) - set(SUPPORTED_LABELS)

        elif all(
            isinstance(
                value,
                Integral,
            )
            for value in unique_values
        ):
            invalid_labels = {int(value) for value in unique_values} - set(
                SUPPORTED_LABEL_CODES
            )

        else:
            raise ValueError(
                f"{partition_name.capitalize()} "
                "contains mixed or unsupported "
                "label types."
            )

        if invalid_labels:
            raise ValueError(
                f"{partition_name.capitalize()} "
                "contains unsupported labels: "
                f"{sorted(invalid_labels)}"
            )

    @staticmethod
    def _evaluation_classes(
        model: Pipeline,
    ) -> tuple[Any, ...]:
        classifier = model.named_steps["classifier"]

        classes = tuple(classifier.classes_)

        if all(
            isinstance(
                value,
                str,
            )
            for value in classes
        ):
            class_set = set(classes)

            return tuple(label for label in SUPPORTED_LABELS if label in class_set)

        class_codes = {int(value) for value in classes}

        return tuple(code for code in SUPPORTED_LABEL_CODES if code in class_codes)

    @staticmethod
    def _display_label(
        value: Any,
    ) -> str:
        if isinstance(
            value,
            str,
        ):
            return value

        code = int(value)

        return SUPPORTED_LABELS[code]
