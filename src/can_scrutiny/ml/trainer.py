from dataclasses import dataclass

from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    precision_recall_fscore_support,
)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from can_scrutiny.ml.dataset import LoadedDataset
from can_scrutiny.ml.splitter import DatasetSplit


@dataclass(frozen=True)
class EvaluationMetrics:
    """Classification metrics for one dataset subset."""

    accuracy: float
    precision_macro: float
    recall_macro: float
    f1_macro: float
    sample_count: int


@dataclass(frozen=True)
class TrainingResult:
    """Result of one Logistic Regression training run."""

    model: Pipeline
    validation_metrics: EvaluationMetrics | None
    test_metrics: EvaluationMetrics | None


class LogisticRegressionTrainer:
    """Train and evaluate a Logistic Regression baseline model."""

    def __init__(
        self,
        max_iter: int = 1000,
        random_state: int = 42,
    ):
        if max_iter <= 0:
            raise ValueError(
                "max_iter must be greater than zero."
            )

        self.max_iter = max_iter
        self.random_state = random_state

    def train(
        self,
        split: DatasetSplit,
    ) -> TrainingResult:
        """Train the baseline model using the training subset."""

        self._validate_split(
            split
        )

        model = Pipeline(
            [
                (
                    "scaler",
                    StandardScaler(),
                ),
                (
                    "classifier",
                    LogisticRegression(
                        max_iter=self.max_iter,
                        random_state=self.random_state,
                    ),
                ),
            ]
        )

        model.fit(
            split.train.features,
            split.train.labels,
        )

        validation_metrics = (
            self._evaluate(
                model=model,
                dataset=split.validation,
            )
        )

        test_metrics = (
            self._evaluate(
                model=model,
                dataset=split.test,
            )
        )

        return TrainingResult(
            model=model,
            validation_metrics=validation_metrics,
            test_metrics=test_metrics,
        )

    def _evaluate(
        self,
        model: Pipeline,
        dataset: LoadedDataset,
    ) -> EvaluationMetrics | None:
        """Evaluate a trained model on one dataset subset."""

        if not dataset.features:
            return None

        predictions = model.predict(
            dataset.features
        )

        accuracy = accuracy_score(
            dataset.labels,
            predictions,
        )

        (
            precision,
            recall,
            f1,
            _,
        ) = precision_recall_fscore_support(
            dataset.labels,
            predictions,
            average="macro",
            zero_division=0,
        )

        return EvaluationMetrics(
            accuracy=float(
                accuracy
            ),
            precision_macro=float(
                precision
            ),
            recall_macro=float(
                recall
            ),
            f1_macro=float(
                f1
            ),
            sample_count=len(
                dataset.features
            ),
        )

    @staticmethod
    def _validate_split(
        split: DatasetSplit,
    ) -> None:
        """Validate datasets before model training."""

        LogisticRegressionTrainer._validate_subset(
            dataset=split.train,
            subset_name="training",
            allow_empty=False,
        )

        LogisticRegressionTrainer._validate_subset(
            dataset=split.validation,
            subset_name="validation",
            allow_empty=True,
        )

        LogisticRegressionTrainer._validate_subset(
            dataset=split.test,
            subset_name="test",
            allow_empty=True,
        )

        unique_training_labels = set(
            split.train.labels
        )

        if len(
            unique_training_labels
        ) < 2:
            raise ValueError(
                "Training data must contain at least "
                "two different labels."
            )

        expected_feature_names = (
            split.train.feature_names
        )

        if (
            split.validation.feature_names
            != expected_feature_names
        ):
            raise ValueError(
                "Validation feature names do not match "
                "training feature names."
            )

        if (
            split.test.feature_names
            != expected_feature_names
        ):
            raise ValueError(
                "Test feature names do not match "
                "training feature names."
            )

    @staticmethod
    def _validate_subset(
        dataset: LoadedDataset,
        subset_name: str,
        allow_empty: bool,
    ) -> None:
        """Validate one dataset subset."""

        sample_count = len(
            dataset.features
        )

        if (
            sample_count == 0
            and not allow_empty
        ):
            raise ValueError(
                f"The {subset_name} dataset cannot be empty."
            )

        if (
            len(dataset.labels)
            != sample_count
        ):
            raise ValueError(
                f"The {subset_name} feature and label "
                "counts do not match."
            )

        if (
            len(dataset.capture_ids)
            != sample_count
        ):
            raise ValueError(
                f"The {subset_name} feature and capture_id "
                "counts do not match."
            )

        if not dataset.feature_names:
            raise ValueError(
                f"The {subset_name} dataset must contain "
                "feature names."
            )

        expected_feature_count = len(
            dataset.feature_names
        )

        for feature_vector in (
            dataset.features
        ):
            if (
                len(feature_vector)
                != expected_feature_count
            ):
                raise ValueError(
                    f"The {subset_name} feature vector "
                    "length does not match feature_names."
                )