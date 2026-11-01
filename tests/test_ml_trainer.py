import pytest
import numpy as np

from can_scrutiny.ml.trainer import (
    LogisticRegressionTrainer,
)


def training_data():
    features = [
        [0.0, 0.0],
        [0.1, 0.2],
        [0.2, 0.1],
        [10.0, 10.0],
        [10.1, 10.2],
        [10.2, 10.1],
        [20.0, 20.0],
        [20.1, 20.2],
        [20.2, 20.1],
        [30.0, 30.0],
        [30.1, 30.2],
        [30.2, 30.1],
    ]

    labels = [
        "normal",
        "normal",
        "normal",
        "fuzzing",
        "fuzzing",
        "fuzzing",
        "replay",
        "replay",
        "replay",
        "spoofing",
        "spoofing",
        "spoofing",
    ]

    return (
        features,
        labels,
    )


def test_logistic_regression_trainer_builds_pipeline():
    features, labels = training_data()

    trainer = LogisticRegressionTrainer(
        max_iter=2000,
        random_state=42,
    )

    result = trainer.train(
        train_features=features,
        train_labels=labels,
    )

    assert "scaler" in result.model.named_steps

    assert "classifier" in result.model.named_steps

    assert result.validation is None

    assert result.test is None


def test_logistic_regression_trainer_evaluates_validation_data():
    features, labels = training_data()

    trainer = LogisticRegressionTrainer(
        max_iter=2000,
    )

    result = trainer.train(
        train_features=features,
        train_labels=labels,
        validation_features=(features),
        validation_labels=(labels),
    )

    assert result.validation is not None

    assert result.validation.sample_count == 12

    assert 0.0 <= result.validation.accuracy <= 1.0

    assert 0.0 <= result.validation.macro_f1 <= 1.0


def test_logistic_regression_trainer_evaluates_test_data():
    features, labels = training_data()

    trainer = LogisticRegressionTrainer(
        max_iter=2000,
    )

    result = trainer.train(
        train_features=features,
        train_labels=labels,
        test_features=features,
        test_labels=labels,
    )

    assert result.test is not None

    assert result.test.sample_count == len(labels)


def test_evaluation_contains_all_training_classes():
    features, labels = training_data()

    trainer = LogisticRegressionTrainer(
        max_iter=2000,
    )

    result = trainer.train(
        train_features=features,
        train_labels=labels,
        validation_features=features,
        validation_labels=labels,
    )

    evaluation = result.validation

    assert evaluation is not None

    assert evaluation.labels == (
        "normal",
        "fuzzing",
        "replay",
        "spoofing",
    )

    assert len(evaluation.per_class) == 4

    assert {metric.label for metric in evaluation.per_class} == {
        "normal",
        "fuzzing",
        "replay",
        "spoofing",
    }


def test_evaluation_contains_four_by_four_confusion_matrix():
    features, labels = training_data()

    trainer = LogisticRegressionTrainer(
        max_iter=2000,
    )

    result = trainer.train(
        train_features=features,
        train_labels=labels,
        test_features=features,
        test_labels=labels,
    )

    evaluation = result.test

    assert evaluation is not None

    assert len(evaluation.confusion_matrix) == 4

    assert all(len(row) == 4 for row in evaluation.confusion_matrix)


def test_trainer_rejects_single_training_label():
    trainer = LogisticRegressionTrainer()

    with pytest.raises(
        ValueError,
        match="at least two labels",
    ):
        trainer.train(
            train_features=[
                [1.0],
                [2.0],
            ],
            train_labels=[
                "normal",
                "normal",
            ],
        )


def test_trainer_rejects_feature_label_count_mismatch():
    trainer = LogisticRegressionTrainer()

    with pytest.raises(
        ValueError,
        match="counts do not match",
    ):
        trainer.train(
            train_features=[
                [1.0],
                [2.0],
            ],
            train_labels=[
                "normal",
            ],
        )


def test_trainer_rejects_inconsistent_feature_rows():
    trainer = LogisticRegressionTrainer()

    with pytest.raises(
        ValueError,
        match="inconsistent",
    ):
        trainer.train(
            train_features=[
                [1.0, 2.0],
                [3.0],
            ],
            train_labels=[
                "normal",
                "fuzzing",
            ],
        )


def test_trainer_rejects_unsupported_label():
    trainer = LogisticRegressionTrainer()

    with pytest.raises(
        ValueError,
        match="unsupported labels",
    ):
        trainer.train(
            train_features=[
                [1.0],
                [2.0],
            ],
            train_labels=[
                "normal",
                "unknown",
            ],
        )


def test_validation_features_and_labels_must_be_provided_together():
    features, labels = training_data()

    trainer = LogisticRegressionTrainer()

    with pytest.raises(
        ValueError,
        match="provided together",
    ):
        trainer.train(
            train_features=features,
            train_labels=labels,
            validation_features=features,
        )


def test_test_features_and_labels_must_be_provided_together():
    features, labels = training_data()

    trainer = LogisticRegressionTrainer()

    with pytest.raises(
        ValueError,
        match="provided together",
    ):
        trainer.train(
            train_features=features,
            train_labels=labels,
            test_labels=labels,
        )


def test_trainer_rejects_invalid_max_iterations():
    with pytest.raises(
        ValueError,
        match="greater than zero",
    ):
        LogisticRegressionTrainer(max_iter=0)


def test_trainer_accepts_numeric_labels():
    trainer = LogisticRegressionTrainer(
        max_iter=2000,
    )

    features = np.array(
        [
            [0.0],
            [0.1],
            [10.0],
            [10.1],
            [20.0],
            [20.1],
            [30.0],
            [30.1],
        ],
        dtype=np.float32,
    )

    labels = np.array(
        [
            0,
            0,
            1,
            1,
            2,
            2,
            3,
            3,
        ],
        dtype=np.uint8,
    )

    result = trainer.train(
        train_features=features,
        train_labels=labels,
        test_features=features,
        test_labels=labels,
    )

    assert result.test is not None

    assert result.test.labels == (
        "normal",
        "fuzzing",
        "replay",
        "spoofing",
    )


def test_trainer_rejects_invalid_numeric_label():
    trainer = LogisticRegressionTrainer()

    with pytest.raises(
        ValueError,
        match="unsupported labels",
    ):
        trainer.train(
            train_features=np.array(
                [
                    [0.0],
                    [1.0],
                ],
                dtype=np.float32,
            ),
            train_labels=np.array(
                [
                    0,
                    9,
                ],
                dtype=np.uint8,
            ),
        )
