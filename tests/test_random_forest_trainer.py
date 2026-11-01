import math

import numpy as np
import pytest

from can_scrutiny.ml.random_forest_trainer import (
    RandomForestTrainer,
)


def training_data():
    features = np.array(
        [
            [0.0, 0.0],
            [0.1, 0.1],
            [0.2, 0.2],
            [0.3, 0.3],
            [10.0, 10.0],
            [10.1, 10.1],
            [20.0, 20.0],
            [20.1, 20.1],
            [30.0, 30.0],
            [30.1, 30.1],
        ],
        dtype=np.float32,
    )

    labels = np.array(
        [
            0,
            0,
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

    return features, labels


def test_random_forest_trainer_trains_model():
    features, labels = training_data()

    trainer = RandomForestTrainer(
        n_estimators=10,
        max_depth=4,
        max_samples=1.0,
        n_jobs=1,
    )

    result = trainer.train(
        train_features=features,
        train_labels=labels,
    )

    assert result.model is not None
    assert result.validation is None
    assert result.test is None


def test_class_weights_use_normal_as_reference():
    _, labels = training_data()

    weights = RandomForestTrainer.calculate_class_weights(labels)

    assert weights[0] == pytest.approx(1.0)

    assert weights[1] == pytest.approx(math.sqrt(4 / 2))

    assert weights[2] == pytest.approx(math.sqrt(4 / 2))

    assert weights[3] == pytest.approx(math.sqrt(4 / 2))


def test_random_forest_evaluates_validation_data():
    features, labels = training_data()

    trainer = RandomForestTrainer(
        n_estimators=20,
        max_depth=6,
        max_samples=1.0,
        n_jobs=1,
    )

    result = trainer.train(
        train_features=features,
        train_labels=labels,
        validation_features=features,
        validation_labels=labels,
    )

    assert result.validation is not None

    assert result.validation.sample_count == len(labels)

    assert result.validation.labels == (
        "normal",
        "fuzzing",
        "replay",
        "spoofing",
    )


def test_random_forest_evaluation_has_confusion_matrix():
    features, labels = training_data()

    trainer = RandomForestTrainer(
        n_estimators=20,
        max_depth=6,
        max_samples=1.0,
        n_jobs=1,
    )

    result = trainer.train(
        train_features=features,
        train_labels=labels,
        validation_features=features,
        validation_labels=labels,
    )

    matrix = result.validation.confusion_matrix

    assert len(matrix) == 4

    assert all(len(row) == 4 for row in matrix)


def test_class_weights_require_all_classes():
    labels = np.array(
        [
            0,
            0,
            1,
            1,
            2,
            2,
        ],
        dtype=np.uint8,
    )

    with pytest.raises(
        ValueError,
        match="every supported class",
    ):
        (RandomForestTrainer.calculate_class_weights(labels))


def test_random_forest_rejects_invalid_label():
    features, labels = training_data()

    labels[0] = 9

    trainer = RandomForestTrainer(
        n_estimators=10,
        n_jobs=1,
    )

    with pytest.raises(
        ValueError,
        match="unsupported labels",
    ):
        trainer.train(
            train_features=features,
            train_labels=labels,
        )


def test_random_forest_rejects_mismatched_counts():
    trainer = RandomForestTrainer(
        n_estimators=10,
        n_jobs=1,
    )

    features = np.array(
        [
            [1.0],
            [2.0],
        ],
        dtype=np.float32,
    )

    labels = np.array(
        [0],
        dtype=np.uint8,
    )

    with pytest.raises(
        ValueError,
        match="counts do not match",
    ):
        trainer.train(
            train_features=features,
            train_labels=labels,
        )


def test_random_forest_configuration_is_preserved():
    features, labels = training_data()

    trainer = RandomForestTrainer(
        n_estimators=12,
        max_depth=7,
        min_samples_leaf=3,
        max_samples=1.0,
        n_jobs=1,
        random_state=123,
    )

    result = trainer.train(
        train_features=features,
        train_labels=labels,
    )

    model = result.model

    assert model.n_estimators == 12
    assert model.max_depth == 7
    assert model.min_samples_leaf == 3
    assert model.max_samples == 1.0
    assert model.max_features == "sqrt"
    assert model.random_state == 123
