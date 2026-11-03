from pathlib import Path

import joblib
import numpy as np
import pytest

from can_scrutiny.ml.hybrid_predictor import (
    HYBRID_FEATURE_COLUMNS,
)
from can_scrutiny.ml.hybrid_trainer import (
    HybridTrainer,
)


def make_training_data():
    rng = np.random.default_rng(42)

    # Class distribution:
    #
    # normal   = 36
    # fuzzing  = 4
    # replay   = 9
    # spoofing = 1
    #
    # total attacks = 14

    labels = ["normal"] * 36 + ["fuzzing"] * 4 + ["replay"] * 9 + ["spoofing"] * 1

    X = rng.normal(
        size=(
            len(labels),
            len(HYBRID_FEATURE_COLUMNS),
        )
    ).astype(np.float32)

    return (
        X,
        np.asarray(
            labels,
            dtype=object,
        ),
    )


def make_trainer():
    return HybridTrainer(
        n_estimators=3,
        max_depth=4,
        min_samples_leaf=1,
        max_samples=0.8,
        n_jobs=1,
        random_state=42,
    )


def test_trainer_creates_two_models():
    X, y = make_training_data()

    result = make_trainer().train(
        X,
        y,
    )

    np.testing.assert_array_equal(
        result.stage1_model.classes_,
        np.array([0, 1]),
    )

    np.testing.assert_array_equal(
        result.stage2_model.classes_,
        np.array([1, 2, 3]),
    )


def test_stage2_uses_only_attack_frames():
    X, y = make_training_data()

    result = make_trainer().train(
        X,
        y,
    )

    assert result.training_frames == 50

    assert result.attack_training_frames == 14


def test_stage1_class_weights_use_sqrt_frequency():
    X, y = make_training_data()

    result = make_trainer().train(
        X,
        y,
    )

    # Stage 1:
    #
    # normal = 36
    # attack = 14

    assert result.stage1_class_weights[0] == pytest.approx(1.0)

    assert result.stage1_class_weights[1] == pytest.approx(np.sqrt(36 / 14))


def test_stage2_class_weights_use_sqrt_frequency():
    X, y = make_training_data()

    result = make_trainer().train(
        X,
        y,
    )

    # Stage 2:
    #
    # fuzzing  = 4
    # replay   = 9
    # spoofing = 1
    #
    # replay is the largest class.

    assert result.stage2_class_weights[1] == pytest.approx(1.5)

    assert result.stage2_class_weights[2] == pytest.approx(1.0)

    assert result.stage2_class_weights[3] == pytest.approx(3.0)


def test_invalid_feature_count_is_rejected():
    _, y = make_training_data()

    X = np.zeros(
        (
            len(y),
            10,
        ),
        dtype=np.float32,
    )

    with pytest.raises(ValueError) as error:
        make_trainer().train(
            X,
            y,
        )

    assert "11 features" in str(error.value)


def test_non_finite_features_are_rejected():
    X, y = make_training_data()

    X[
        0,
        0,
    ] = np.nan

    with pytest.raises(ValueError):
        make_trainer().train(
            X,
            y,
        )


def test_row_count_mismatch_is_rejected():
    X, y = make_training_data()

    with pytest.raises(ValueError) as error:
        make_trainer().train(
            X[:-1],
            y,
        )

    assert "row counts" in str(error.value)


def test_unknown_label_is_rejected():
    X, y = make_training_data()

    y[0] = "unknown"

    with pytest.raises(ValueError) as error:
        make_trainer().train(
            X,
            y,
        )

    assert "Unsupported training label" in str(error.value)


def test_missing_attack_class_is_rejected():
    X, y = make_training_data()

    keep = y != "spoofing"

    with pytest.raises(ValueError) as error:
        make_trainer().train(
            X[keep],
            y[keep],
        )

    assert "spoofing" in str(error.value)


def test_save_models_creates_expected_files(
    tmp_path: Path,
):
    X, y = make_training_data()

    trainer = make_trainer()

    result = trainer.train(
        X,
        y,
    )

    stage1_file, stage2_file = trainer.save_models(
        result=result,
        output_directory=tmp_path,
    )

    assert stage1_file == (tmp_path / "stage1-attack-detector.joblib")

    assert stage2_file == (tmp_path / "stage2-attack-classifier.joblib")

    assert stage1_file.is_file()
    assert stage2_file.is_file()

    loaded_stage1 = joblib.load(stage1_file)

    loaded_stage2 = joblib.load(stage2_file)

    np.testing.assert_array_equal(
        loaded_stage1.classes_,
        np.array([0, 1]),
    )

    np.testing.assert_array_equal(
        loaded_stage2.classes_,
        np.array([1, 2, 3]),
    )


def test_save_models_refuses_overwrite(
    tmp_path: Path,
):
    X, y = make_training_data()

    trainer = make_trainer()

    result = trainer.train(
        X,
        y,
    )

    trainer.save_models(
        result=result,
        output_directory=tmp_path,
    )

    with pytest.raises(FileExistsError):
        trainer.save_models(
            result=result,
            output_directory=tmp_path,
        )
