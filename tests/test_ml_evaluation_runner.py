import json
from pathlib import Path

import numpy as np
import pytest

import can_scrutiny.ml.evaluation_runner as evaluation_runner

from can_scrutiny.ml.corpus import (
    LoadedArrayPartition,
)
from can_scrutiny.ml.evaluation_runner import (
    MLEvaluationRunner,
)
from can_scrutiny.ml.trainer import (
    ClassMetrics,
    EvaluationResult,
)

FEATURE_NAMES = tuple(f"feature_{index}" for index in range(15))

LABEL_NAMES = (
    "normal",
    "fuzzing",
    "replay",
    "spoofing",
)


def fake_partition():
    features = np.zeros(
        (8, 15),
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

    return LoadedArrayPartition(
        features=features,
        labels=labels,
        feature_names=FEATURE_NAMES,
        label_names=LABEL_NAMES,
    )


def fake_evaluation():
    return EvaluationResult(
        accuracy=0.9,
        macro_precision=0.8,
        macro_recall=0.7,
        macro_f1=0.75,
        sample_count=8,
        labels=LABEL_NAMES,
        per_class=(
            ClassMetrics(
                label="normal",
                precision=0.9,
                recall=0.9,
                f1=0.9,
                support=2,
            ),
            ClassMetrics(
                label="fuzzing",
                precision=0.8,
                recall=0.8,
                f1=0.8,
                support=2,
            ),
            ClassMetrics(
                label="replay",
                precision=0.7,
                recall=0.7,
                f1=0.7,
                support=2,
            ),
            ClassMetrics(
                label="spoofing",
                precision=0.6,
                recall=0.6,
                f1=0.6,
                support=2,
            ),
        ),
        confusion_matrix=(
            (2, 0, 0, 0),
            (0, 2, 0, 0),
            (0, 0, 2, 0),
            (0, 0, 0, 2),
        ),
    )


def create_manifest(
    path: Path,
):
    data = {
        "seed": 42,
        "train": [
            "train.csv",
        ],
        "validation": [
            "validation.csv",
        ],
        "test": [
            "test.csv",
        ],
    }

    path.write_text(
        json.dumps(data),
        encoding="utf-8",
    )


def create_model_file(
    directory: Path,
    model_name: str,
):
    directory.mkdir(
        parents=True,
        exist_ok=True,
    )

    model_file = directory / f"{model_name}.joblib"

    model_file.write_bytes(b"fake-model")

    return model_file


def install_fake_loader(
    monkeypatch,
):
    loaded = []

    class FakeLoader:
        def load(
            self,
            files,
        ):
            loaded.append(tuple(files))

            return fake_partition()

    monkeypatch.setattr(
        evaluation_runner,
        "NumpyPartitionLoader",
        FakeLoader,
    )

    return loaded


def install_fake_joblib(
    monkeypatch,
):
    fake_model = object()

    monkeypatch.setattr(
        evaluation_runner.joblib,
        "load",
        lambda path: fake_model,
    )

    return fake_model


def test_evaluation_runner_rejects_unknown_model(
    tmp_path: Path,
):
    manifest = tmp_path / "manifest.json"

    create_manifest(manifest)

    runner = MLEvaluationRunner(
        manifest_file=manifest,
    )

    with pytest.raises(
        ValueError,
        match="Unsupported ML model",
    ):
        runner.run(
            "unknown",
            partition="test",
        )


def test_evaluation_runner_rejects_unknown_partition(
    tmp_path: Path,
):
    manifest = tmp_path / "manifest.json"

    create_manifest(manifest)

    runner = MLEvaluationRunner(
        manifest_file=manifest,
    )

    with pytest.raises(
        ValueError,
        match="Unsupported evaluation partition",
    ):
        runner.run(
            "logistic-regression",
            partition="train",
        )


def test_evaluation_runner_rejects_missing_model(
    tmp_path: Path,
):
    manifest = tmp_path / "manifest.json"

    create_manifest(manifest)

    runner = MLEvaluationRunner(
        manifest_file=manifest,
        models_directory=(tmp_path / "models"),
    )

    with pytest.raises(
        FileNotFoundError,
        match="Trained model does not exist",
    ):
        runner.run(
            "logistic-regression",
            partition="test",
        )


def test_evaluation_runner_loads_only_requested_test_partition(
    tmp_path: Path,
    monkeypatch,
):
    manifest = tmp_path / "manifest.json"

    create_manifest(manifest)

    models_directory = tmp_path / "models"

    create_model_file(
        models_directory,
        "logistic-regression",
    )

    loaded = install_fake_loader(monkeypatch)

    install_fake_joblib(monkeypatch)

    class FakeTrainer:
        def evaluate(
            self,
            *,
            model,
            features,
            labels,
        ):
            return fake_evaluation()

    monkeypatch.setattr(
        evaluation_runner,
        "LogisticRegressionTrainer",
        FakeTrainer,
    )

    runner = MLEvaluationRunner(
        manifest_file=manifest,
        models_directory=(models_directory),
        results_directory=(tmp_path / "results"),
    )

    runner.run(
        "logistic-regression",
        partition="test",
    )

    assert len(loaded) == 1

    loaded_paths = {path.name for call in loaded for path in call}

    assert "test.csv" in loaded_paths

    assert "train.csv" not in loaded_paths

    assert "validation.csv" not in loaded_paths


def test_logistic_regression_evaluation_writes_metrics(
    tmp_path: Path,
    monkeypatch,
):
    manifest = tmp_path / "manifest.json"

    create_manifest(manifest)

    models_directory = tmp_path / "models"

    create_model_file(
        models_directory,
        "logistic-regression",
    )

    install_fake_loader(monkeypatch)

    install_fake_joblib(monkeypatch)

    class FakeTrainer:
        def evaluate(
            self,
            *,
            model,
            features,
            labels,
        ):
            return fake_evaluation()

    monkeypatch.setattr(
        evaluation_runner,
        "LogisticRegressionTrainer",
        FakeTrainer,
    )

    runner = MLEvaluationRunner(
        manifest_file=manifest,
        models_directory=(models_directory),
        results_directory=(tmp_path / "results"),
    )

    result = runner.run(
        "logistic-regression",
        partition="test",
    )

    assert result.metrics_file.is_file()

    assert result.partition == "test"

    assert result.model_name == "logistic-regression"

    data = json.loads(result.metrics_file.read_text(encoding="utf-8"))

    assert data["macro_f1"] == pytest.approx(0.75)


def test_random_forest_uses_random_forest_trainer(
    tmp_path: Path,
    monkeypatch,
):
    manifest = tmp_path / "manifest.json"

    create_manifest(manifest)

    models_directory = tmp_path / "models"

    create_model_file(
        models_directory,
        "random-forest",
    )

    install_fake_loader(monkeypatch)

    install_fake_joblib(monkeypatch)

    called = {
        "random_forest": False,
    }

    class FakeRandomForestTrainer:
        def __init__(
            self,
        ):
            called["random_forest"] = True

        def evaluate(
            self,
            *,
            model,
            features,
            labels,
        ):
            return fake_evaluation()

    monkeypatch.setattr(
        evaluation_runner,
        "RandomForestTrainer",
        FakeRandomForestTrainer,
    )

    runner = MLEvaluationRunner(
        manifest_file=manifest,
        models_directory=(models_directory),
        results_directory=(tmp_path / "results"),
    )

    result = runner.run(
        "random-forest",
        partition="test",
    )

    assert called["random_forest"] is True

    assert result.model_name == "random-forest"


def test_validation_partition_can_be_evaluated(
    tmp_path: Path,
    monkeypatch,
):
    manifest = tmp_path / "manifest.json"

    create_manifest(manifest)

    models_directory = tmp_path / "models"

    create_model_file(
        models_directory,
        "logistic-regression",
    )

    loaded = install_fake_loader(monkeypatch)

    install_fake_joblib(monkeypatch)

    class FakeTrainer:
        def evaluate(
            self,
            *,
            model,
            features,
            labels,
        ):
            return fake_evaluation()

    monkeypatch.setattr(
        evaluation_runner,
        "LogisticRegressionTrainer",
        FakeTrainer,
    )

    runner = MLEvaluationRunner(
        manifest_file=manifest,
        models_directory=(models_directory),
        results_directory=(tmp_path / "results"),
    )

    runner.run(
        "logistic-regression",
        partition="validation",
    )

    assert len(loaded) == 1

    assert loaded[0][0].name == "validation.csv"


def test_missing_manifest_is_rejected(
    tmp_path: Path,
):
    runner = MLEvaluationRunner(manifest_file=(tmp_path / "missing.json"))

    with pytest.raises(
        FileNotFoundError,
        match="does not exist",
    ):
        runner.run(
            "logistic-regression",
            partition="test",
        )
