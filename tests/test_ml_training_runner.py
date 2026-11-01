import json
from pathlib import Path

import numpy as np
import pytest

import can_scrutiny.ml.training_runner as training_runner

from can_scrutiny.ml.corpus import (
    LoadedArrayPartition,
)
from can_scrutiny.ml.training_runner import (
    MLTrainingRunner,
)

FEATURE_NAMES = tuple(f"feature_{index}" for index in range(15))

LABEL_NAMES = (
    "normal",
    "fuzzing",
    "replay",
    "spoofing",
)


def fake_partition():
    base_features = np.array(
        [
            [0.0] * 15,
            [0.1] * 15,
            [0.2] * 15,
            [0.3] * 15,
            [10.0] * 15,
            [10.1] * 15,
            [20.0] * 15,
            [20.1] * 15,
            [30.0] * 15,
            [30.1] * 15,
        ],
        dtype=np.float32,
    )

    base_labels = np.array(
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

    features = np.tile(
        base_features,
        (10, 1),
    )

    labels = np.tile(
        base_labels,
        10,
    )

    return LoadedArrayPartition(
        features=features,
        labels=labels,
        feature_names=FEATURE_NAMES,
        label_names=LABEL_NAMES,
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
        training_runner,
        "NumpyPartitionLoader",
        FakeLoader,
    )

    return loaded


def test_training_runner_rejects_unknown_model(
    tmp_path: Path,
):
    manifest = tmp_path / "manifest.json"

    create_manifest(manifest)

    runner = MLTrainingRunner(
        manifest_file=manifest,
    )

    with pytest.raises(
        ValueError,
        match="Unsupported ML model",
    ):
        runner.run("unknown")


def test_training_runner_does_not_load_test_partition(
    tmp_path: Path,
    monkeypatch,
):
    manifest = tmp_path / "manifest.json"

    create_manifest(manifest)

    loaded = install_fake_loader(monkeypatch)

    runner = MLTrainingRunner(
        manifest_file=manifest,
        models_directory=(tmp_path / "models"),
        results_directory=(tmp_path / "results"),
    )

    runner.run("logistic-regression")

    assert len(loaded) == 2

    loaded_paths = {path.name for call in loaded for path in call}

    assert "train.csv" in loaded_paths

    assert "validation.csv" in loaded_paths

    assert "test.csv" not in loaded_paths


def test_logistic_regression_training_outputs_files(
    tmp_path: Path,
    monkeypatch,
):
    manifest = tmp_path / "manifest.json"

    create_manifest(manifest)

    install_fake_loader(monkeypatch)

    runner = MLTrainingRunner(
        manifest_file=manifest,
        models_directory=(tmp_path / "models"),
        results_directory=(tmp_path / "results"),
    )

    result = runner.run("logistic-regression")

    assert result.model_file.is_file()

    assert result.metrics_file.is_file()

    assert result.config_file.is_file()

    assert result.model_name == "logistic-regression"


def test_random_forest_training_outputs_files(
    tmp_path: Path,
    monkeypatch,
):
    manifest = tmp_path / "manifest.json"

    create_manifest(manifest)

    install_fake_loader(monkeypatch)

    runner = MLTrainingRunner(
        manifest_file=manifest,
        models_directory=(tmp_path / "models"),
        results_directory=(tmp_path / "results"),
    )

    result = runner.run("random-forest")

    assert result.model_file.is_file()

    assert result.metrics_file.is_file()

    assert result.config_file.is_file()

    assert result.model_name == "random-forest"


def test_random_forest_config_records_sqrt_balancing(
    tmp_path: Path,
    monkeypatch,
):
    manifest = tmp_path / "manifest.json"

    create_manifest(manifest)

    install_fake_loader(monkeypatch)

    runner = MLTrainingRunner(
        manifest_file=manifest,
        models_directory=(tmp_path / "models"),
        results_directory=(tmp_path / "results"),
    )

    result = runner.run("random-forest")

    config = json.loads(result.config_file.read_text(encoding="utf-8"))

    assert config["class_weight_strategy"] == "sqrt_balanced"

    assert config["max_samples"] == 0.5


def test_missing_manifest_is_rejected(
    tmp_path: Path,
):
    runner = MLTrainingRunner(manifest_file=(tmp_path / "missing.json"))

    with pytest.raises(
        FileNotFoundError,
        match="does not exist",
    ):
        runner.run("logistic-regression")
