import json
from pathlib import Path
from types import SimpleNamespace

import numpy as np
import pandas as pd
import pytest

import can_scrutiny.ml.evaluation_runner as evaluation_runner

from can_scrutiny.ml.evaluation_runner import (
    HybridEvaluationRunner,
)
from can_scrutiny.ml.hybrid_predictor import (
    HYBRID_FEATURE_COLUMNS,
)


def write_manifest(
    path: Path,
    *,
    validation=None,
    challenge_v1=None,
    test=None,
):
    payload = {
        "train": [],
        "validation": (validation if validation is not None else []),
        "challenge_v1": (challenge_v1 if challenge_v1 is not None else []),
        "test": (test if test is not None else []),
    }

    path.write_text(
        json.dumps(payload),
        encoding="utf-8",
    )


def write_dataset(
    path: Path,
    labels,
):
    rows = []

    for index, label in enumerate(labels):
        row = {
            feature: float(index + feature_index)
            for feature_index, feature in enumerate(HYBRID_FEATURE_COLUMNS)
        }

        row["label"] = label

        rows.append(row)

    pd.DataFrame(rows).to_csv(
        path,
        index=False,
    )


def create_model_files(
    directory: Path,
):
    directory.mkdir(
        parents=True,
        exist_ok=True,
    )

    (directory / "stage1-attack-detector.joblib").write_bytes(b"fake")

    (directory / "stage2-attack-classifier.joblib").write_bytes(b"fake")


def test_hybrid_evaluation_perfect_predictions(
    tmp_path,
    monkeypatch,
):
    manifest_file = tmp_path / "manifest.json"

    dataset_directory = tmp_path / "datasets"

    model_directory = tmp_path / "models"

    results_directory = tmp_path / "results"

    dataset_directory.mkdir()

    write_manifest(
        manifest_file,
        validation=["data/datasets_v2/" "capture_001_dataset.csv"],
    )

    write_dataset(
        dataset_directory / "capture_001_dataset.csv",
        [
            "normal",
            "fuzzing",
            "replay",
            "spoofing",
        ],
    )

    create_model_files(model_directory)

    predictions = iter(
        [
            0,
            1,
            2,
            3,
        ]
    )

    class FakePredictor:
        @classmethod
        def from_files(
            cls,
            **kwargs,
        ):
            return cls()

        def predict_batch(
            self,
            features,
        ):
            label_ids = np.asarray(
                [next(predictions) for _ in range(len(features))],
                dtype=np.uint8,
            )

            return SimpleNamespace(
                label_ids=label_ids,
                attack_probabilities=(
                    np.zeros(
                        len(features),
                        dtype=np.float64,
                    )
                ),
            )

    monkeypatch.setattr(
        evaluation_runner,
        "HybridPredictor",
        FakePredictor,
    )

    runner = HybridEvaluationRunner(
        manifest_file=(manifest_file),
        dataset_directory=(dataset_directory),
        models_directory=(model_directory),
        results_directory=(results_directory),
    )

    result = runner.run(partition="validation")

    assert result.partition == "validation"

    assert result.capture_ids == ("capture_001",)

    assert result.evaluation.sample_count == 4

    assert result.evaluation.accuracy == pytest.approx(1.0)

    assert result.evaluation.macro_f1 == pytest.approx(1.0)

    assert result.metrics_file.is_file()


def test_hybrid_evaluation_supports_multiple_captures(
    tmp_path,
    monkeypatch,
):
    manifest_file = tmp_path / "manifest.json"

    dataset_directory = tmp_path / "datasets"

    model_directory = tmp_path / "models"

    results_directory = tmp_path / "results"

    dataset_directory.mkdir()

    write_manifest(
        manifest_file,
        validation=[
            "data/datasets_v2/" "capture_001_dataset.csv",
            "data/datasets_v2/" "capture_002_dataset.csv",
        ],
    )

    write_dataset(
        dataset_directory / "capture_001_dataset.csv",
        [
            "normal",
            "fuzzing",
        ],
    )

    write_dataset(
        dataset_directory / "capture_002_dataset.csv",
        [
            "replay",
            "spoofing",
        ],
    )

    create_model_files(model_directory)

    predictions = iter(
        [
            0,
            1,
            2,
            3,
        ]
    )

    class FakePredictor:
        @classmethod
        def from_files(
            cls,
            **kwargs,
        ):
            return cls()

        def predict_batch(
            self,
            features,
        ):
            label_ids = np.asarray(
                [next(predictions) for _ in range(len(features))],
                dtype=np.uint8,
            )

            return SimpleNamespace(
                label_ids=label_ids,
                attack_probabilities=(
                    np.zeros(
                        len(features),
                        dtype=np.float64,
                    )
                ),
            )

    monkeypatch.setattr(
        evaluation_runner,
        "HybridPredictor",
        FakePredictor,
    )

    result = HybridEvaluationRunner(
        manifest_file=(manifest_file),
        dataset_directory=(dataset_directory),
        models_directory=(model_directory),
        results_directory=(results_directory),
    ).run(partition="validation")

    assert result.capture_ids == (
        "capture_001",
        "capture_002",
    )

    assert result.evaluation.sample_count == 4

    assert result.evaluation.accuracy == pytest.approx(1.0)


def test_hybrid_evaluation_rejects_invalid_partition(
    tmp_path,
):
    runner = HybridEvaluationRunner(
        manifest_file=(tmp_path / "manifest.json"),
    )

    with pytest.raises(ValueError) as error:
        runner.run(partition="train")

    assert "Unsupported hybrid evaluation" in str(error.value)


def test_hybrid_evaluation_rejects_empty_partition(
    tmp_path,
):
    manifest_file = tmp_path / "manifest.json"

    write_manifest(
        manifest_file,
        validation=[],
    )

    runner = HybridEvaluationRunner(
        manifest_file=(manifest_file),
    )

    with pytest.raises(ValueError) as error:
        runner.run(partition="validation")

    assert "empty" in str(error.value)


def test_hybrid_evaluation_requires_model_files(
    tmp_path,
):
    manifest_file = tmp_path / "manifest.json"

    dataset_directory = tmp_path / "datasets"

    dataset_directory.mkdir()

    write_manifest(
        manifest_file,
        validation=["capture_001"],
    )

    write_dataset(
        dataset_directory / "capture_001_dataset.csv",
        ["normal"],
    )

    runner = HybridEvaluationRunner(
        manifest_file=(manifest_file),
        dataset_directory=(dataset_directory),
        models_directory=(tmp_path / "missing_models"),
    )

    with pytest.raises(FileNotFoundError) as error:
        runner.run(partition="validation")

    assert "Stage 1 model does not exist" in str(error.value)


def test_hybrid_evaluation_rejects_unknown_label(
    tmp_path,
    monkeypatch,
):
    manifest_file = tmp_path / "manifest.json"

    dataset_directory = tmp_path / "datasets"

    model_directory = tmp_path / "models"

    dataset_directory.mkdir()

    write_manifest(
        manifest_file,
        validation=["capture_001"],
    )

    write_dataset(
        dataset_directory / "capture_001_dataset.csv",
        ["unknown"],
    )

    create_model_files(model_directory)

    class FakePredictor:
        @classmethod
        def from_files(
            cls,
            **kwargs,
        ):
            return cls()

    monkeypatch.setattr(
        evaluation_runner,
        "HybridPredictor",
        FakePredictor,
    )

    runner = HybridEvaluationRunner(
        manifest_file=(manifest_file),
        dataset_directory=(dataset_directory),
        models_directory=(model_directory),
    )

    with pytest.raises(ValueError) as error:
        runner.run(partition="validation")

    assert "unsupported label" in str(error.value)
