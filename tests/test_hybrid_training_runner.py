import json
from pathlib import Path
from types import SimpleNamespace

import numpy as np
import pandas as pd
import pytest

from can_scrutiny.ml.hybrid_predictor import (
    HYBRID_FEATURE_COLUMNS,
)
from can_scrutiny.ml.hybrid_training_runner import (
    HybridTrainingRunner,
)


class FakeHybridTrainer:
    def __init__(self):
        self.received_X = None
        self.received_y = None

        self.saved_result = None
        self.saved_directory = None
        self.saved_overwrite = None

    def train(
        self,
        X,
        y,
    ):
        self.received_X = X.copy()
        self.received_y = y.copy()

        return SimpleNamespace(
            training_frames=len(X),
            attack_training_frames=int(np.sum(y != 0)),
        )

    def save_models(
        self,
        result,
        output_directory,
        overwrite=False,
    ):
        self.saved_result = result
        self.saved_directory = Path(output_directory)

        self.saved_overwrite = overwrite

        return (
            self.saved_directory / "stage1-attack-detector.joblib",
            self.saved_directory / "stage2-attack-classifier.joblib",
        )


def make_dataset(
    path: Path,
    labels: list[str],
):
    rows = []

    for index, label in enumerate(labels):
        row = {
            feature_name: float(index + feature_index)
            for feature_index, feature_name in enumerate(HYBRID_FEATURE_COLUMNS)
        }

        row["label"] = label

        rows.append(row)

    pd.DataFrame(rows).to_csv(
        path,
        index=False,
    )


def write_manifest(
    path: Path,
    train,
):
    path.write_text(
        json.dumps(
            {
                "train": train,
                "validation": ["validation_001"],
                "test": [],
                "challenge_v1": ["challenge_001"],
            }
        ),
        encoding="utf-8",
    )


def test_runner_loads_only_training_split(
    tmp_path,
):
    dataset_directory = tmp_path / "datasets"

    dataset_directory.mkdir()

    make_dataset(
        dataset_directory / "normal_001_dataset.csv",
        [
            "normal",
            "normal",
        ],
    )

    make_dataset(
        dataset_directory / "attack_001_dataset.csv",
        [
            "fuzzing",
            "replay",
            "spoofing",
        ],
    )

    manifest = tmp_path / "manifest.json"

    write_manifest(
        manifest,
        [
            "normal_001",
            "attack_001",
        ],
    )

    trainer = FakeHybridTrainer()

    runner = HybridTrainingRunner(
        dataset_directory=dataset_directory,
        trainer=trainer,
    )

    result = runner.run(
        manifest_file=manifest,
        output_directory=(tmp_path / "models"),
    )

    assert result.capture_ids == (
        "normal_001",
        "attack_001",
    )

    assert result.training_frames == 5

    assert result.attack_training_frames == 3

    assert trainer.received_X.shape == (
        5,
        11,
    )

    np.testing.assert_array_equal(
        trainer.received_y,
        np.array(
            [
                0,
                0,
                1,
                2,
                3,
            ],
            dtype=np.uint8,
        ),
    )


def test_validation_and_challenge_are_not_loaded(
    tmp_path,
):
    dataset_directory = tmp_path / "datasets"

    dataset_directory.mkdir()

    make_dataset(
        dataset_directory / "normal_001_dataset.csv",
        [
            "normal",
        ],
    )

    manifest = tmp_path / "manifest.json"

    write_manifest(
        manifest,
        ["normal_001"],
    )

    runner = HybridTrainingRunner(
        dataset_directory=dataset_directory,
        trainer=FakeHybridTrainer(),
    )

    result = runner.run(
        manifest_file=manifest,
        output_directory=(tmp_path / "models"),
    )

    assert len(result.dataset_files) == 1


def test_class_grouped_manifest_is_supported(
    tmp_path,
):
    dataset_directory = tmp_path / "datasets"

    dataset_directory.mkdir()

    for capture_id, label in (
        (
            "normal_001",
            "normal",
        ),
        (
            "fuzzing_001",
            "fuzzing",
        ),
    ):
        make_dataset(
            dataset_directory / f"{capture_id}_dataset.csv",
            [label],
        )

    manifest = tmp_path / "manifest.json"

    write_manifest(
        manifest,
        {
            "normal": ["normal_001"],
            "fuzzing": ["fuzzing_001"],
        },
    )

    result = HybridTrainingRunner(
        dataset_directory=dataset_directory,
        trainer=FakeHybridTrainer(),
    ).run(
        manifest_file=manifest,
        output_directory=(tmp_path / "models"),
    )

    assert result.capture_ids == (
        "normal_001",
        "fuzzing_001",
    )


def test_capture_object_manifest_entry_is_supported(
    tmp_path,
):
    dataset_directory = tmp_path / "datasets"

    dataset_directory.mkdir()

    make_dataset(
        dataset_directory / "normal_001_dataset.csv",
        [
            "normal",
        ],
    )

    manifest = tmp_path / "manifest.json"

    write_manifest(
        manifest,
        [{"capture_id": "normal_001"}],
    )

    result = HybridTrainingRunner(
        dataset_directory=dataset_directory,
        trainer=FakeHybridTrainer(),
    ).run(
        manifest_file=manifest,
        output_directory=(tmp_path / "models"),
    )

    assert result.capture_ids == ("normal_001",)


def test_missing_manifest_is_rejected(
    tmp_path,
):
    runner = HybridTrainingRunner(
        trainer=FakeHybridTrainer(),
    )

    with pytest.raises(FileNotFoundError):
        runner.run(
            manifest_file=(tmp_path / "missing.json"),
            output_directory=(tmp_path / "models"),
        )


def test_manifest_without_train_is_rejected(
    tmp_path,
):
    manifest = tmp_path / "manifest.json"

    manifest.write_text(
        json.dumps({"validation": []}),
        encoding="utf-8",
    )

    runner = HybridTrainingRunner(
        trainer=FakeHybridTrainer(),
    )

    with pytest.raises(ValueError) as error:
        runner.run(
            manifest_file=manifest,
            output_directory=(tmp_path / "models"),
        )

    assert "train split" in str(error.value)


def test_duplicate_capture_is_rejected(
    tmp_path,
):
    manifest = tmp_path / "manifest.json"

    write_manifest(
        manifest,
        [
            "normal_001",
            "normal_001",
        ],
    )

    runner = HybridTrainingRunner(
        trainer=FakeHybridTrainer(),
    )

    with pytest.raises(ValueError) as error:
        runner.run(
            manifest_file=manifest,
            output_directory=(tmp_path / "models"),
        )

    assert "duplicate" in str(error.value).lower()


def test_missing_dataset_is_rejected(
    tmp_path,
):
    manifest = tmp_path / "manifest.json"

    write_manifest(
        manifest,
        ["normal_001"],
    )

    runner = HybridTrainingRunner(
        dataset_directory=(tmp_path / "datasets"),
        trainer=FakeHybridTrainer(),
    )

    with pytest.raises(FileNotFoundError):
        runner.run(
            manifest_file=manifest,
            output_directory=(tmp_path / "models"),
        )


def test_missing_hybrid_feature_is_rejected(
    tmp_path,
):
    dataset_directory = tmp_path / "datasets"

    dataset_directory.mkdir()

    dataset_file = dataset_directory / "normal_001_dataset.csv"

    make_dataset(
        dataset_file,
        ["normal"],
    )

    frame = pd.read_csv(dataset_file)

    frame = frame.drop(columns=["id_count_last_100"])

    frame.to_csv(
        dataset_file,
        index=False,
    )

    manifest = tmp_path / "manifest.json"

    write_manifest(
        manifest,
        ["normal_001"],
    )

    runner = HybridTrainingRunner(
        dataset_directory=dataset_directory,
        trainer=FakeHybridTrainer(),
    )

    with pytest.raises(ValueError) as error:
        runner.run(
            manifest_file=manifest,
            output_directory=(tmp_path / "models"),
        )

    assert "id_count_last_100" in str(error.value)


def test_invalid_label_is_rejected(
    tmp_path,
):
    dataset_directory = tmp_path / "datasets"

    dataset_directory.mkdir()

    make_dataset(
        dataset_directory / "capture_001_dataset.csv",
        ["unknown"],
    )

    manifest = tmp_path / "manifest.json"

    write_manifest(
        manifest,
        ["capture_001"],
    )

    runner = HybridTrainingRunner(
        dataset_directory=dataset_directory,
        trainer=FakeHybridTrainer(),
    )

    with pytest.raises(ValueError) as error:
        runner.run(
            manifest_file=manifest,
            output_directory=(tmp_path / "models"),
        )

    assert "unsupported labels" in str(error.value)


def test_overwrite_is_forwarded_to_trainer(
    tmp_path,
):
    dataset_directory = tmp_path / "datasets"

    dataset_directory.mkdir()

    make_dataset(
        dataset_directory / "normal_001_dataset.csv",
        ["normal"],
    )

    manifest = tmp_path / "manifest.json"

    write_manifest(
        manifest,
        ["normal_001"],
    )

    trainer = FakeHybridTrainer()

    HybridTrainingRunner(
        dataset_directory=dataset_directory,
        trainer=trainer,
    ).run(
        manifest_file=manifest,
        output_directory=(tmp_path / "models"),
        overwrite=True,
    )

    assert trainer.saved_overwrite is True


def test_dataset_path_manifest_entry_is_supported(
    tmp_path,
):
    dataset_directory = tmp_path / "datasets"

    dataset_directory.mkdir()

    make_dataset(
        dataset_directory / "normal_001_dataset.csv",
        ["normal"],
    )

    manifest = tmp_path / "manifest.json"

    write_manifest(
        manifest,
        ["data/datasets/" "normal_001_dataset.csv"],
    )

    result = HybridTrainingRunner(
        dataset_directory=dataset_directory,
        trainer=FakeHybridTrainer(),
    ).run(
        manifest_file=manifest,
        output_directory=(tmp_path / "models"),
    )

    assert result.capture_ids == ("normal_001",)

    assert result.dataset_files == (dataset_directory / "normal_001_dataset.csv",)
