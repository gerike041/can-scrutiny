import json
from pathlib import Path

import pytest

from can_scrutiny.ml.manifest import (
    ML_CLASSES,
    DatasetSplitManifestBuilder,
)


def create_final_datasets(
    directory: Path,
) -> None:
    directory.mkdir(
        parents=True,
        exist_ok=True,
    )

    for class_name in ML_CLASSES:
        for index in range(
            1,
            11,
        ):
            (directory / (f"{class_name}_" f"{index:03d}" "_dataset.csv")).write_text(
                "header\n",
                encoding="utf-8",
            )


def test_manifest_contains_40_captures(
    tmp_path: Path,
):
    dataset_directory = tmp_path / "datasets"

    create_final_datasets(dataset_directory)

    manifest = DatasetSplitManifestBuilder(dataset_directory).build()

    assert manifest.total_capture_count == 40

    assert len(manifest.train) == 24

    assert len(manifest.validation) == 8

    assert len(manifest.test) == 8


def test_manifest_has_no_capture_leakage(
    tmp_path: Path,
):
    dataset_directory = tmp_path / "datasets"

    create_final_datasets(dataset_directory)

    manifest = DatasetSplitManifestBuilder(dataset_directory).build()

    train = set(manifest.train)

    validation = set(manifest.validation)

    test = set(manifest.test)

    assert train.isdisjoint(validation)

    assert train.isdisjoint(test)

    assert validation.isdisjoint(test)


def test_manifest_has_expected_class_distribution(
    tmp_path: Path,
):
    dataset_directory = tmp_path / "datasets"

    create_final_datasets(dataset_directory)

    builder = DatasetSplitManifestBuilder(dataset_directory)

    manifest = builder.build()

    for (
        partition,
        expected_per_class,
    ) in (
        (
            manifest.train,
            6,
        ),
        (
            manifest.validation,
            2,
        ),
        (
            manifest.test,
            2,
        ),
    ):
        for class_name in ML_CLASSES:
            count = sum(
                1 for path in partition if path.name.startswith(f"{class_name}_")
            )

            assert count == expected_per_class


def test_manifest_is_deterministic(
    tmp_path: Path,
):
    dataset_directory = tmp_path / "datasets"

    create_final_datasets(dataset_directory)

    first = DatasetSplitManifestBuilder(
        dataset_directory,
        seed=42,
    ).build()

    second = DatasetSplitManifestBuilder(
        dataset_directory,
        seed=42,
    ).build()

    assert first == second


def test_different_seed_changes_manifest(
    tmp_path: Path,
):
    dataset_directory = tmp_path / "datasets"

    create_final_datasets(dataset_directory)

    first = DatasetSplitManifestBuilder(
        dataset_directory,
        seed=42,
    ).build()

    second = DatasetSplitManifestBuilder(
        dataset_directory,
        seed=99,
    ).build()

    assert first != second


def test_replay_source_files_are_not_in_manifest(
    tmp_path: Path,
):
    dataset_directory = tmp_path / "datasets"

    create_final_datasets(dataset_directory)

    (dataset_directory / "replay_source_001_dataset.csv").write_text(
        "header\n",
        encoding="utf-8",
    )

    manifest = DatasetSplitManifestBuilder(dataset_directory).build()

    all_files = manifest.train + manifest.validation + manifest.test

    assert all("replay_source" not in path.name for path in all_files)


def test_manifest_rejects_missing_dataset(
    tmp_path: Path,
):
    dataset_directory = tmp_path / "datasets"

    create_final_datasets(dataset_directory)

    (dataset_directory / "fuzzing_004_dataset.csv").unlink()

    with pytest.raises(
        FileNotFoundError,
        match="Required ML datasets are missing",
    ):
        (DatasetSplitManifestBuilder(dataset_directory).build())


def test_manifest_can_be_written_to_json(
    tmp_path: Path,
):
    dataset_directory = tmp_path / "datasets"

    create_final_datasets(dataset_directory)

    builder = DatasetSplitManifestBuilder(
        dataset_directory,
        seed=42,
    )

    manifest = builder.build()

    output_file = tmp_path / "results" / "split_manifest.json"

    result = builder.write_json(
        manifest,
        output_file,
    )

    assert result == output_file

    assert output_file.is_file()

    data = json.loads(output_file.read_text(encoding="utf-8"))

    assert data["seed"] == 42

    assert len(data["train"]) == 24

    assert len(data["validation"]) == 8

    assert len(data["test"]) == 8
