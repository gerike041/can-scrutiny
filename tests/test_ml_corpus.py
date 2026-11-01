from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from can_scrutiny.ml.corpus import (
    FEATURE_COLUMNS,
    NumpyPartitionLoader,
)


def make_dataset(
    path: Path,
    *,
    labels: list[str],
) -> None:
    rows = []

    for index, label in enumerate(labels):
        row = {
            "arbitration_id": (0x100 + index),
            "is_extended_id": 0,
            "dlc": 8,
            "byte_0": index,
            "byte_1": index + 1,
            "byte_2": index + 2,
            "byte_3": index + 3,
            "byte_4": index + 4,
            "byte_5": index + 5,
            "byte_6": index + 6,
            "byte_7": index + 7,
            "inter_arrival_time": (0.001 * index),
            "id_inter_arrival_time": (0.002 * index),
            "same_payload_as_previous_id": 0,
            "changed_byte_count": 8,
            "label": label,
        }

        rows.append(row)

    frame = pd.DataFrame(rows)

    path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    frame.to_csv(
        path,
        index=False,
    )


def test_numpy_partition_loader_loads_single_dataset(
    tmp_path: Path,
):
    dataset = tmp_path / "normal_001_dataset.csv"

    make_dataset(
        dataset,
        labels=[
            "normal",
            "fuzzing",
            "replay",
            "spoofing",
        ],
    )

    loader = NumpyPartitionLoader()

    result = loader.load([dataset])

    assert result.sample_count == 4

    assert result.feature_count == len(FEATURE_COLUMNS)

    assert result.features.shape == (
        4,
        len(FEATURE_COLUMNS),
    )

    assert result.labels.shape == (4,)


def test_numpy_partition_loader_uses_float32_features(
    tmp_path: Path,
):
    dataset = tmp_path / "dataset.csv"

    make_dataset(
        dataset,
        labels=[
            "normal",
            "fuzzing",
        ],
    )

    result = NumpyPartitionLoader().load([dataset])

    assert result.features.dtype == np.float32


def test_numpy_partition_loader_uses_uint8_labels(
    tmp_path: Path,
):
    dataset = tmp_path / "dataset.csv"

    make_dataset(
        dataset,
        labels=[
            "normal",
            "fuzzing",
            "replay",
            "spoofing",
        ],
    )

    result = NumpyPartitionLoader().load([dataset])

    assert result.labels.dtype == np.uint8


def test_numpy_partition_loader_encodes_labels_in_expected_order(
    tmp_path: Path,
):
    dataset = tmp_path / "dataset.csv"

    make_dataset(
        dataset,
        labels=[
            "normal",
            "fuzzing",
            "replay",
            "spoofing",
        ],
    )

    result = NumpyPartitionLoader().load([dataset])

    assert result.labels.tolist() == [
        0,
        1,
        2,
        3,
    ]

    assert result.label_names == (
        "normal",
        "fuzzing",
        "replay",
        "spoofing",
    )


def test_numpy_partition_loader_combines_multiple_files(
    tmp_path: Path,
):
    first = tmp_path / "first.csv"

    second = tmp_path / "second.csv"

    make_dataset(
        first,
        labels=[
            "normal",
            "normal",
        ],
    )

    make_dataset(
        second,
        labels=[
            "fuzzing",
            "replay",
            "spoofing",
        ],
    )

    result = NumpyPartitionLoader().load(
        [
            first,
            second,
        ]
    )

    assert result.sample_count == 5

    assert result.labels.tolist() == [
        0,
        0,
        1,
        2,
        3,
    ]


def test_numpy_partition_loader_preserves_feature_order(
    tmp_path: Path,
):
    dataset = tmp_path / "dataset.csv"

    make_dataset(
        dataset,
        labels=[
            "normal",
        ],
    )

    result = NumpyPartitionLoader().load([dataset])

    assert result.feature_names == FEATURE_COLUMNS

    assert result.features[
        0,
        0,
    ] == pytest.approx(0x100)

    assert result.features[
        0,
        2,
    ] == pytest.approx(8)


def test_numpy_partition_loader_rejects_empty_file_list():
    loader = NumpyPartitionLoader()

    with pytest.raises(
        ValueError,
        match="must not be empty",
    ):
        loader.load([])


def test_numpy_partition_loader_rejects_missing_file(
    tmp_path: Path,
):
    missing = tmp_path / "missing.csv"

    loader = NumpyPartitionLoader()

    with pytest.raises(
        FileNotFoundError,
        match="does not exist",
    ):
        loader.load([missing])


def test_numpy_partition_loader_rejects_empty_dataset(
    tmp_path: Path,
):
    dataset = tmp_path / "empty.csv"

    dataset.write_text(
        ",".join(
            [
                *FEATURE_COLUMNS,
                "label",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    loader = NumpyPartitionLoader()

    with pytest.raises(
        ValueError,
        match="contains no frames",
    ):
        loader.load([dataset])


def test_numpy_partition_loader_rejects_unsupported_label(
    tmp_path: Path,
):
    dataset = tmp_path / "dataset.csv"

    make_dataset(
        dataset,
        labels=[
            "normal",
            "unknown",
        ],
    )

    loader = NumpyPartitionLoader()

    with pytest.raises(
        ValueError,
        match="unsupported labels",
    ):
        loader.load([dataset])


def test_numpy_partition_loader_rejects_non_finite_feature(
    tmp_path: Path,
):
    dataset = tmp_path / "dataset.csv"

    make_dataset(
        dataset,
        labels=[
            "normal",
            "fuzzing",
        ],
    )

    frame = pd.read_csv(dataset)

    frame.loc[
        0,
        "inter_arrival_time",
    ] = np.nan

    frame.to_csv(
        dataset,
        index=False,
    )

    loader = NumpyPartitionLoader()

    with pytest.raises(
        ValueError,
        match="non-finite",
    ):
        loader.load([dataset])


def test_numpy_partition_loader_reports_expected_memory_shape(
    tmp_path: Path,
):
    dataset = tmp_path / "dataset.csv"

    make_dataset(
        dataset,
        labels=[
            "normal",
            "fuzzing",
            "replay",
        ],
    )

    result = NumpyPartitionLoader().load([dataset])

    expected_bytes = 3 * len(FEATURE_COLUMNS) * 4

    assert result.features.nbytes == expected_bytes

    assert result.labels.nbytes == 3
