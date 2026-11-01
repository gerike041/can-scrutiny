import csv
import math

import pytest

from can_scrutiny.features.extractor import FeatureExtractor
from can_scrutiny.ml.dataset import MLDatasetLoader


DATASET_HEADER = (
    [
        "timestamp",
        "relative_time",
        "channel",
        "capture_id",
        "scenario",
    ]
    + list(FeatureExtractor.FEATURE_NAMES)
    + [
        "label",
        "attack_run_id",
    ]
)


def make_dataset_row(
    capture_id="capture_001",
    label="normal",
    feature_values=None,
):
    """Create one valid labeled dataset row."""

    if feature_values is None:
        feature_values = {
            feature_name: index
            for index, feature_name in enumerate(
                FeatureExtractor.FEATURE_NAMES,
                start=1,
            )
        }

    row = {
        "timestamp": "100.0",
        "relative_time": "0.0",
        "channel": "vcan0",
        "capture_id": capture_id,
        "scenario": "normal",
        "label": label,
        "attack_run_id": "",
    }

    for feature_name in (
        FeatureExtractor.FEATURE_NAMES
    ):
        row[feature_name] = str(
            feature_values[feature_name]
        )

    return row


def create_dataset_file(
    tmp_path,
    filename="dataset.csv",
    rows=None,
    header=None,
):
    """Create a labeled dataset CSV file."""

    if rows is None:
        rows = []

    if header is None:
        header = DATASET_HEADER

    path = tmp_path / filename

    with path.open(
        "w",
        newline="",
    ) as csv_file:
        writer = csv.DictWriter(
            csv_file,
            fieldnames=header,
        )

        writer.writeheader()

        for row in rows:
            writer.writerow(row)

    return path


def test_load_single_dataset(tmp_path):
    dataset_file = create_dataset_file(
        tmp_path,
        rows=[
            make_dataset_row(
                capture_id="capture_001",
                label="normal",
            ),
            make_dataset_row(
                capture_id="capture_001",
                label="fuzzing",
            ),
        ],
    )

    loader = MLDatasetLoader()

    dataset = loader.load(
        [
            str(dataset_file),
        ]
    )

    assert len(dataset.features) == 2

    assert dataset.labels == [
        "normal",
        "fuzzing",
    ]

    assert dataset.capture_ids == [
        "capture_001",
        "capture_001",
    ]

    assert dataset.feature_names == (
        FeatureExtractor.FEATURE_NAMES
    )


def test_load_multiple_dataset_files(tmp_path):
    first_file = create_dataset_file(
        tmp_path,
        filename="first.csv",
        rows=[
            make_dataset_row(
                capture_id="capture_001",
                label="normal",
            ),
        ],
    )

    second_file = create_dataset_file(
        tmp_path,
        filename="second.csv",
        rows=[
            make_dataset_row(
                capture_id="capture_002",
                label="spoofing",
            ),
        ],
    )

    loader = MLDatasetLoader()

    dataset = loader.load(
        [
            str(first_file),
            str(second_file),
        ]
    )

    assert len(dataset.features) == 2

    assert dataset.labels == [
        "normal",
        "spoofing",
    ]

    assert dataset.capture_ids == [
        "capture_001",
        "capture_002",
    ]


def test_feature_vector_uses_defined_feature_order(
    tmp_path,
):
    feature_values = {
        feature_name: (
            index * 10
        )
        for index, feature_name in enumerate(
            FeatureExtractor.FEATURE_NAMES,
            start=1,
        )
    }

    dataset_file = create_dataset_file(
        tmp_path,
        rows=[
            make_dataset_row(
                feature_values=feature_values,
            ),
        ],
    )

    loader = MLDatasetLoader()

    dataset = loader.load(
        [
            str(dataset_file),
        ]
    )

    expected = [
        float(
            feature_values[feature_name]
        )
        for feature_name in (
            FeatureExtractor.FEATURE_NAMES
        )
    ]

    assert dataset.features[0] == expected


def test_metadata_is_not_in_feature_vector(
    tmp_path,
):
    row = make_dataset_row()

    row["timestamp"] = "999999.0"
    row["relative_time"] = "123.0"
    row["scenario"] = "spoofing"
    row["attack_run_id"] = "spoof_001"

    dataset_file = create_dataset_file(
        tmp_path,
        rows=[
            row
        ],
    )

    loader = MLDatasetLoader()

    dataset = loader.load(
        [
            str(dataset_file),
        ]
    )

    assert len(
        dataset.features[0]
    ) == len(
        FeatureExtractor.FEATURE_NAMES
    )

    assert dataset.feature_names == (
        FeatureExtractor.FEATURE_NAMES
    )


def test_label_is_normalized_to_lowercase(
    tmp_path,
):
    dataset_file = create_dataset_file(
        tmp_path,
        rows=[
            make_dataset_row(
                label=" SPOOFING ",
            ),
        ],
    )

    loader = MLDatasetLoader()

    dataset = loader.load(
        [
            str(dataset_file),
        ]
    )

    assert dataset.labels == [
        "spoofing"
    ]


def test_no_dataset_files_is_rejected():
    loader = MLDatasetLoader()

    with pytest.raises(
        ValueError
    ) as error:
        loader.load([])

    assert "At least one" in str(
        error.value
    )


def test_duplicate_dataset_paths_are_rejected(
    tmp_path,
):
    dataset_file = create_dataset_file(
        tmp_path,
        rows=[
            make_dataset_row(),
        ],
    )

    loader = MLDatasetLoader()

    with pytest.raises(
        ValueError
    ) as error:
        loader.load(
            [
                str(dataset_file),
                str(dataset_file),
            ]
        )

    assert "must be unique" in str(
        error.value
    )


def test_missing_dataset_file_is_rejected(
    tmp_path,
):
    missing_file = (
        tmp_path / "missing.csv"
    )

    loader = MLDatasetLoader()

    with pytest.raises(
        RuntimeError
    ) as error:
        loader.load(
            [
                str(missing_file),
            ]
        )

    assert "does not exist" in str(
        error.value
    )


def test_empty_dataset_file_is_rejected(
    tmp_path,
):
    dataset_file = create_dataset_file(
        tmp_path,
        rows=[],
    )

    loader = MLDatasetLoader()

    with pytest.raises(
        RuntimeError
    ) as error:
        loader.load(
            [
                str(dataset_file),
            ]
        )

    assert "does not contain any samples" in str(
        error.value
    )


def test_missing_feature_column_is_rejected(
    tmp_path,
):
    header = [
        column
        for column in DATASET_HEADER
        if column != "byte_7"
    ]

    dataset_file = create_dataset_file(
        tmp_path,
        rows=[],
        header=header,
    )

    loader = MLDatasetLoader()

    with pytest.raises(
        RuntimeError
    ) as error:
        loader.load(
            [
                str(dataset_file),
            ]
        )

    assert "missing required columns" in str(
        error.value
    )


def test_unsupported_label_is_rejected(
    tmp_path,
):
    dataset_file = create_dataset_file(
        tmp_path,
        rows=[
            make_dataset_row(
                label="unknown_attack",
            ),
        ],
    )

    loader = MLDatasetLoader()

    with pytest.raises(
        RuntimeError
    ) as error:
        loader.load(
            [
                str(dataset_file),
            ]
        )

    assert "Invalid machine-learning data" in str(
        error.value
    )


def test_empty_capture_id_is_rejected(
    tmp_path,
):
    dataset_file = create_dataset_file(
        tmp_path,
        rows=[
            make_dataset_row(
                capture_id="",
            ),
        ],
    )

    loader = MLDatasetLoader()

    with pytest.raises(
        RuntimeError
    ):
        loader.load(
            [
                str(dataset_file),
            ]
        )


def test_multiple_capture_ids_in_one_file_are_rejected(
    tmp_path,
):
    dataset_file = create_dataset_file(
        tmp_path,
        rows=[
            make_dataset_row(
                capture_id="capture_001",
            ),
            make_dataset_row(
                capture_id="capture_002",
            ),
        ],
    )

    loader = MLDatasetLoader()

    with pytest.raises(
        RuntimeError
    ) as error:
        loader.load(
            [
                str(dataset_file),
            ]
        )

    assert "multiple capture_id" in str(
        error.value
    )


@pytest.mark.parametrize(
    "invalid_value",
    [
        math.nan,
        math.inf,
        -math.inf,
    ],
)
def test_non_finite_feature_is_rejected(
    tmp_path,
    invalid_value,
):
    row = make_dataset_row()

    row["inter_arrival_time"] = str(
        invalid_value
    )

    dataset_file = create_dataset_file(
        tmp_path,
        rows=[
            row
        ],
    )

    loader = MLDatasetLoader()

    with pytest.raises(
        RuntimeError
    ) as error:
        loader.load(
            [
                str(dataset_file),
            ]
        )

    assert "Invalid machine-learning data" in str(
        error.value
    )