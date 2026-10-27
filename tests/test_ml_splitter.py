import math

import pytest

from can_scrutiny.ml.dataset import LoadedDataset
from can_scrutiny.ml.splitter import CaptureLevelSplitter


FEATURE_NAMES = (
    "feature_1",
    "feature_2",
)


def create_dataset(
    capture_ids,
):
    """Create a simple valid LoadedDataset."""

    features = []
    labels = []

    for index, capture_id in enumerate(
        capture_ids
    ):
        features.append(
            [
                float(index),
                float(index + 1),
            ]
        )

        labels.append(
            "normal"
        )

    return LoadedDataset(
        features=features,
        labels=labels,
        capture_ids=list(capture_ids),
        feature_names=FEATURE_NAMES,
    )


def get_unique_captures(
    dataset,
):
    """Return the capture IDs contained in one subset."""

    return set(
        dataset.capture_ids
    )


def test_default_split_has_no_capture_leakage():
    dataset = create_dataset(
        [
            f"capture_{index:03d}"
            for index in range(10)
        ]
    )

    splitter = CaptureLevelSplitter(
        seed=42,
    )

    split = splitter.split(
        dataset
    )

    train_captures = get_unique_captures(
        split.train
    )

    validation_captures = get_unique_captures(
        split.validation
    )

    test_captures = get_unique_captures(
        split.test
    )

    assert not (
        train_captures
        & validation_captures
    )

    assert not (
        train_captures
        & test_captures
    )

    assert not (
        validation_captures
        & test_captures
    )


def test_all_samples_are_preserved():
    dataset = create_dataset(
        [
            f"capture_{index:03d}"
            for index in range(10)
        ]
    )

    splitter = CaptureLevelSplitter(
        seed=42,
    )

    split = splitter.split(
        dataset
    )

    total_samples = (
        len(split.train.features)
        + len(split.validation.features)
        + len(split.test.features)
    )

    assert total_samples == len(
        dataset.features
    )


def test_default_capture_counts():
    dataset = create_dataset(
        [
            f"capture_{index:03d}"
            for index in range(10)
        ]
    )

    splitter = CaptureLevelSplitter(
        seed=42,
    )

    split = splitter.split(
        dataset
    )

    assert len(
        get_unique_captures(
            split.train
        )
    ) == 7

    assert len(
        get_unique_captures(
            split.validation
        )
    ) == 2

    assert len(
        get_unique_captures(
            split.test
        )
    ) == 1


def test_same_seed_produces_same_split():
    dataset = create_dataset(
        [
            f"capture_{index:03d}"
            for index in range(12)
        ]
    )

    first_splitter = (
        CaptureLevelSplitter(
            seed=123,
        )
    )

    second_splitter = (
        CaptureLevelSplitter(
            seed=123,
        )
    )

    first_split = (
        first_splitter.split(
            dataset
        )
    )

    second_split = (
        second_splitter.split(
            dataset
        )
    )

    assert (
        first_split.train.capture_ids
        == second_split.train.capture_ids
    )

    assert (
        first_split.validation.capture_ids
        == second_split.validation.capture_ids
    )

    assert (
        first_split.test.capture_ids
        == second_split.test.capture_ids
    )


def test_all_frames_from_one_capture_stay_together():
    dataset = create_dataset(
        [
            "capture_001",
            "capture_001",
            "capture_001",
            "capture_002",
            "capture_002",
            "capture_003",
            "capture_003",
            "capture_004",
            "capture_004",
            "capture_005",
            "capture_005",
        ]
    )

    splitter = CaptureLevelSplitter(
        train_ratio=0.6,
        validation_ratio=0.2,
        test_ratio=0.2,
        seed=42,
    )

    split = splitter.split(
        dataset
    )

    subsets = [
        split.train,
        split.validation,
        split.test,
    ]

    for capture_id in set(
        dataset.capture_ids
    ):
        containing_subsets = sum(
            capture_id
            in subset.capture_ids
            for subset in subsets
        )

        assert containing_subsets == 1

        original_count = (
            dataset.capture_ids.count(
                capture_id
            )
        )

        subset_count = sum(
            subset.capture_ids.count(
                capture_id
            )
            for subset in subsets
        )

        assert (
            subset_count
            == original_count
        )


def test_smallest_valid_three_way_split():
    dataset = create_dataset(
        [
            "capture_001",
            "capture_002",
            "capture_003",
        ]
    )

    splitter = CaptureLevelSplitter(
        seed=42,
    )

    split = splitter.split(
        dataset
    )

    assert len(
        set(split.train.capture_ids)
    ) == 1

    assert len(
        set(split.validation.capture_ids)
    ) == 1

    assert len(
        set(split.test.capture_ids)
    ) == 1


def test_zero_test_ratio_is_supported():
    dataset = create_dataset(
        [
            f"capture_{index:03d}"
            for index in range(10)
        ]
    )

    splitter = CaptureLevelSplitter(
        train_ratio=0.8,
        validation_ratio=0.2,
        test_ratio=0.0,
        seed=42,
    )

    split = splitter.split(
        dataset
    )

    assert len(
        set(split.train.capture_ids)
    ) == 8

    assert len(
        set(split.validation.capture_ids)
    ) == 2

    assert split.test.features == []
    assert split.test.labels == []
    assert split.test.capture_ids == []

    assert (
        split.test.feature_names
        == FEATURE_NAMES
    )


def test_not_enough_unique_captures_is_rejected():
    dataset = create_dataset(
        [
            "capture_001",
            "capture_001",
            "capture_002",
            "capture_002",
        ]
    )

    splitter = CaptureLevelSplitter()

    with pytest.raises(
        RuntimeError
    ) as error:
        splitter.split(
            dataset
        )

    assert (
        "Not enough unique captures"
        in str(error.value)
    )


def test_ratios_must_sum_to_one():
    with pytest.raises(
        ValueError
    ) as error:
        CaptureLevelSplitter(
            train_ratio=0.7,
            validation_ratio=0.2,
            test_ratio=0.2,
        )

    assert "sum to 1.0" in str(
        error.value
    )


def test_negative_ratio_is_rejected():
    with pytest.raises(
        ValueError
    ):
        CaptureLevelSplitter(
            train_ratio=0.8,
            validation_ratio=0.3,
            test_ratio=-0.1,
        )


@pytest.mark.parametrize(
    "invalid_ratio",
    [
        math.nan,
        math.inf,
        -math.inf,
    ],
)
def test_non_finite_ratio_is_rejected(
    invalid_ratio,
):
    with pytest.raises(
        ValueError
    ):
        CaptureLevelSplitter(
            train_ratio=invalid_ratio,
            validation_ratio=0.0,
            test_ratio=0.0,
        )


def test_zero_train_ratio_is_rejected():
    with pytest.raises(
        ValueError
    ) as error:
        CaptureLevelSplitter(
            train_ratio=0.0,
            validation_ratio=0.5,
            test_ratio=0.5,
        )

    assert (
        "train_ratio must be greater than zero"
        in str(error.value)
    )


def test_empty_dataset_is_rejected():
    dataset = LoadedDataset(
        features=[],
        labels=[],
        capture_ids=[],
        feature_names=FEATURE_NAMES,
    )

    splitter = CaptureLevelSplitter()

    with pytest.raises(
        ValueError
    ) as error:
        splitter.split(
            dataset
        )

    assert "cannot be empty" in str(
        error.value
    )


def test_mismatched_label_count_is_rejected():
    dataset = LoadedDataset(
        features=[
            [1.0, 2.0],
            [3.0, 4.0],
        ],
        labels=[
            "normal",
        ],
        capture_ids=[
            "capture_001",
            "capture_002",
        ],
        feature_names=FEATURE_NAMES,
    )

    splitter = CaptureLevelSplitter()

    with pytest.raises(
        ValueError
    ) as error:
        splitter.split(
            dataset
        )

    assert (
        "Feature and label counts"
        in str(error.value)
    )


def test_mismatched_capture_id_count_is_rejected():
    dataset = LoadedDataset(
        features=[
            [1.0, 2.0],
            [3.0, 4.0],
        ],
        labels=[
            "normal",
            "normal",
        ],
        capture_ids=[
            "capture_001",
        ],
        feature_names=FEATURE_NAMES,
    )

    splitter = CaptureLevelSplitter()

    with pytest.raises(
        ValueError
    ) as error:
        splitter.split(
            dataset
        )

    assert (
        "Feature and capture_id counts"
        in str(error.value)
    )


def test_empty_feature_names_is_rejected():
    dataset = LoadedDataset(
        features=[
            [1.0, 2.0],
        ],
        labels=[
            "normal",
        ],
        capture_ids=[
            "capture_001",
        ],
        feature_names=(),
    )

    splitter = CaptureLevelSplitter()

    with pytest.raises(
        ValueError
    ) as error:
        splitter.split(
            dataset
        )

    assert (
        "feature_names cannot be empty"
        in str(error.value)
    )


def test_feature_vector_length_mismatch_is_rejected():
    dataset = LoadedDataset(
        features=[
            [1.0],
        ],
        labels=[
            "normal",
        ],
        capture_ids=[
            "capture_001",
        ],
        feature_names=FEATURE_NAMES,
    )

    splitter = CaptureLevelSplitter()

    with pytest.raises(
        ValueError
    ) as error:
        splitter.split(
            dataset
        )

    assert (
        "Feature vector length"
        in str(error.value)
    )


def test_empty_capture_id_is_rejected():
    dataset = LoadedDataset(
        features=[
            [1.0, 2.0],
        ],
        labels=[
            "normal",
        ],
        capture_ids=[
            "   ",
        ],
        feature_names=FEATURE_NAMES,
    )

    splitter = CaptureLevelSplitter()

    with pytest.raises(
        ValueError
    ) as error:
        splitter.split(
            dataset
        )

    assert (
        "capture_id cannot be empty"
        in str(error.value)
    )