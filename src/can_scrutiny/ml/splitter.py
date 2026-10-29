import math
import random
from dataclasses import dataclass

from can_scrutiny.ml.dataset import LoadedDataset


@dataclass(frozen=True)
class DatasetSplit:
    """Train, validation and test subsets of an ML dataset."""

    train: LoadedDataset
    validation: LoadedDataset
    test: LoadedDataset


class CaptureLevelSplitter:
    """Split an ML dataset by complete CAN captures."""

    def __init__(
        self,
        train_ratio: float = 0.70,
        validation_ratio: float = 0.15,
        test_ratio: float = 0.15,
        seed: int = 42,
    ):
        self._validate_ratios(
            train_ratio=train_ratio,
            validation_ratio=validation_ratio,
            test_ratio=test_ratio,
        )

        self.train_ratio = train_ratio
        self.validation_ratio = validation_ratio
        self.test_ratio = test_ratio
        self.seed = seed

    def split(
        self,
        dataset: LoadedDataset,
    ) -> DatasetSplit:
        """Split a dataset without separating frames from one capture."""

        self._validate_dataset(
            dataset
        )

        unique_capture_ids = sorted(
            set(dataset.capture_ids)
        )

        active_split_count = sum(
            ratio > 0
            for ratio in (
                self.train_ratio,
                self.validation_ratio,
                self.test_ratio,
            )
        )

        if (
            len(unique_capture_ids)
            < active_split_count
        ):
            raise RuntimeError(
                "Not enough unique captures for "
                "the requested dataset split. "
                f"At least {active_split_count} "
                "unique captures are required."
            )

        random_generator = random.Random(
            self.seed
        )

        random_generator.shuffle(
            unique_capture_ids
        )

        (
            train_count,
            validation_count,
            test_count,
        ) = self._allocate_capture_counts(
            capture_count=len(
                unique_capture_ids
            )
        )

        train_end = train_count

        validation_end = (
            train_end
            + validation_count
        )

        train_capture_ids = set(
            unique_capture_ids[
                :train_end
            ]
        )

        validation_capture_ids = set(
            unique_capture_ids[
                train_end:validation_end
            ]
        )

        test_capture_ids = set(
            unique_capture_ids[
                validation_end:
            ]
        )

        self._validate_capture_separation(
            train_capture_ids=(
                train_capture_ids
            ),
            validation_capture_ids=(
                validation_capture_ids
            ),
            test_capture_ids=(
                test_capture_ids
            ),
        )

        return DatasetSplit(
            train=self._create_subset(
                dataset=dataset,
                selected_capture_ids=(
                    train_capture_ids
                ),
            ),
            validation=self._create_subset(
                dataset=dataset,
                selected_capture_ids=(
                    validation_capture_ids
                ),
            ),
            test=self._create_subset(
                dataset=dataset,
                selected_capture_ids=(
                    test_capture_ids
                ),
            ),
        )

    def _allocate_capture_counts(
        self,
        capture_count: int,
    ) -> tuple[int, int, int]:
        """Convert split ratios into numbers of complete captures."""

        ratios = [
            self.train_ratio,
            self.validation_ratio,
            self.test_ratio,
        ]

        exact_counts = [
            capture_count * ratio
            for ratio in ratios
        ]

        counts = [
            math.floor(value)
            for value in exact_counts
        ]

        remaining = (
            capture_count
            - sum(counts)
        )

        fractional_parts = [
            (
                exact_counts[index]
                - counts[index]
            )
            for index in range(3)
        ]

        allocation_order = sorted(
            range(3),
            key=lambda index: (
                fractional_parts[index],
                ratios[index],
                -index,
            ),
            reverse=True,
        )

        for index in allocation_order:
            if remaining == 0:
                break

            counts[index] += 1
            remaining -= 1

        for index, ratio in enumerate(
            ratios
        ):
            if (
                ratio > 0
                and counts[index] == 0
            ):
                donor_index = self._find_donor_split(
                    counts=counts,
                    ratios=ratios,
                )

                if donor_index is None:
                    raise RuntimeError(
                        "Unable to allocate at least "
                        "one capture to every active split."
                    )

                counts[donor_index] -= 1
                counts[index] += 1

        if sum(counts) != capture_count:
            raise RuntimeError(
                "Internal dataset split allocation error."
            )

        return (
            counts[0],
            counts[1],
            counts[2],
        )

    @staticmethod
    def _find_donor_split(
        counts: list[int],
        ratios: list[float],
    ) -> int | None:
        """Find a split that can donate one capture."""

        candidates = [
            index
            for index in range(3)
            if (
                ratios[index] > 0
                and counts[index] > 1
            )
        ]

        if not candidates:
            return None

        return max(
            candidates,
            key=lambda index: (
                counts[index],
                ratios[index],
                -index,
            ),
        )

    @staticmethod
    def _create_subset(
        dataset: LoadedDataset,
        selected_capture_ids: set[str],
    ) -> LoadedDataset:
        """Create a dataset containing only selected captures."""

        features: list[
            list[float]
        ] = []

        labels: list[str] = []

        capture_ids: list[str] = []

        for (
            feature_vector,
            label,
            capture_id,
        ) in zip(
            dataset.features,
            dataset.labels,
            dataset.capture_ids,
        ):
            if (
                capture_id
                not in selected_capture_ids
            ):
                continue

            features.append(
                list(feature_vector)
            )

            labels.append(
                label
            )

            capture_ids.append(
                capture_id
            )

        return LoadedDataset(
            features=features,
            labels=labels,
            capture_ids=capture_ids,
            feature_names=(
                dataset.feature_names
            ),
        )

    @staticmethod
    def _validate_capture_separation(
        train_capture_ids: set[str],
        validation_capture_ids: set[str],
        test_capture_ids: set[str],
    ) -> None:
        """Verify that no capture occurs in multiple subsets."""

        if (
            train_capture_ids
            & validation_capture_ids
        ):
            raise RuntimeError(
                "Capture leakage detected between "
                "training and validation datasets."
            )

        if (
            train_capture_ids
            & test_capture_ids
        ):
            raise RuntimeError(
                "Capture leakage detected between "
                "training and test datasets."
            )

        if (
            validation_capture_ids
            & test_capture_ids
        ):
            raise RuntimeError(
                "Capture leakage detected between "
                "validation and test datasets."
            )

    @staticmethod
    def _validate_ratios(
        train_ratio: float,
        validation_ratio: float,
        test_ratio: float,
    ) -> None:
        """Validate dataset split ratios."""

        ratios = (
            train_ratio,
            validation_ratio,
            test_ratio,
        )

        for ratio in ratios:
            if not math.isfinite(
                ratio
            ):
                raise ValueError(
                    "Dataset split ratios must be finite."
                )

            if ratio < 0:
                raise ValueError(
                    "Dataset split ratios cannot be negative."
                )

        if not math.isclose(
            sum(ratios),
            1.0,
            rel_tol=0.0,
            abs_tol=1e-9,
        ):
            raise ValueError(
                "Dataset split ratios must sum to 1.0."
            )

        if train_ratio == 0:
            raise ValueError(
                "train_ratio must be greater than zero."
            )

    @staticmethod
    def _validate_dataset(
        dataset: LoadedDataset,
    ) -> None:
        """Validate the loaded dataset before splitting."""

        sample_count = len(
            dataset.features
        )

        if sample_count == 0:
            raise ValueError(
                "Dataset cannot be empty."
            )

        if (
            len(dataset.labels)
            != sample_count
        ):
            raise ValueError(
                "Feature and label counts do not match."
            )

        if (
            len(dataset.capture_ids)
            != sample_count
        ):
            raise ValueError(
                "Feature and capture_id counts do not match."
            )

        if not dataset.feature_names:
            raise ValueError(
                "Dataset feature_names cannot be empty."
            )

        expected_feature_count = len(
            dataset.feature_names
        )

        for feature_vector in (
            dataset.features
        ):
            if (
                len(feature_vector)
                != expected_feature_count
            ):
                raise ValueError(
                    "Feature vector length does not "
                    "match feature_names."
                )

        for capture_id in (
            dataset.capture_ids
        ):
            if not capture_id.strip():
                raise ValueError(
                    "capture_id cannot be empty."
                )

class ClassAwareCaptureLevelSplitter(
    CaptureLevelSplitter
):
    """
    Split an ML dataset by complete captures while preserving
    capture-level class representation across subsets.

    A capture is classified as:
    - normal, if every frame is labeled normal;
    - an attack class, if its non-normal frames contain exactly
      one attack label.

    Captures containing multiple different attack labels are
    rejected because they cannot be assigned to one class for
    stratified splitting.
    """

    NORMAL_LABEL = "normal"

    def split(
        self,
        dataset: LoadedDataset,
    ) -> DatasetSplit:
        """Create class-aware train, validation and test splits."""

        self._validate_dataset(
            dataset
        )

        captures_by_class = (
            self._group_captures_by_class(
                dataset
            )
        )

        active_split_count = sum(
            ratio > 0
            for ratio in (
                self.train_ratio,
                self.validation_ratio,
                self.test_ratio,
            )
        )

        for (
            capture_class,
            capture_ids,
        ) in captures_by_class.items():

            if (
                len(capture_ids)
                < active_split_count
            ):
                raise RuntimeError(
                    "Not enough captures for class "
                    f"'{capture_class}'. "
                    f"At least {active_split_count} "
                    "independent captures are required "
                    "for the requested split."
                )

        random_generator = random.Random(
            self.seed
        )

        train_capture_ids: set[str] = set()
        validation_capture_ids: set[str] = set()
        test_capture_ids: set[str] = set()

        for capture_class in sorted(
            captures_by_class
        ):
            class_capture_ids = sorted(
                captures_by_class[
                    capture_class
                ]
            )

            random_generator.shuffle(
                class_capture_ids
            )

            (
                train_count,
                validation_count,
                test_count,
            ) = self._allocate_capture_counts(
                capture_count=len(
                    class_capture_ids
                )
            )

            train_end = (
                train_count
            )

            validation_end = (
                train_end
                + validation_count
            )

            train_capture_ids.update(
                class_capture_ids[
                    :train_end
                ]
            )

            validation_capture_ids.update(
                class_capture_ids[
                    train_end:
                    validation_end
                ]
            )

            test_capture_ids.update(
                class_capture_ids[
                    validation_end:
                ]
            )

        self._validate_capture_separation(
            train_capture_ids=(
                train_capture_ids
            ),
            validation_capture_ids=(
                validation_capture_ids
            ),
            test_capture_ids=(
                test_capture_ids
            ),
        )

        return DatasetSplit(
            train=self._create_subset(
                dataset=dataset,
                selected_capture_ids=(
                    train_capture_ids
                ),
            ),
            validation=self._create_subset(
                dataset=dataset,
                selected_capture_ids=(
                    validation_capture_ids
                ),
            ),
            test=self._create_subset(
                dataset=dataset,
                selected_capture_ids=(
                    test_capture_ids
                ),
            ),
        )

    @classmethod
    def _group_captures_by_class(
        cls,
        dataset: LoadedDataset,
    ) -> dict[str, set[str]]:
        """
        Determine one experimental class for every capture.

        Attack captures may contain many normal frames. The capture
        class is therefore determined from its non-normal labels.
        """

        labels_by_capture: dict[
            str,
            set[str],
        ] = {}

        for (
            capture_id,
            label,
        ) in zip(
            dataset.capture_ids,
            dataset.labels,
        ):
            labels_by_capture.setdefault(
                capture_id,
                set(),
            ).add(
                label
            )

        captures_by_class: dict[
            str,
            set[str],
        ] = {}

        for (
            capture_id,
            labels,
        ) in labels_by_capture.items():

            attack_labels = (
                labels
                - {
                    cls.NORMAL_LABEL
                }
            )

            if not attack_labels:
                capture_class = (
                    cls.NORMAL_LABEL
                )

            elif (
                len(attack_labels)
                == 1
            ):
                capture_class = next(
                    iter(
                        attack_labels
                    )
                )

            else:
                raise ValueError(
                    "Capture contains multiple attack "
                    "classes and cannot be used for "
                    "class-aware splitting: "
                    f"{capture_id} -> "
                    f"{sorted(attack_labels)}"
                )

            captures_by_class.setdefault(
                capture_class,
                set(),
            ).add(
                capture_id
            )

        return captures_by_class