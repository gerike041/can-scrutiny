import json
import random
from dataclasses import dataclass
from pathlib import Path

ML_CLASSES = (
    "normal",
    "fuzzing",
    "spoofing",
    "replay",
)


@dataclass(frozen=True)
class DatasetSplitManifest:
    """
    Capture-level ML dataset split.

    Dataset files are assigned to exactly one of:
    - train
    - validation
    - test
    """

    train: tuple[Path, ...]
    validation: tuple[Path, ...]
    test: tuple[Path, ...]
    seed: int

    @property
    def total_capture_count(
        self,
    ) -> int:
        return len(self.train) + len(self.validation) + len(self.test)


class DatasetSplitManifestBuilder:
    """
    Build a deterministic class-aware capture-level split.

    The final CAN Scrutiny training corpus contains:

    - 10 normal captures
    - 10 fuzzing captures
    - 10 spoofing captures
    - 10 replay captures

    Each class is independently shuffled and split into:

    - 6 train captures
    - 2 validation captures
    - 2 test captures

    Replay-source captures are intentionally excluded.
    """

    CAPTURES_PER_CLASS = 10

    TRAIN_PER_CLASS = 6
    VALIDATION_PER_CLASS = 2
    TEST_PER_CLASS = 2

    def __init__(
        self,
        dataset_directory: Path = Path("data/datasets"),
        *,
        seed: int = 42,
    ) -> None:
        self.dataset_directory = Path(dataset_directory)

        self.seed = seed

    def build(
        self,
    ) -> DatasetSplitManifest:
        """
        Build the final deterministic ML split.
        """

        train: list[Path] = []
        validation: list[Path] = []
        test: list[Path] = []

        for class_name in ML_CLASSES:
            class_files = self._class_dataset_files(class_name)

            # Each class receives its own deterministic
            # random stream. Therefore changing the order
            # of ML_CLASSES cannot silently change splits
            # inside another class.
            random_generator = random.Random(f"{self.seed}:" f"{class_name}")

            shuffled = list(class_files)

            random_generator.shuffle(shuffled)

            train_end = self.TRAIN_PER_CLASS

            validation_end = train_end + self.VALIDATION_PER_CLASS

            test_end = validation_end + self.TEST_PER_CLASS

            train.extend(shuffled[0:train_end])

            validation.extend(shuffled[train_end:validation_end])

            test.extend(shuffled[validation_end:test_end])

        manifest = DatasetSplitManifest(
            train=tuple(train),
            validation=tuple(validation),
            test=tuple(test),
            seed=self.seed,
        )

        self._validate_manifest(manifest)

        return manifest

    def write_json(
        self,
        manifest: DatasetSplitManifest,
        output_file: Path,
    ) -> Path:
        """
        Persist a manifest for experiment reproducibility.
        """

        output_file = Path(output_file)

        output_file.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        data = {
            "seed": manifest.seed,
            "train": [str(path) for path in manifest.train],
            "validation": [str(path) for path in manifest.validation],
            "test": [str(path) for path in manifest.test],
        }

        with output_file.open(
            "w",
            encoding="utf-8",
        ) as file:
            json.dump(
                data,
                file,
                indent=2,
            )

            file.write("\n")

        return output_file

    def _class_dataset_files(
        self,
        class_name: str,
    ) -> tuple[Path, ...]:
        """
        Return the expected ten final datasets for one
        capture class.
        """

        files = tuple(
            self.dataset_directory / (f"{class_name}_" f"{index:03d}" "_dataset.csv")
            for index in range(
                1,
                self.CAPTURES_PER_CLASS + 1,
            )
        )

        missing = [path for path in files if not path.is_file()]

        if missing:
            raise FileNotFoundError(
                "Required ML datasets are missing "
                f"for class '{class_name}': " + ", ".join(str(path) for path in missing)
            )

        return files

    @staticmethod
    def _capture_class(
        path: Path,
    ) -> str:
        filename = path.name

        for class_name in ML_CLASSES:
            prefix = f"{class_name}_"

            if filename.startswith(prefix):
                return class_name

        raise ValueError(
            "Unable to determine capture class " f"from dataset path: {path}"
        )

    def _validate_manifest(
        self,
        manifest: DatasetSplitManifest,
    ) -> None:
        """
        Verify split sizes, class balance and leakage.
        """

        if len(manifest.train) != (len(ML_CLASSES) * self.TRAIN_PER_CLASS):
            raise RuntimeError("Unexpected training capture count.")

        if len(manifest.validation) != (len(ML_CLASSES) * self.VALIDATION_PER_CLASS):
            raise RuntimeError("Unexpected validation capture count.")

        if len(manifest.test) != (len(ML_CLASSES) * self.TEST_PER_CLASS):
            raise RuntimeError("Unexpected test capture count.")

        all_files = (
            list(manifest.train) + list(manifest.validation) + list(manifest.test)
        )

        if len(set(all_files)) != len(all_files):
            raise RuntimeError("Dataset split contains capture leakage.")

        for partition_name, files, expected in (
            (
                "train",
                manifest.train,
                self.TRAIN_PER_CLASS,
            ),
            (
                "validation",
                manifest.validation,
                self.VALIDATION_PER_CLASS,
            ),
            (
                "test",
                manifest.test,
                self.TEST_PER_CLASS,
            ),
        ):
            counts = {class_name: 0 for class_name in ML_CLASSES}

            for path in files:
                capture_class = self._capture_class(path)

                counts[capture_class] += 1

            for (
                class_name,
                count,
            ) in counts.items():
                if count != expected:
                    raise RuntimeError(
                        f"Partition "
                        f"'{partition_name}' "
                        f"contains {count} "
                        f"'{class_name}' captures; "
                        f"expected {expected}."
                    )
