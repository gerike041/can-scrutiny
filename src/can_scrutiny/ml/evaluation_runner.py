import json
import math
from dataclasses import asdict, dataclass
from pathlib import Path

import joblib
import pandas as pd

from can_scrutiny.ml.corpus import (
    NumpyPartitionLoader,
)
from can_scrutiny.ml.hybrid_predictor import (
    HYBRID_FEATURE_COLUMNS,
    HybridPredictor,
)
from can_scrutiny.ml.random_forest_trainer import (
    RandomForestTrainer,
)
from can_scrutiny.ml.trainer import (
    EvaluationResult,
    LogisticRegressionTrainer,
    SUPPORTED_LABEL_CODES,
    SUPPORTED_LABELS,
    evaluate_predictions,
)

SUPPORTED_EVALUATION_MODELS = (
    "logistic-regression",
    "random-forest",
)

SUPPORTED_PARTITIONS = (
    "validation",
    "test",
)

SUPPORTED_HYBRID_PARTITIONS = (
    "validation",
    "challenge_v1",
    "test",
)


HYBRID_LABEL_TO_ID = {label: code for code, label in enumerate(SUPPORTED_LABELS)}


@dataclass(frozen=True)
class MLEvaluationRunResult:
    model_name: str
    partition: str
    model_file: Path
    metrics_file: Path
    evaluation: EvaluationResult


@dataclass(frozen=True)
class HybridEvaluationRunResult:
    partition: str

    capture_ids: tuple[
        str,
        ...,
    ]

    stage1_model_file: Path
    stage2_model_file: Path

    metrics_file: Path

    attack_threshold: float

    evaluation: EvaluationResult


class MLEvaluationRunner:
    """
    Evaluate an already trained CAN Scrutiny model.

    This component never trains or modifies the model.
    """

    def __init__(
        self,
        *,
        manifest_file: Path = Path("results/ml/split_manifest.json"),
        models_directory: Path = Path("models"),
        results_directory: Path = Path("results/ml"),
    ) -> None:
        self.manifest_file = Path(manifest_file)

        self.models_directory = Path(models_directory)

        self.results_directory = Path(results_directory)

    def run(
        self,
        model_name: str,
        *,
        partition: str,
    ) -> MLEvaluationRunResult:
        if model_name not in SUPPORTED_EVALUATION_MODELS:
            raise ValueError("Unsupported ML model: " f"{model_name}")

        if partition not in SUPPORTED_PARTITIONS:
            raise ValueError("Unsupported evaluation " f"partition: {partition}")

        manifest = self._load_manifest()

        model_file = self.models_directory / f"{model_name}.joblib"

        if not model_file.is_file():
            raise FileNotFoundError("Trained model does not exist: " f"{model_file}")

        dataset_files = [Path(path) for path in manifest[partition]]

        print(f"Loading {partition} partition...")

        loader = NumpyPartitionLoader()

        data = loader.load(dataset_files)

        print(
            f"{partition.capitalize()} frames:",
            data.sample_count,
        )

        print(
            "Loading model:",
            model_file,
        )

        model = joblib.load(model_file)

        print(f"Evaluating {model_name}...")

        if model_name == "logistic-regression":
            trainer = LogisticRegressionTrainer()

        else:
            trainer = RandomForestTrainer()

        evaluation = trainer.evaluate(
            model=model,
            features=data.features,
            labels=data.labels,
        )

        output_directory = self.results_directory / model_name

        output_directory.mkdir(
            parents=True,
            exist_ok=True,
        )

        metrics_file = output_directory / f"{partition}_metrics.json"

        metrics_file.write_text(
            json.dumps(
                asdict(evaluation),
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

        self._print_evaluation(evaluation)

        print()
        print(
            "Metrics saved:",
            metrics_file,
        )

        return MLEvaluationRunResult(
            model_name=model_name,
            partition=partition,
            model_file=model_file,
            metrics_file=metrics_file,
            evaluation=evaluation,
        )

    def _load_manifest(
        self,
    ) -> dict:
        if not self.manifest_file.is_file():
            raise FileNotFoundError(
                "ML split manifest does not exist: " f"{self.manifest_file}"
            )

        manifest = json.loads(self.manifest_file.read_text(encoding="utf-8"))

        for partition in (
            "train",
            "validation",
            "test",
        ):
            if partition not in manifest:
                raise ValueError(
                    "ML split manifest is missing " f"partition: {partition}"
                )

        return manifest

    @staticmethod
    def _print_evaluation(
        evaluation: EvaluationResult,
    ) -> None:
        print()
        print("Evaluation results:")

        print("  Accuracy: " f"{evaluation.accuracy:.6f}")

        print("  Macro precision: " f"{evaluation.macro_precision:.6f}")

        print("  Macro recall: " f"{evaluation.macro_recall:.6f}")

        print("  Macro F1: " f"{evaluation.macro_f1:.6f}")

        print()
        print("Per-class metrics:")

        for metric in evaluation.per_class:
            print(
                f"  {metric.label}: "
                f"precision="
                f"{metric.precision:.6f}, "
                f"recall="
                f"{metric.recall:.6f}, "
                f"F1="
                f"{metric.f1:.6f}"
            )

        print()
        print("Confusion matrix:")

        for row in evaluation.confusion_matrix:
            print(
                " ",
                row,
            )


class HybridEvaluationRunner:
    """
    Evaluate the trained two-stage hybrid
    CAN Scrutiny intrusion-detection model.

    Stage 1:
        normal vs attack

    Stage 2:
        fuzzing / replay / spoofing

    The runner never trains or modifies models.
    """

    STAGE1_MODEL_FILENAME = "stage1-attack-detector.joblib"

    STAGE2_MODEL_FILENAME = "stage2-attack-classifier.joblib"

    def __init__(
        self,
        *,
        manifest_file: Path = Path("results/ml/split_manifest_v2.json"),
        dataset_directory: Path = Path("data/datasets_v2"),
        models_directory: Path = Path("models/production/" "hybrid-random-forest-v2"),
        results_directory: Path = Path("results/ml"),
        attack_threshold: float = 0.50,
    ) -> None:
        self.manifest_file = Path(manifest_file)

        self.dataset_directory = Path(dataset_directory)

        self.models_directory = Path(models_directory)

        self.results_directory = Path(results_directory)

        self.attack_threshold = float(attack_threshold)

        if (
            not math.isfinite(self.attack_threshold)
            or self.attack_threshold < 0.0
            or self.attack_threshold > 1.0
        ):
            raise ValueError("attack_threshold must be " "between 0 and 1.")

    def run(
        self,
        *,
        partition: str,
    ) -> HybridEvaluationRunResult:
        if partition not in SUPPORTED_HYBRID_PARTITIONS:
            raise ValueError("Unsupported hybrid evaluation " f"partition: {partition}")

        manifest = self._load_manifest()

        capture_ids = self._capture_ids_for_partition(
            manifest=manifest,
            partition=partition,
        )

        stage1_model_file = self.models_directory / self.STAGE1_MODEL_FILENAME

        stage2_model_file = self.models_directory / self.STAGE2_MODEL_FILENAME

        if not stage1_model_file.is_file():
            raise FileNotFoundError(
                "Stage 1 model does not exist: " f"{stage1_model_file}"
            )

        if not stage2_model_file.is_file():
            raise FileNotFoundError(
                "Stage 2 model does not exist: " f"{stage2_model_file}"
            )

        print("Loading hybrid models...")

        predictor = HybridPredictor.from_files(
            stage1_model_file=(stage1_model_file),
            stage2_model_file=(stage2_model_file),
            attack_threshold=(self.attack_threshold),
        )

        true_labels: list[int] = []

        predicted_labels: list[int] = []

        print(f"Evaluating {partition} partition...")

        for (
            index,
            capture_id,
        ) in enumerate(
            capture_ids,
            start=1,
        ):
            dataset_file = self.dataset_directory / f"{capture_id}_dataset.csv"

            print(f"[{index}/{len(capture_ids)}] " f"{capture_id}")

            (
                capture_true,
                capture_predictions,
            ) = self._evaluate_dataset(
                dataset_file=(dataset_file),
                predictor=predictor,
            )

            true_labels.extend(capture_true)

            predicted_labels.extend(capture_predictions)

        evaluation = evaluate_predictions(
            labels=true_labels,
            predictions=(predicted_labels),
            evaluation_classes=(SUPPORTED_LABEL_CODES),
            display_labels=(SUPPORTED_LABELS),
        )

        output_directory = self.results_directory / "hybrid-random-forest-v2"

        output_directory.mkdir(
            parents=True,
            exist_ok=True,
        )

        metrics_file = output_directory / f"{partition}_metrics.json"

        metrics_payload = {
            "partition": partition,
            "capture_ids": list(capture_ids),
            "attack_threshold": self.attack_threshold,
            "stage1_model_file": str(stage1_model_file),
            "stage2_model_file": str(stage2_model_file),
            "evaluation": asdict(evaluation),
        }

        metrics_file.write_text(
            json.dumps(
                metrics_payload,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

        MLEvaluationRunner._print_evaluation(evaluation)

        print()
        print(
            "Metrics saved:",
            metrics_file,
        )

        return HybridEvaluationRunResult(
            partition=partition,
            capture_ids=capture_ids,
            stage1_model_file=(stage1_model_file),
            stage2_model_file=(stage2_model_file),
            metrics_file=metrics_file,
            attack_threshold=(self.attack_threshold),
            evaluation=evaluation,
        )

    def _load_manifest(
        self,
    ) -> dict:
        if not self.manifest_file.is_file():
            raise FileNotFoundError(
                "ML split manifest does not exist: " f"{self.manifest_file}"
            )

        try:
            manifest = json.loads(self.manifest_file.read_text(encoding="utf-8"))

        except json.JSONDecodeError as error:
            raise ValueError("ML split manifest is not " "valid JSON.") from error

        if not isinstance(
            manifest,
            dict,
        ):
            raise ValueError("ML split manifest must " "contain a JSON object.")

        return manifest

    def _capture_ids_for_partition(
        self,
        *,
        manifest: dict,
        partition: str,
    ) -> tuple[
        str,
        ...,
    ]:
        if partition not in manifest:
            raise ValueError("ML split manifest is missing " f"partition: {partition}")

        entries = manifest[partition]

        if not isinstance(
            entries,
            list,
        ):
            raise ValueError(
                "ML split manifest partition " "must contain a list: " f"{partition}"
            )

        if not entries:
            raise ValueError("ML split manifest partition " f"is empty: {partition}")

        capture_ids = tuple(self._capture_id_from_entry(entry) for entry in entries)

        if len(capture_ids) != len(set(capture_ids)):
            raise ValueError(
                "ML split manifest partition "
                "contains duplicate captures: "
                f"{partition}"
            )

        return capture_ids

    @staticmethod
    def _capture_id_from_entry(
        entry,
    ) -> str:
        if not isinstance(
            entry,
            str,
        ):
            raise ValueError("ML split manifest capture " "entries must be strings.")

        value = entry.strip()

        if not value:
            raise ValueError("ML split manifest capture " "entry must not be empty.")

        if value.endswith(".csv"):
            stem = Path(value).stem

            if not stem.endswith("_dataset"):
                raise ValueError(
                    "Manifest dataset path " "must end with " "_dataset.csv."
                )

            return stem.removesuffix("_dataset")

        return value

    def _evaluate_dataset(
        self,
        *,
        dataset_file: Path,
        predictor: HybridPredictor,
    ) -> tuple[
        list[int],
        list[int],
    ]:
        if not dataset_file.is_file():
            raise FileNotFoundError("Dataset does not exist: " f"{dataset_file}")

        required_columns = [
            *HYBRID_FEATURE_COLUMNS,
            "label",
        ]

        try:
            dataframe = pd.read_csv(
                dataset_file,
                usecols=required_columns,
                low_memory=False,
            )

        except ValueError as error:
            raise ValueError(
                "Dataset does not contain "
                "all required hybrid columns: "
                f"{dataset_file}"
            ) from error

        if dataframe.empty:
            raise ValueError("Dataset contains no rows: " f"{dataset_file}")

        # Keep the exact feature order used during training.
        feature_matrix = dataframe[list(HYBRID_FEATURE_COLUMNS)].to_numpy(
            dtype="float32",
        )

        mapped_labels = dataframe["label"].map(HYBRID_LABEL_TO_ID)

        if mapped_labels.isna().any():
            invalid_labels = sorted(
                dataframe.loc[
                    mapped_labels.isna(),
                    "label",
                ]
                .astype(str)
                .unique()
                .tolist()
            )

            raise ValueError(
                "Dataset contains unsupported " "labels: " + ", ".join(invalid_labels)
            )

        batch_prediction = predictor.predict_batch(feature_matrix)

        if len(batch_prediction.label_ids) != len(dataframe):
            raise RuntimeError(
                "Hybrid predictor returned " "an unexpected number of " "predictions."
            )

        true_labels = mapped_labels.astype("uint8").tolist()

        predicted_labels = batch_prediction.label_ids.astype("uint8").tolist()

        return (
            true_labels,
            predicted_labels,
        )
