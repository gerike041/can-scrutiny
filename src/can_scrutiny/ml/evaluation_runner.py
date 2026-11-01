import json
from dataclasses import asdict, dataclass
from pathlib import Path

import joblib

from can_scrutiny.ml.corpus import (
    NumpyPartitionLoader,
)
from can_scrutiny.ml.random_forest_trainer import (
    RandomForestTrainer,
)
from can_scrutiny.ml.trainer import (
    EvaluationResult,
    LogisticRegressionTrainer,
)

SUPPORTED_EVALUATION_MODELS = (
    "logistic-regression",
    "random-forest",
)

SUPPORTED_PARTITIONS = (
    "validation",
    "test",
)


@dataclass(frozen=True)
class MLEvaluationRunResult:
    model_name: str
    partition: str
    model_file: Path
    metrics_file: Path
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
            raise ValueError("Unsupported evaluation partition: " f"{partition}")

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

        print(f"  Accuracy: " f"{evaluation.accuracy:.6f}")

        print(f"  Macro precision: " f"{evaluation.macro_precision:.6f}")

        print(f"  Macro recall: " f"{evaluation.macro_recall:.6f}")

        print(f"  Macro F1: " f"{evaluation.macro_f1:.6f}")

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
