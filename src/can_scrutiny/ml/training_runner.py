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

SUPPORTED_MODELS = (
    "logistic-regression",
    "random-forest",
)


@dataclass(frozen=True)
class MLTrainingRunResult:
    model_name: str
    model_file: Path
    metrics_file: Path
    config_file: Path
    validation: EvaluationResult


class MLTrainingRunner:
    """
    Execute a reproducible CAN Scrutiny ML training run.

    The fixed split manifest determines which captures
    belong to training and validation.

    The test partition is intentionally not loaded here.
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
    ) -> MLTrainingRunResult:
        if model_name not in SUPPORTED_MODELS:
            raise ValueError(
                "Unsupported ML model: "
                f"{model_name}. "
                "Supported models: "
                f"{SUPPORTED_MODELS}"
            )

        manifest = self._load_manifest()

        loader = NumpyPartitionLoader()

        print("Loading training partition...")

        train = loader.load([Path(path) for path in manifest["train"]])

        print(
            "Training frames:",
            train.sample_count,
        )

        print("Loading validation partition...")

        validation = loader.load([Path(path) for path in manifest["validation"]])

        print(
            "Validation frames:",
            validation.sample_count,
        )

        if train.feature_names != validation.feature_names:
            raise RuntimeError(
                "Training and validation " "feature definitions do not match."
            )

        if model_name == ("logistic-regression"):
            return self._run_logistic_regression(
                train,
                validation,
                manifest,
            )

        return self._run_random_forest(
            train,
            validation,
            manifest,
        )

    def _run_logistic_regression(
        self,
        train,
        validation,
        manifest: dict,
    ) -> MLTrainingRunResult:
        trainer = LogisticRegressionTrainer(
            max_iter=1000,
            random_state=42,
        )

        print("Training Logistic Regression...")

        result = trainer.train(
            train_features=(train.features),
            train_labels=(train.labels),
            validation_features=(validation.features),
            validation_labels=(validation.labels),
        )

        if result.validation is None:
            raise RuntimeError(
                "Logistic Regression did not " "produce validation metrics."
            )

        config = {
            "model": ("logistic-regression"),
            "max_iter": 1000,
            "random_state": 42,
            "feature_names": list(train.feature_names),
            "label_names": list(train.label_names),
            "split_seed": (manifest.get("seed")),
        }

        return self._save_result(
            model_name=("logistic-regression"),
            model=result.model,
            validation=(result.validation),
            config=config,
        )

    def _run_random_forest(
        self,
        train,
        validation,
        manifest: dict,
    ) -> MLTrainingRunResult:
        trainer = RandomForestTrainer(
            n_estimators=100,
            max_depth=16,
            min_samples_leaf=5,
            max_samples=0.5,
            n_jobs=2,
            random_state=42,
        )

        print("Training Random Forest...")

        result = trainer.train(
            train_features=(train.features),
            train_labels=(train.labels),
            validation_features=(validation.features),
            validation_labels=(validation.labels),
        )

        if result.validation is None:
            raise RuntimeError("Random Forest did not " "produce validation metrics.")

        config = {
            "model": "random-forest",
            "n_estimators": 100,
            "max_depth": 16,
            "min_samples_leaf": 5,
            "max_features": "sqrt",
            "max_samples": 0.5,
            "class_weight_strategy": ("sqrt_balanced"),
            "class_weights": {
                str(key): value for key, value in result.class_weights.items()
            },
            "n_jobs": 2,
            "random_state": 42,
            "feature_names": list(train.feature_names),
            "label_names": list(train.label_names),
            "split_seed": (manifest.get("seed")),
        }

        return self._save_result(
            model_name="random-forest",
            model=result.model,
            validation=(result.validation),
            config=config,
        )

    def _save_result(
        self,
        *,
        model_name: str,
        model,
        validation: EvaluationResult,
        config: dict,
    ) -> MLTrainingRunResult:
        model_output_directory = self.results_directory / model_name

        model_output_directory.mkdir(
            parents=True,
            exist_ok=True,
        )

        self.models_directory.mkdir(
            parents=True,
            exist_ok=True,
        )

        model_file = self.models_directory / f"{model_name}.joblib"

        metrics_file = model_output_directory / "validation_metrics.json"

        config_file = model_output_directory / "config.json"

        joblib.dump(
            model,
            model_file,
        )

        metrics_file.write_text(
            json.dumps(
                asdict(validation),
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

        config_file.write_text(
            json.dumps(
                config,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

        print()
        print("Validation results:")

        print(f"  Accuracy: " f"{validation.accuracy:.6f}")

        print(f"  Macro precision: " f"{validation.macro_precision:.6f}")

        print(f"  Macro recall: " f"{validation.macro_recall:.6f}")

        print(f"  Macro F1: " f"{validation.macro_f1:.6f}")

        print()
        print(
            "Model saved:",
            model_file,
        )

        print(
            "Metrics saved:",
            metrics_file,
        )

        print(
            "Config saved:",
            config_file,
        )

        return MLTrainingRunResult(
            model_name=model_name,
            model_file=model_file,
            metrics_file=metrics_file,
            config_file=config_file,
            validation=validation,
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

        if not manifest["train"]:
            raise ValueError("Training partition is empty.")

        if not manifest["validation"]:
            raise ValueError("Validation partition is empty.")

        return manifest
