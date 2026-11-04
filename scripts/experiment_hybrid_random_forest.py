from __future__ import annotations

from pathlib import Path
import json

import joblib
import numpy as np

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    precision_recall_fscore_support,
)

from experiment_payload_id_history_no_bytes import (
    load_partition,
    FEATURE_COLUMNS,
)

ROOT = Path.cwd()

MANIFEST_FILE = ROOT / "results/ml/split_manifest_v2.json"

RESULTS_DIRECTORY = ROOT / "results/ml/feature-experiments/" "hybrid-random-forest"

MODEL_DIRECTORY = ROOT / "models/experiments/hybrid-random-forest"


LABEL_NAMES = {
    0: "normal",
    1: "fuzzing",
    2: "replay",
    3: "spoofing",
}


THRESHOLDS = [
    0.10,
    0.15,
    0.20,
    0.25,
    0.30,
    0.35,
    0.40,
    0.45,
    0.50,
    0.55,
    0.60,
]


def calculate_binary_class_weights(
    y_binary: np.ndarray,
) -> dict[int, float]:

    counts = np.bincount(
        y_binary,
        minlength=2,
    )

    normal_count = counts[0]
    attack_count = counts[1]

    return {
        0: 1.0,
        1: float(np.sqrt(normal_count / attack_count)),
    }


def calculate_attack_class_weights(
    y_attack: np.ndarray,
) -> dict[int, float]:

    classes, counts = np.unique(
        y_attack,
        return_counts=True,
    )

    largest_count = int(np.max(counts))

    return {
        int(class_id): float(np.sqrt(largest_count / count))
        for class_id, count in zip(
            classes,
            counts,
        )
    }


def create_random_forest(
    class_weight: dict[int, float],
) -> RandomForestClassifier:

    return RandomForestClassifier(
        n_estimators=100,
        max_depth=16,
        min_samples_leaf=5,
        max_features="sqrt",
        max_samples=0.5,
        class_weight=class_weight,
        bootstrap=True,
        n_jobs=2,
        random_state=42,
    )


def evaluate_multiclass(
    y_true: np.ndarray,
    y_pred: np.ndarray,
) -> dict:

    accuracy = accuracy_score(
        y_true,
        y_pred,
    )

    (
        precision,
        recall,
        f1,
        support,
    ) = precision_recall_fscore_support(
        y_true,
        y_pred,
        labels=[
            0,
            1,
            2,
            3,
        ],
        zero_division=0,
    )

    matrix = confusion_matrix(
        y_true,
        y_pred,
        labels=[
            0,
            1,
            2,
            3,
        ],
    )

    return {
        "accuracy": float(accuracy),
        "macro_precision": float(np.mean(precision)),
        "macro_recall": float(np.mean(recall)),
        "macro_f1": float(np.mean(f1)),
        "per_class": [
            {
                "label": LABEL_NAMES[class_id],
                "precision": float(precision[class_id]),
                "recall": float(recall[class_id]),
                "f1": float(f1[class_id]),
                "support": int(support[class_id]),
            }
            for class_id in range(4)
        ],
        "confusion_matrix": (matrix.tolist()),
    }


def evaluate_binary_attack_detection(
    y_true_multiclass: np.ndarray,
    attack_predictions: np.ndarray,
) -> dict:

    y_true = (y_true_multiclass != 0).astype(np.uint8)

    (
        precision,
        recall,
        f1,
        support,
    ) = precision_recall_fscore_support(
        y_true,
        attack_predictions,
        labels=[
            0,
            1,
        ],
        zero_division=0,
    )

    matrix = confusion_matrix(
        y_true,
        attack_predictions,
        labels=[
            0,
            1,
        ],
    )

    return {
        "normal": {
            "precision": float(precision[0]),
            "recall": float(recall[0]),
            "f1": float(f1[0]),
            "support": int(support[0]),
        },
        "attack": {
            "precision": float(precision[1]),
            "recall": float(recall[1]),
            "f1": float(f1[1]),
            "support": int(support[1]),
        },
        "confusion_matrix": (matrix.tolist()),
    }


def make_hybrid_predictions(
    stage1_model: RandomForestClassifier,
    stage2_model: RandomForestClassifier,
    X: np.ndarray,
    threshold: float,
) -> tuple[
    np.ndarray,
    np.ndarray,
]:

    stage1_classes = stage1_model.classes_

    attack_class_index = int(np.where(stage1_classes == 1)[0][0])

    attack_probabilities = stage1_model.predict_proba(X)[
        :,
        attack_class_index,
    ]

    attack_mask = attack_probabilities >= threshold

    final_predictions = np.zeros(
        len(X),
        dtype=np.uint8,
    )

    if np.any(attack_mask):
        stage2_predictions = stage2_model.predict(X[attack_mask])

        final_predictions[attack_mask] = stage2_predictions

    return (
        final_predictions,
        attack_mask.astype(np.uint8),
    )


def print_metrics(
    threshold: float,
    final_metrics: dict,
    binary_metrics: dict,
) -> None:

    print()
    print(f"Threshold: {threshold:.2f}")

    print(f"  Attack detector recall: " f"{binary_metrics['attack']['recall']:.6f}")

    print(
        f"  Attack detector precision: " f"{binary_metrics['attack']['precision']:.6f}"
    )

    print(f"  Final accuracy: " f"{final_metrics['accuracy']:.6f}")

    print(f"  Final Macro-F1: " f"{final_metrics['macro_f1']:.6f}")

    recalls = {item["label"]: item["recall"] for item in final_metrics["per_class"]}

    print(
        "  Recalls:"
        f" normal={recalls['normal']:.4f}"
        f" fuzzing={recalls['fuzzing']:.4f}"
        f" replay={recalls['replay']:.4f}"
        f" spoofing={recalls['spoofing']:.4f}"
    )


def main() -> None:

    manifest = json.loads(MANIFEST_FILE.read_text(encoding="utf-8"))

    print("Loading training partition...")

    (
        X_train,
        y_train,
    ) = load_partition(manifest["train"])

    print(
        "Training shape:",
        X_train.shape,
    )

    print(
        "Feature count:",
        len(FEATURE_COLUMNS),
    )

    print()
    print("Loading validation partition...")

    (
        X_validation,
        y_validation,
    ) = load_partition(manifest["validation"])

    print(
        "Validation shape:",
        X_validation.shape,
    )

    #
    # STAGE 1
    # normal vs attack
    #

    print()
    print("=" * 70)
    print("STAGE 1: NORMAL vs ATTACK")
    print("=" * 70)

    y_train_binary = (y_train != 0).astype(np.uint8)

    binary_weights = calculate_binary_class_weights(y_train_binary)

    print(
        "Stage 1 class weights:",
        binary_weights,
    )

    stage1_model = create_random_forest(binary_weights)

    print("Training Stage 1...")

    stage1_model.fit(
        X_train,
        y_train_binary,
    )

    #
    # STAGE 2
    # fuzzing vs replay vs spoofing
    #

    print()
    print("=" * 70)
    print("STAGE 2: FUZZING vs REPLAY vs SPOOFING")
    print("=" * 70)

    attack_train_mask = y_train != 0

    X_attack_train = X_train[attack_train_mask]

    y_attack_train = y_train[attack_train_mask]

    print(
        "Stage 2 training frames:",
        len(y_attack_train),
    )

    attack_weights = calculate_attack_class_weights(y_attack_train)

    print(
        "Stage 2 class weights:",
        attack_weights,
    )

    stage2_model = create_random_forest(attack_weights)

    print("Training Stage 2...")

    stage2_model.fit(
        X_attack_train,
        y_attack_train,
    )

    #
    # Threshold evaluation
    #

    print()
    print("=" * 70)
    print("VALIDATION THRESHOLD SWEEP")
    print("=" * 70)

    threshold_results = []

    for threshold in THRESHOLDS:

        (
            final_predictions,
            binary_predictions,
        ) = make_hybrid_predictions(
            stage1_model,
            stage2_model,
            X_validation,
            threshold,
        )

        final_metrics = evaluate_multiclass(
            y_validation,
            final_predictions,
        )

        binary_metrics = evaluate_binary_attack_detection(
            y_validation,
            binary_predictions,
        )

        result = {
            "threshold": (threshold),
            "final": (final_metrics),
            "stage1": (binary_metrics),
        }

        threshold_results.append(result)

        print_metrics(
            threshold,
            final_metrics,
            binary_metrics,
        )

    #
    # Pick validation-best threshold.
    #
    # This is allowed because validation
    # is explicitly used for model tuning.
    # The future final test set must not
    # be used here.
    #

    best_result = max(
        threshold_results,
        key=lambda result: result["final"]["macro_f1"],
    )

    best_threshold = best_result["threshold"]

    print()
    print("=" * 70)
    print("BEST VALIDATION RESULT")
    print("=" * 70)

    print(
        "Threshold:",
        best_threshold,
    )

    print(
        "Macro F1:",
        f"{best_result['final']['macro_f1']:.6f}",
    )

    print(
        "Accuracy:",
        f"{best_result['final']['accuracy']:.6f}",
    )

    print()
    print("Per-class results:")

    for item in best_result["final"]["per_class"]:
        print(
            f"  {item['label']:10s} "
            f"P={item['precision']:.6f} "
            f"R={item['recall']:.6f} "
            f"F1={item['f1']:.6f} "
            f"support={item['support']}"
        )

    print()
    print("Final confusion matrix:")

    for row in best_result["final"]["confusion_matrix"]:
        print(
            " ",
            row,
        )

    print()
    print("Stage 1 binary confusion matrix:")

    for row in best_result["stage1"]["confusion_matrix"]:
        print(
            " ",
            row,
        )

    #
    # Save experiment
    #

    RESULTS_DIRECTORY.mkdir(
        parents=True,
        exist_ok=True,
    )

    MODEL_DIRECTORY.mkdir(
        parents=True,
        exist_ok=True,
    )

    joblib.dump(
        stage1_model,
        MODEL_DIRECTORY / "stage1-attack-detector.joblib",
    )

    joblib.dump(
        stage2_model,
        MODEL_DIRECTORY / "stage2-attack-classifier.joblib",
    )

    results = {
        "experiment": ("hybrid-random-forest"),
        "features": (FEATURE_COLUMNS),
        "stage1": ("normal-vs-attack"),
        "stage2": ("fuzzing-vs-replay-vs-spoofing"),
        "threshold_results": (threshold_results),
        "best_threshold": (best_threshold),
        "best_result": (best_result),
    }

    (RESULTS_DIRECTORY / "validation_metrics.json").write_text(
        json.dumps(
            results,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    print()
    print(
        "Stage 1 model saved:",
        MODEL_DIRECTORY / "stage1-attack-detector.joblib",
    )

    print(
        "Stage 2 model saved:",
        MODEL_DIRECTORY / "stage2-attack-classifier.joblib",
    )

    print(
        "Metrics saved:",
        RESULTS_DIRECTORY / "validation_metrics.json",
    )


if __name__ == "__main__":
    main()
