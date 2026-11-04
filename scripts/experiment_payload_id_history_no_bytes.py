from __future__ import annotations

from collections import Counter, defaultdict, deque
from pathlib import Path
import json

import joblib
import numpy as np
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    precision_recall_fscore_support,
)

ROOT = Path.cwd()

MANIFEST_FILE = ROOT / "results/ml/split_manifest_v2.json"

RESULTS_DIRECTORY = ROOT / "results/ml/feature-experiments/payload-history-20"

MODEL_FILE = ROOT / "models/experiments/random-forest-payload-history-20.joblib"

HISTORY_SIZE = 20
ID_HISTORY_SIZE = 100


BASE_FEATURE_COLUMNS = [
    "arbitration_id",
    "is_extended_id",
    "dlc",
    "inter_arrival_time",
    "id_inter_arrival_time",
    "same_payload_as_previous_id",
    "changed_byte_count",
]

BYTE_COLUMNS = [f"byte_{index}" for index in range(8)]

HISTORY_FEATURE_COLUMNS = [
    "payload_repeat_count_last_20",
    "payload_unique_ratio_last_20",
]

ID_HISTORY_FEATURE_COLUMNS = [
    "id_seen_before",
    "id_count_last_100",
]

FEATURE_COLUMNS = (
    BASE_FEATURE_COLUMNS + HISTORY_FEATURE_COLUMNS + ID_HISTORY_FEATURE_COLUMNS
)

LABEL_TO_ID = {
    "normal": 0,
    "fuzzing": 1,
    "replay": 2,
    "spoofing": 3,
}

ID_TO_LABEL = {value: key for key, value in LABEL_TO_ID.items()}


def encode_payloads(
    frame: pd.DataFrame,
) -> np.ndarray:
    """Encode the 8 payload bytes into one uint64 value."""

    byte_values = frame[BYTE_COLUMNS].to_numpy(
        dtype=np.uint8,
    )

    payloads = np.zeros(
        len(frame),
        dtype=np.uint64,
    )

    for byte_index in range(8):
        payloads <<= np.uint64(8)

        payloads |= byte_values[
            :,
            byte_index,
        ].astype(np.uint64)

    return payloads


def calculate_history_features(
    frame: pd.DataFrame,
) -> tuple[np.ndarray, np.ndarray]:
    """
    Calculate causal payload-history features.

    Only frames preceding the current frame are used.
    No future information is included.
    """

    arbitration_ids = frame["arbitration_id"].to_numpy(dtype=np.int64)

    extended_ids = frame["is_extended_id"].to_numpy(dtype=np.int8)

    payloads = encode_payloads(frame)

    repeat_count = np.zeros(
        len(frame),
        dtype=np.float32,
    )

    unique_ratio = np.ones(
        len(frame),
        dtype=np.float32,
    )

    histories: dict[
        tuple[int, int],
        deque[int],
    ] = defaultdict(deque)

    counters: dict[
        tuple[int, int],
        Counter[int],
    ] = defaultdict(Counter)

    for index in range(len(frame)):
        key = (
            int(arbitration_ids[index]),
            int(extended_ids[index]),
        )

        payload = int(payloads[index])

        history = histories[key]

        counter = counters[key]

        # Feature 1:
        # How many times did the current
        # payload occur in the previous
        # HISTORY_SIZE frames of this ID?
        repeat_count[index] = float(
            counter.get(
                payload,
                0,
            )
        )

        # Feature 2:
        # How diverse was the recent
        # payload history of this ID?
        if history:
            unique_ratio[index] = len(counter) / len(history)
        else:
            # No previous evidence of
            # repetition yet.
            unique_ratio[index] = 1.0

        # Update history only AFTER
        # calculating the current features.
        # Therefore the calculation is causal.
        if len(history) >= HISTORY_SIZE:
            old_payload = history.popleft()

            counter[old_payload] -= 1

            if counter[old_payload] == 0:
                del counter[old_payload]

        history.append(payload)

        counter[payload] += 1

    return (
        repeat_count,
        unique_ratio,
    )


def calculate_id_history_features(
    frame: pd.DataFrame,
) -> tuple[np.ndarray, np.ndarray]:
    """
    Calculate causal CAN-ID history features.

    Only frames preceding the current frame are used.
    """

    arbitration_ids = frame["arbitration_id"].to_numpy(dtype=np.int64)

    extended_ids = frame["is_extended_id"].to_numpy(dtype=np.int8)

    id_seen_before = np.zeros(
        len(frame),
        dtype=np.float32,
    )

    id_count_last_100 = np.zeros(
        len(frame),
        dtype=np.float32,
    )

    seen_ids: set[tuple[int, int]] = set()

    recent_ids: deque[tuple[int, int]] = deque()

    recent_counts: Counter[tuple[int, int]] = Counter()

    for index in range(len(frame)):
        key = (
            int(arbitration_ids[index]),
            int(extended_ids[index]),
        )

        id_seen_before[index] = float(key in seen_ids)

        id_count_last_100[index] = float(
            recent_counts.get(
                key,
                0,
            )
        )

        # Remove the oldest frame so that
        # only the previous 100 frames remain.
        if len(recent_ids) >= ID_HISTORY_SIZE:
            old_key = recent_ids.popleft()

            recent_counts[old_key] -= 1

            if recent_counts[old_key] == 0:
                del recent_counts[old_key]

        recent_ids.append(key)

        recent_counts[key] += 1

        seen_ids.add(key)

    return (
        id_seen_before,
        id_count_last_100,
    )


def load_capture(
    relative_path: str,
) -> tuple[
    np.ndarray,
    np.ndarray,
    pd.DataFrame,
]:
    path = ROOT / relative_path

    print(f"  Loading {path.name}")

    frame = pd.read_csv(
        path,
        low_memory=False,
    )

    (
        repeat_count,
        unique_ratio,
    ) = calculate_history_features(frame)

    (
        id_seen_before,
        id_count_last_100,
    ) = calculate_id_history_features(frame)

    base_features = frame[BASE_FEATURE_COLUMNS].to_numpy(dtype=np.float32)

    history_features = np.column_stack(
        [
            repeat_count,
            unique_ratio,
            id_seen_before,
            id_count_last_100,
        ]
    ).astype(np.float32)

    X = np.column_stack(
        [
            base_features,
            history_features,
        ]
    ).astype(np.float32)

    y = frame["label"].map(LABEL_TO_ID).to_numpy(dtype=np.uint8)

    if np.isnan(X).any():
        raise ValueError(f"NaN feature found in {path}")

    return (
        X,
        y,
        frame,
    )


def load_partition(
    paths: list[str],
) -> tuple[
    np.ndarray,
    np.ndarray,
]:
    X_parts = []
    y_parts = []

    for relative_path in paths:
        (
            X,
            y,
            _,
        ) = load_capture(relative_path)

        X_parts.append(X)

        y_parts.append(y)

    return (
        np.concatenate(
            X_parts,
            axis=0,
        ),
        np.concatenate(
            y_parts,
            axis=0,
        ),
    )


def calculate_class_weights(
    y_train: np.ndarray,
) -> dict[int, float]:
    counts = np.bincount(
        y_train,
        minlength=4,
    )

    normal_count = counts[LABEL_TO_ID["normal"]]

    weights = {}

    for class_id, count in enumerate(counts):
        if count == 0:
            raise ValueError(f"Class {class_id} has no training samples.")

        weights[class_id] = float(np.sqrt(normal_count / count))

    return weights


def evaluate(
    model: RandomForestClassifier,
    X: np.ndarray,
    y: np.ndarray,
) -> dict:
    predictions = model.predict(X)

    accuracy = accuracy_score(
        y,
        predictions,
    )

    (
        precision,
        recall,
        f1,
        support,
    ) = precision_recall_fscore_support(
        y,
        predictions,
        labels=[
            0,
            1,
            2,
            3,
        ],
        zero_division=0,
    )

    matrix = confusion_matrix(
        y,
        predictions,
        labels=[
            0,
            1,
            2,
            3,
        ],
    )

    result = {
        "accuracy": float(accuracy),
        "macro_precision": float(np.mean(precision)),
        "macro_recall": float(np.mean(recall)),
        "macro_f1": float(np.mean(f1)),
        "per_class": [],
        "confusion_matrix": (matrix.tolist()),
    }

    for class_id in range(4):
        result["per_class"].append(
            {
                "label": (ID_TO_LABEL[class_id]),
                "precision": float(precision[class_id]),
                "recall": float(recall[class_id]),
                "f1": float(f1[class_id]),
                "support": int(support[class_id]),
            }
        )

    return result


def print_metrics(
    metrics: dict,
) -> None:
    print()
    print("Validation results:")

    print(f"  Accuracy: " f"{metrics['accuracy']:.6f}")

    print(f"  Macro precision: " f"{metrics['macro_precision']:.6f}")

    print(f"  Macro recall: " f"{metrics['macro_recall']:.6f}")

    print(f"  Macro F1: " f"{metrics['macro_f1']:.6f}")

    print()
    print("Per-class:")

    for item in metrics["per_class"]:
        print(
            f"  {item['label']:10s} "
            f"P={item['precision']:.6f} "
            f"R={item['recall']:.6f} "
            f"F1={item['f1']:.6f} "
            f"support={item['support']}"
        )

    print()
    print("Confusion matrix:")

    for row in metrics["confusion_matrix"]:
        print(f"  {row}")


def evaluate_spoofing_capture(
    model: RandomForestClassifier,
    capture_id: str,
) -> None:
    path = f"data/datasets/" f"{capture_id}_dataset.csv"

    (
        X,
        y,
        _,
    ) = load_capture(path)

    mask = y == LABEL_TO_ID["spoofing"]

    X_attack = X[mask]

    predictions = model.predict(X_attack)

    counts = {
        label: int(np.sum(predictions == class_id))
        for label, class_id in LABEL_TO_ID.items()
    }

    total = len(predictions)

    correct = counts["spoofing"]

    recall = correct / total if total else 0.0

    print(
        f"{capture_id:20s} "
        f"frames={total:5d} "
        f"spoofing={correct:5d} "
        f"fuzzing={counts['fuzzing']:5d} "
        f"recall={recall:.4f}"
    )


def main() -> None:
    manifest = json.loads(MANIFEST_FILE.read_text(encoding="utf-8"))

    print("Loading training partition " "with payload-history features...")

    (
        X_train,
        y_train,
    ) = load_partition(manifest["train"])

    print()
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

    print()
    print(
        "Validation shape:",
        X_validation.shape,
    )

    class_weights = calculate_class_weights(y_train)

    print()
    print(
        "Class weights:",
        class_weights,
    )

    print()
    print("Training Random Forest...")

    model = RandomForestClassifier(
        n_estimators=100,
        max_depth=16,
        min_samples_leaf=5,
        max_features="sqrt",
        max_samples=0.5,
        class_weight=class_weights,
        bootstrap=True,
        n_jobs=2,
        random_state=42,
    )

    model.fit(
        X_train,
        y_train,
    )

    metrics = evaluate(
        model,
        X_validation,
        y_validation,
    )

    print_metrics(metrics)

    print()
    print("Spoofing capture diagnostics:")

    for capture_id in [
        "spoofing_v2_004",
        "spoofing_v2_006",
        "spoofing_007",
    ]:
        evaluate_spoofing_capture(
            model,
            capture_id,
        )

    RESULTS_DIRECTORY = (
        ROOT / "results/ml/feature-experiments/" "payload-id-history-no-bytes"
    )

    MODEL_FILE = (
        ROOT / "models/experiments/" "random-forest-payload-id-history-no-bytes.joblib"
    )

    metrics_file = RESULTS_DIRECTORY / "validation_metrics.json"

    metrics_file.write_text(
        json.dumps(
            metrics,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    joblib.dump(
        model,
        MODEL_FILE,
    )

    print()
    print(
        "Experimental model saved:",
        MODEL_FILE,
    )

    print(
        "Experimental metrics saved:",
        metrics_file,
    )


if __name__ == "__main__":
    main()
