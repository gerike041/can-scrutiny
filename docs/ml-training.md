# Machine-Learning Training and Evaluation

CAN Scrutiny uses supervised machine learning to classify automotive CAN traffic.

The current production intrusion detection model is a two-stage hybrid Random Forest architecture.

The production model is used by the live IDS and is stored locally as:

```text
models/production/hybrid-random-forest-v2/
├── stage1-attack-detector.joblib
└── stage2-attack-classifier.joblib
```

For normal end-user usage, model training is **not required**.

Users who only want to run the pretrained live IDS should follow:

```text
README.md
```

This document describes the research, training, evaluation, and model-freezing workflow.

---

# Overview

The machine-learning workflow is:

```text
Labeled CAN datasets
        │
        ▼
Capture-level split
        │
        ├── Training
        ├── Validation
        ├── Challenge
        └── Final Test
        │
        ▼
Hybrid Random Forest training
        │
        ▼
Validation
        │
        ▼
Controlled model selection
        │
        ▼
Challenge evaluation
        │
        ▼
Production model frozen
        │
        ▼
Final untouched test
        │
        ▼
Live IDS integration
```

The most important principle is that evaluation data is separated from training data at **capture level**.

Individual CAN frames from the same capture are therefore not randomly distributed between training and evaluation partitions.

This reduces data leakage caused by highly correlated frames from the same recording.

---

# Machine-Learning Package

Implementation:

```text
src/can_scrutiny/ml/
```

Important components include:

```text
corpus.py
dataset.py
splitter.py
manifest.py

trainer.py
random_forest_trainer.py
training_runner.py

hybrid_trainer.py
hybrid_training_runner.py
hybrid_predictor.py
evaluation_runner.py
```

The machine-learning subsystem is responsible for:

- dataset loading;
- capture-level partitioning;
- feature selection;
- training;
- prediction;
- model persistence;
- evaluation;
- production inference.

---

# Labels

CAN Scrutiny uses four frame-level classes:

```text
0 = normal
1 = fuzzing
2 = replay
3 = spoofing
```

These labels are assigned during dataset construction using recorded attack ground truth.

The scenario name of a capture is not itself used as the frame-level class label.

For example, a capture recorded during a replay experiment may contain both:

```text
normal frames
+
replay attack frames
```

The dataset pipeline assigns labels at frame level.

For details, see:

```text
docs/dataset-generation.md
```

---

# Production Feature Set

The complete production `FeatureExtractor` generates 19 features.

The final hybrid production model uses the following selected 11:

```text
arbitration_id
is_extended_id
dlc
inter_arrival_time
id_inter_arrival_time
same_payload_as_previous_id
changed_byte_count
payload_repeat_count_last_20
payload_unique_ratio_last_20
id_seen_before
id_count_last_100
```

Raw payload-byte features:

```text
byte_0
byte_1
byte_2
byte_3
byte_4
byte_5
byte_6
byte_7
```

remain part of the production feature extraction pipeline but are not directly consumed by the current hybrid model.

Detailed feature definitions:

```text
docs/feature-extraction.md
```

---

# Hybrid Random Forest Architecture

The final IDS model uses two Random Forest classifiers.

```text
CAN feature vector
       │
       ▼
Stage 1
Attack Detector
       │
       ├── normal
       │
       └── attack
              │
              ▼
         Stage 2
     Attack Classifier
              │
              ├── fuzzing
              ├── replay
              └── spoofing
```

---

# Stage 1 — Attack Detection

Stage 1 converts the original four-class label into a binary target.

Conceptually:

```python
stage1_label = 0 if label == normal else 1
```

Therefore:

```text
normal   → normal
fuzzing  → attack
replay   → attack
spoofing → attack
```

The output of Stage 1 is an attack probability.

The default production decision threshold is:

```text
0.50
```

An attack is selected when:

```text
attack_probability >= 0.50
```

---

# Stage 2 — Attack Classification

Stage 2 is trained only on attack samples.

It distinguishes between:

```text
fuzzing
replay
spoofing
```

Stage 2 is therefore only evaluated for a frame if Stage 1 first classifies that frame as an attack.

This design separates:

```text
attack detection
```

from:

```text
attack-type classification
```

---

# Random Forest Configuration

Both production stages use deterministic Random Forest configurations.

The main model settings are:

```python
RandomForestClassifier(
    n_estimators=100,
    max_depth=16,
    min_samples_leaf=5,
    max_features="sqrt",
    max_samples=0.5,
    bootstrap=True,
    n_jobs=2,
    random_state=42,
)
```

Class weighting is calculated using square-root inverse-frequency weighting.

Conceptually:

```text
weight(class) =
sqrt(
    maximum class count
    /
    class count
)
```

This reduces the effect of class imbalance without applying the full inverse-frequency ratio.

---

# Training Command

The production hybrid model can be trained with:

```bash
can-scrutiny ml train-hybrid
```

Default inputs:

```text
Manifest:
    results/ml/split_manifest_v2.json

Dataset directory:
    data/datasets_v2

Output directory:
    models/production/hybrid-random-forest-v2
```

To explicitly allow existing model files to be replaced:

```bash
can-scrutiny ml train-hybrid \
    --overwrite
```

This command should only be used when intentionally retraining the model.

The production model used by the final IDS is otherwise treated as frozen.

---

# Dataset Partitioning

The training corpus is partitioned by capture.

The main v2 corpus contains:

```text
50 captures
6,179,570 frames
```

The development split is:

```text
Training:
    30 captures
    3,713,366 frames

Validation:
    12 captures
    1,464,569 frames

Challenge:
    8 captures
    1,001,635 frames
```

The split definition is stored in:

```text
results/ml/split_manifest_v2.json
```

---

# Training Partition

The training partition is the only partition used for fitting the Random Forest models.

Model parameters are learned from this data.

---

# Validation Partition

The validation partition is used during development to evaluate model quality and compare design choices.

Examples of decisions investigated during development included:

- feature selection;
- class weighting;
- model architecture;
- Random Forest configuration;
- hybrid classification strategy.

The validation set is therefore considered part of the model-development process.

It is not the final independent evaluation set.

---

# Challenge Partition

The challenge partition provides an additional diagnostic evaluation after model development.

It is intended to test whether performance observed on validation data also holds on a separate group of captures.

The challenge partition must not be interpreted as the final untouched test if its results are inspected during development.

The challenge results were therefore used as diagnostic evidence only.

---

# Validation Results

The final hybrid production configuration achieved the following validation metrics:

```text
Accuracy:
    0.975274

Macro Precision:
    0.904894

Macro Recall:
    0.948253

Macro F1:
    0.922433
```

Per-class F1 scores:

```text
normal:
    0.986854

fuzzing:
    0.926750

replay:
    0.782317

spoofing:
    0.993809
```

The weakest class was replay.

---

# Validation Confusion Matrix

Rows represent true labels and columns represent predicted labels in this order:

```text
normal
fuzzing
replay
spoofing
```

The validation confusion matrix was:

```text
True normal:
    1,359,132
    196
    29,379
    15

True fuzzing:
    386
    3,707
    0
    0

True replay:
    6,233
    0
    63,992
    0

True spoofing:
    0
    4
    0
    1,525
```

The main error pattern was confusion between:

```text
normal
↔
replay
```

---

# Challenge Results

The frozen candidate configuration achieved the following challenge results:

```text
Accuracy:
    0.961444

Macro Precision:
    0.900377

Macro Recall:
    0.962258

Macro F1:
    0.927983
```

Per-class F1:

```text
normal:
    0.978851

fuzzing:
    0.966767

replay:
    0.773740

spoofing:
    0.992573
```

The results again confirmed that replay was the most difficult class.

---

# Challenge Confusion Matrix

```text
True normal:
    893,647
    141
    29,776
    20

True fuzzing:
    0
    2,080
    0
    0

True replay:
    8,679
    0
    65,752
    0

True spoofing:
    1
    2
    0
    1,537
```

The same dominant normal/replay confusion pattern remained visible.

---

# Reproducibility

The final production training process was tested for deterministic reproducibility.

The model was retrained using:

```bash
can-scrutiny ml train-hybrid \
    --overwrite
```

with the same:

- datasets;
- manifest;
- feature order;
- model parameters;
- random state.

The newly generated forests were compared with the saved production models.

Results:

```text
Stage 1:
    100 / 100 trees structurally identical

Stage 2:
    100 / 100 trees structurally identical
```

Feature importances were also identical.

Maximum feature-importance difference:

```text
0.0
```

This confirms deterministic reproduction of the saved production model under the tested environment.

---

# Production Feature Parity

Before live deployment, the production feature pipeline was compared with the feature generation used during model development.

A production capture containing:

```text
114,480 frames
```

was processed using both representations.

The final 11-feature matrices had identical shapes and values.

Observed maximum absolute difference:

```text
0.0
```

This confirmed parity between the production feature implementation and the feature representation used by the hybrid model.

---

# Production Model Freeze

After validation, challenge evaluation, reproducibility verification, and production pipeline integration, the hybrid model was frozen.

The production model is:

```text
hybrid-random-forest-v2
```

The frozen files are:

```text
stage1-attack-detector.joblib
stage2-attack-classifier.joblib
```

After the production model was frozen:

- no model retraining was performed for the final test;
- the Stage 1 attack threshold remained fixed;
- the selected 11 features remained fixed;
- Random Forest parameters remained fixed;
- the final test corpus was not used for further tuning.

This separation is essential for preserving the independence of the final evaluation.

---

# Final Test Corpus

A completely new final test corpus was generated after the production model had been frozen.

The final test contained:

```text
8 captures
1,013,721 frames
```

The corresponding split manifest is:

```text
results/ml/split_manifest_final.json
```

The final test datasets were not used during:

- training;
- validation;
- model selection;
- feature selection;
- threshold selection.

The final test was executed once against the frozen production model.

---

# Final Test Results

The frozen hybrid production model achieved:

```text
Accuracy:
    0.965904

Macro Precision:
    0.905789

Macro Recall:
    0.970682

Macro F1:
    0.934583
```

Per-class metrics:

| Class    | Precision |   Recall |       F1 |
| -------- | --------: | -------: | -------: |
| Normal   |  0.993082 | 0.969806 | 0.981306 |
| Fuzzing  |  0.920185 | 1.000000 | 0.958434 |
| Replay   |  0.712504 | 0.916837 | 0.801858 |
| Spoofing |  0.997386 | 0.996084 | 0.996734 |

The final metrics are stored in:

```text
results/ml/hybrid-random-forest-v2/test_metrics.json
```

---

# Final Test Confusion Matrix

Column order:

```text
normal
fuzzing
replay
spoofing
```

Results:

```text
True normal:
    907,150
    136
    28,105
    2

True fuzzing:
    0
    1,591
    0
    0

True replay:
    6,318
    0
    69,653
    0

True spoofing:
    1
    2
    0
    763
```

The dominant remaining error remained:

```text
normal → replay
```

Of the false attack classifications produced on true normal traffic, the overwhelming majority were replay predictions.

This behavior later influenced the design of the event-level live IDS layer.

---

# Why Frame-Level Metrics Are Not Enough

The final model performs classification for every individual CAN frame.

A CAN network may contain thousands of frames per second.

Therefore even a small frame-level false-positive rate can result in many individual false attack predictions over time.

For this reason CAN Scrutiny separates:

```text
frame-level ML classification
```

from:

```text
event-level IDS alert generation
```

The production model itself remains unchanged.

The live IDS adds an aggregation and decision layer above the frozen classifier.

Detailed documentation:

```text
docs/live-detection.md
```

---

# Hybrid Evaluation Command

The hybrid model can be evaluated with:

```bash
can-scrutiny ml evaluate-hybrid \
    --partition validation
```

or another supported partition.

The evaluator loads:

```text
stage1-attack-detector.joblib
stage2-attack-classifier.joblib
```

and applies the same `HybridPredictor` used by the production system.

This ensures that evaluation reflects the actual production inference path.

---

# HybridPredictor

Implementation:

```text
src/can_scrutiny/ml/hybrid_predictor.py
```

`HybridPredictor` loads the two production classifiers and exposes both:

```text
single-frame prediction
```

and:

```text
vectorized batch prediction
```

The predictor returns:

```text
label
label_id
is_attack
attack_probability
```

Batch prediction is used by the live IDS to reduce per-frame inference overhead.

---

# Model Persistence

The production model directory contains:

```text
models/production/hybrid-random-forest-v2/
├── stage1-attack-detector.joblib
└── stage2-attack-classifier.joblib
```

These binary artifacts are intentionally excluded from normal Git tracking.

The public project release is intended to distribute the pretrained production model separately from the source-code history.

This allows end users to run the system without retraining the model.

---

# Legacy ML Pipeline

CAN Scrutiny also retains the earlier generic ML workflow:

```bash
can-scrutiny ml train
can-scrutiny ml evaluate
```

This functionality supports the earlier model comparison and research workflow.

The production live IDS, however, uses:

```text
hybrid-random-forest-v2
```

through:

```text
HybridTrainer
HybridTrainingRunner
HybridPredictor
HybridEvaluationRunner
```

The hybrid architecture should therefore be considered the current production path.

---

# Research Results vs Operational Alerting

Two separate evaluation levels should be distinguished.

## Machine-Learning Evaluation

Measures frame-level classification quality.

Examples:

```text
accuracy
precision
recall
F1
confusion matrix
```

The final test results belong to this level.

---

## Live IDS Evaluation

Measures operational behavior after frame predictions are aggregated.

Examples include:

```text
event-level attack detection
false event alerts
alert persistence
attack-specific alert behavior
```

The live event thresholds were added after the production model had already been frozen.

They do not change the reported final ML test metrics.

For live results, see:

```text
docs/live-detection.md
```

---

# Important Evaluation Rule

The final test results must not be used to tune the frozen machine-learning model.

If future changes are made based on final-test observations, those changes must be evaluated using a new independent dataset.

Similarly, changes to event-level alert thresholds should be considered operational IDS calibration and should be validated separately from the original frozen ML final test.

---

# Current Production Status

The current production model is:

```text
hybrid-random-forest-v2
```

It is:

```text
trained
evaluated
reproducible
frozen
integrated into live detection
```

The production model should not be retrained as part of the normal end-user workflow.

---

# Related Documentation

Feature extraction:

```text
docs/feature-extraction.md
```

Dataset generation:

```text
docs/dataset-generation.md
```

Architecture:

```text
docs/architecture.md
```

Live detection:

```text
docs/live-detection.md
```

CLI reference:

```text
docs/cli.md
```

Quick Start:

```text
README.md
```
