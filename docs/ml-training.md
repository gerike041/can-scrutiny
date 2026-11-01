# Machine Learning Training

## Purpose

The Machine Learning component of CAN Scrutiny is responsible for training and evaluating models that classify individual CAN frames based on features extracted from CAN traffic.

The intended supervised classification target contains four classes:

```text
normal
fuzzing
replay
spoofing
```

The machine-learning implementation is intentionally separated from data collection and Ground Truth generation.

The complete planned flow is:

```text
CAN traffic
     |
     v
Raw captures
     |
     v
Feature extraction
     |
     v
Ground Truth matching
     |
     v
Labeled capture datasets
     |
     v
MLDatasetLoader
     |
     v
CaptureLevelSplitter
     |
     v
Train / Validation / Test
     |
     v
Model training
     |
     v
Model evaluation
     |
     v
Saved model
     |
     v
Online detection
```

---

## Machine-learning features

CAN Scrutiny currently uses the feature set defined by:

```text
FeatureExtractor.FEATURE_NAMES
```

The current feature vector contains 15 values:

```text
arbitration_id
is_extended_id
dlc

byte_0
byte_1
byte_2
byte_3
byte_4
byte_5
byte_6
byte_7

inter_arrival_time
id_inter_arrival_time
same_payload_as_previous_id
changed_byte_count
```

The same feature definition is reused by the ML layer to prevent inconsistencies between feature extraction and model training.

---

## Target

The supervised prediction target is:

```text
label
```

Supported values are:

```text
normal
fuzzing
replay
spoofing
```

The `scenario` column is not used as the target.

For example:

```text
scenario = fuzzing
```

means that the complete capture was recorded during a fuzzing experiment.

Individual frames inside that capture can still have:

```text
label = normal
```

or:

```text
label = fuzzing
```

depending on Ground Truth matching.

---

## Metadata excluded from model input

The following columns are retained for traceability and experiment management but must not be used directly as machine-learning features:

```text
timestamp
relative_time
channel
capture_id
scenario
attack_run_id
label
```

`label` is the prediction target.

`capture_id` is required for capture-level dataset splitting.

`scenario` and `attack_run_id` could directly reveal experimental information that would not be available during real online detection and therefore must not be supplied to the classifier.

---

# MLDatasetLoader

Implementation:

```text
src/can_scrutiny/ml/dataset.py
```

The `MLDatasetLoader` converts one or more labeled capture-level dataset files into an ML-ready representation.

Its output is represented by:

```python
LoadedDataset
```

which contains:

```text
features
labels
capture_ids
feature_names
```

Conceptually:

```text
data/datasets/*.csv
        |
        v
MLDatasetLoader
        |
        +--> X / features
        |
        +--> y / labels
        |
        +--> capture_id groups
```

---

## Loader responsibilities

The loader:

- reads one or more labeled dataset CSV files;
- validates required feature columns;
- uses the exact `FeatureExtractor.FEATURE_NAMES` order;
- converts feature values to numeric values;
- validates finite feature values;
- validates supported labels;
- normalizes labels to lowercase;
- preserves `capture_id`;
- verifies that one dataset file contains only one capture;
- rejects duplicate input files;
- rejects empty datasets.

The loader does not automatically include metadata in the feature vector.

---

# Capture-level splitting

Implementation:

```text
src/can_scrutiny/ml/splitter.py
```

The `CaptureLevelSplitter` divides loaded data into:

```text
training
validation
test
```

The default split ratios are:

```text
train       70%
validation  15%
test        15%
```

A deterministic random seed is used so that experiments can be reproduced.

Default:

```text
seed = 42
```

---

## Why splitting by capture is required

CAN frames recorded during one measurement are strongly related.

Randomly splitting individual frames could result in:

```text
capture_001 frame 1 → train
capture_001 frame 2 → train
capture_001 frame 3 → test
capture_001 frame 4 → train
```

This could cause data leakage because extremely similar frames from the same measurement would occur in both training and evaluation datasets.

CAN Scrutiny therefore treats the complete capture as the split unit.

Correct:

```text
capture_001 → TRAIN
capture_002 → TRAIN
capture_003 → VALIDATION
capture_004 → TEST
```

Every frame belonging to one `capture_id` remains inside the same subset.

---

## Capture leakage prevention

After splitting, capture identifiers in the three subsets must be mutually exclusive.

The following intersections must be empty:

```text
train ∩ validation = empty

train ∩ test = empty

validation ∩ test = empty
```

This condition is explicitly tested by the automated test suite.

---

## Small dataset handling

If three splits are active:

```text
train
validation
test
```

at least three independent captures are required.

For example:

```text
3 captures
```

can result in:

```text
1 train
1 validation
1 test
```

If there are fewer captures than active splits, splitting fails instead of silently creating an invalid evaluation setup.

---

## Class representation

The current splitter performs capture-level random assignment.

It does not yet guarantee class-stratified allocation.

This is particularly important for attack datasets.

For example, if only one replay capture exists, that replay experiment cannot simultaneously provide independent replay examples for:

```text
train
validation
test
```

For meaningful model evaluation, multiple independent captures are therefore required for every scenario.

The data collection phase will generate multiple independent experiments for:

```text
normal
fuzzing
replay
spoofing
```

before final model training.

---

# Training dataset generation

The labeled datasets used for final model training are generated using the Experiment Automation component.

The intended structure is approximately:

```text
data/datasets/

normal_001_dataset.csv
normal_002_dataset.csv
normal_003_dataset.csv
...

fuzzing_001_dataset.csv
fuzzing_002_dataset.csv
fuzzing_003_dataset.csv
...

replay_001_dataset.csv
replay_002_dataset.csv
replay_003_dataset.csv
...

spoofing_001_dataset.csv
spoofing_002_dataset.csv
spoofing_003_dataset.csv
...
```

Each file represents one independent capture.

Attack captures contain both normal traffic and injected attack traffic.

For example:

```text
spoofing capture:

normal
normal
spoofing
normal
spoofing
normal
...
```

This provides a more realistic intrusion-detection problem than datasets consisting only of attack frames.

---

## Pilot dataset generation

Before generating the complete training corpus, small pilot experiments are being used to validate the pipeline.

Validated so far:

```text
normal       validated
fuzzing      validated
spoofing     validated
```

Replay remains to be validated with the complete automated experiment pipeline.

The purpose of pilot measurements is to identify data-quality or integration problems before generating the complete training dataset.

One such issue was already identified during the normal ICSim pilot: SocketCAN timestamps occasionally moved backwards by approximately one microsecond.

This resulted in the timing-feature implementation being changed to use monotonic `relative_time`.

---

# Baseline model

The first planned classifier is:

```text
Logistic Regression
```

Its purpose is to provide a simple baseline against which more capable models can be compared.

The intended pipeline is:

```text
15 CAN features
        |
        v
StandardScaler
        |
        v
LogisticRegression
        |
        v
normal / fuzzing / replay / spoofing
```

Feature scaling is performed inside an sklearn `Pipeline`.

This ensures that scaling parameters are learned only from training data and are then applied unchanged to validation and test data.

This avoids preprocessing leakage.

---

## Baseline evaluation

The planned primary metrics include:

```text
accuracy
macro precision
macro recall
macro F1-score
```

Accuracy alone is insufficient because the dataset is expected to be imbalanced.

A capture may contain many normal CAN frames and substantially fewer injected attack frames.

For example:

```text
normal   15000
fuzzing    300
```

A classifier could obtain misleadingly high accuracy while performing poorly on minority attack classes.

Macro-averaged metrics therefore give equal importance to each class.

---

# Random Forest

After the Logistic Regression baseline is evaluated, a Random Forest classifier is planned as the first more expressive model.

The intended comparison is:

```text
Logistic Regression
        |
        v
baseline performance

Random Forest
        |
        v
non-linear model performance
```

The final model should be selected based on experimental evaluation rather than choosing the more complex model in advance.

---

## Model evaluation

Final evaluation should include at least:

```text
accuracy
precision per class
recall per class
F1-score per class
macro F1-score
confusion matrix
```

Results should be reported separately for:

```text
normal
fuzzing
replay
spoofing
```

This makes it possible to determine which attack types are easier or more difficult for the classifier to recognize.

---

## Potential overfitting risks

Several current features may make scenario-specific memorization possible.

Examples include:

```text
arbitration_id
payload bytes
```

These features are valid CAN characteristics, but they may allow a model to learn specific attack payloads or message identifiers instead of general attack behavior.

For this reason, final evaluation must use independent captures and should examine whether performance generalizes to measurement runs not seen during training.

Feature importance and model behavior should also be analyzed before final conclusions are drawn.

---

# Automated testing

Machine-learning dataset preparation is covered by:

```text
tests/test_ml_dataset.py
tests/test_ml_splitter.py
```

The tests verify:

- loading one dataset;
- loading multiple capture datasets;
- fixed feature ordering;
- metadata exclusion;
- label normalization;
- invalid label rejection;
- finite feature validation;
- capture identifier preservation;
- duplicate file rejection;
- capture-level splitting;
- absence of capture leakage;
- deterministic splitting;
- split-ratio validation;
- small-dataset handling;
- complete sample preservation.

Regression and experiment tests are also part of the complete project suite.

The complete CAN Scrutiny automated test suite currently contains:

```text
227 passed
```

---

# Current status

Completed ML preparation components:

```text
FeatureExtractor             complete
FeatureProcessor             complete
DatasetBuilder               complete
MLDatasetLoader              complete
CaptureLevelSplitter         complete
experiment automation        complete
pilot dataset generation     in progress
```

Current data-validation state:

```text
normal pilot        validated
fuzzing pilot       validated
spoofing pilot      validated
replay pilot        pending
```

Model-training infrastructure has been started, but final training and evaluation should not begin until the real capture dataset is sufficiently populated and the replay experiment has also been validated.

---

# Next steps

Immediate next steps are:

```text
1. validate replay experiment
2. define final data collection protocol
3. generate multiple independent captures per scenario
4. inspect class and capture distributions
5. create capture-level train/validation/test split
6. train Logistic Regression baseline
7. evaluate baseline
8. train Random Forest
9. compare models
10. save selected trained model
11. integrate model with online CAN detection
```

The final goal is a trained model that can consume CAN Scrutiny features and classify incoming CAN traffic as:

```text
normal
fuzzing
replay
spoofing
```

while maintaining the same feature-extraction logic used during offline training.