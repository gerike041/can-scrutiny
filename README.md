# CAN Scrutiny

CAN Scrutiny is a Python-based automotive CAN security research and intrusion-detection project.

The project is being developed as part of the thesis:

**Autóipari CAN-hálózat védelme**

Its purpose is to create a controlled environment for collecting CAN traffic, generating attack scenarios, extracting machine-learning features, producing frame-level labeled datasets, and later training and running machine-learning-based attack detection models.

The current implementation supports:

- CAN traffic collection;
- virtual CAN interface setup;
- Ground Truth generation;
- fuzzing attacks;
- replay attacks;
- spoofing attacks;
- feature extraction;
- processed feature generation;
- Ground Truth matching;
- frame-level dataset generation;
- command-line operation;
- automated testing.


# Current architecture

The current data-processing pipeline is:

```text
CAN Traffic / ICSim
        |
        v
SocketCAN / vcan0
        |
        v
CANCollector
        |
        v
data/raw/
        |
        v
FeatureProcessor
        |
        v
FeatureExtractor
        |
        v
data/processed/
        |
        +-----------------------------+
                                      |
                                      v
                              DatasetBuilder
                                      ^
                                      |
        +-----------------------------+
        |
data/ground_truth/
        ^
        |
GroundTruthLogger
        ^
        |
AttackGenerator
        |
        +--> FuzzingAttack
        +--> ReplayAttack
        +--> SpoofingAttack

                              DatasetBuilder
                                      |
                                      v
                              data/datasets/
                                      |
                                      v
                           Machine Learning
                              (next phase)
                                      |
                                      v
                              Trained Model
                                      |
                                      v
                             Online Detection
                              (planned phase)
```


# Main components

## CANCollector

Implementation:

```text
src/can_scrutiny/acquisition/collector.py
```

The CANCollector records CAN traffic from a SocketCAN interface.

It stores one complete measurement in:

```text
data/raw/<capture_id>.csv
```

The raw CSV contains:

```text
timestamp
relative_time
arbitration_id
is_extended_id
dlc
data
channel
capture_id
scenario
```

The collector records every observed CAN frame.

Raw capture files are treated as source data and should not be modified after collection.


## Virtual CAN setup

Implementation:

```text
src/can_scrutiny/acquisition/vcan.py
```

The project can automatically prepare a Linux virtual CAN interface.

Example:

```bash
can-scrutiny setup-vcan
```

The default interface is:

```text
vcan0
```

This environment allows CAN communication to be tested without physical CAN hardware.


# Attack generation

Attack generation is implemented through a common AttackGenerator architecture.

Implementation:

```text
src/can_scrutiny/attacks/
```

Current attack types:

```text
fuzzing
replay
spoofing
```


## GroundTruthLogger

Implementation:

```text
src/can_scrutiny/attacks/ground_truth.py
```

Every CAN frame successfully injected by an AttackGenerator is recorded separately as Ground Truth.

Ground Truth files are stored in:

```text
data/ground_truth/<attack_run_id>.csv
```

The schema is:

```text
timestamp
attack_run_id
capture_id
attack_type
sequence_number
arbitration_id
is_extended_id
dlc
data
channel
```

Ground Truth contains only injected attack frames.

Normal background traffic is not written to Ground Truth.


## FuzzingAttack

Implementation:

```text
src/can_scrutiny/attacks/fuzzing.py
```

The fuzzing attack generates randomized CAN traffic.

Configurable parameters include:

```text
CAN ID range
payload length
frame count
interval
random seed
```


## ReplayAttack

Implementation:

```text
src/can_scrutiny/attacks/replay.py
```

The replay attack reads frames from an existing CANCollector capture and transmits them again.

It preserves:

- arbitration ID;
- standard or extended identifier format;
- DLC;
- payload;
- frame order;
- relative timing.

Replay speed can also be adjusted.


## SpoofingAttack

Implementation:

```text
src/can_scrutiny/attacks/spoofing.py
```

The spoofing attack repeatedly transmits a selected payload using an attacker-selected CAN arbitration ID.

The attack supports both standard and extended CAN identifiers.


# Feature Extraction

Feature Extraction converts captured CAN frames into numerical values that can later be used by machine-learning models.

Implementations:

```text
src/can_scrutiny/features/extractor.py
src/can_scrutiny/features/processor.py
```


## FeatureExtractor

The FeatureExtractor contains the actual feature calculation logic.

The current feature set contains 15 features:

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

Temporal and payload-history state is maintained separately for each CAN identity:

```text
(arbitration_id, is_extended_id)
```

The extractor is reset between captures so that state cannot leak from one measurement into another.


## FeatureProcessor

FeatureProcessor converts:

```text
data/raw/<capture_id>.csv
```

into:

```text
data/processed/<capture_id>_features.csv
```

It:

- validates the input CSV;
- reconstructs `can.Message` objects;
- applies FeatureExtractor;
- preserves required metadata;
- writes the processed feature file;
- prevents accidental overwriting;
- removes incomplete output if processing fails.


## Metadata and ML features

The processed CSV preserves metadata including:

```text
timestamp
relative_time
channel
capture_id
scenario
```

These fields are not automatically used as ML features.

In particular:

```text
scenario
```

must not be used as a model input because it describes the experimental context and could introduce data leakage.


# Dataset Generation

Dataset Generation combines processed feature files with Ground Truth and creates frame-level labeled datasets.

Implementations:

```text
src/can_scrutiny/dataset/matcher.py
src/can_scrutiny/dataset/builder.py
```


## GroundTruthMatcher

The GroundTruthMatcher identifies which processed CAN frames correspond to injected attack frames.

Exact timestamp equality is not used because CANCollector and GroundTruthLogger record their timestamps independently.

Matching uses:

```text
arbitration_id
is_extended_id
dlc
payload
channel
timestamp proximity
```

The default timestamp tolerance is:

```text
0.005 seconds
```

or:

```text
5 ms
```

Each processed frame can be matched at most once.

If a Ground Truth frame cannot be matched, dataset generation fails rather than silently producing incorrect labels.


## DatasetBuilder

DatasetBuilder combines:

```text
data/processed/<capture_id>_features.csv
```

with zero or more:

```text
data/ground_truth/<attack_run_id>.csv
```

files.

The output is:

```text
data/datasets/<capture_id>_dataset.csv
```

Two additional columns are added:

```text
label
attack_run_id
```


## Frame-level labels

Current labels are:

```text
normal
fuzzing
replay
spoofing
```

A frame without a Ground Truth match receives:

```text
label = normal
```

A matched frame receives its corresponding attack type.


## Scenario is not the label

The following is valid:

```text
scenario = spoofing
label = normal
```

This means that the frame was observed during a spoofing experiment but was not generated by the spoofing attack.

An injected frame may instead contain:

```text
scenario = spoofing
label = spoofing
```

This distinction is essential for generating valid machine-learning training data.


# capture_id and attack_run_id

The two identifiers have different roles.

## capture_id

Identifies one complete CAN traffic collection.

Example:

```text
capture_id = mixed_spoofing_001
```

One capture may contain normal traffic and one or more attacks.


## attack_run_id

Identifies one specific attack execution.

Example:

```text
attack_run_id = spoof_mixed_001
```

A single capture may contain multiple attack runs.


# Command-line interface

The project provides the following CLI:

```text
can-scrutiny
├── setup-vcan
├── collect
├── features
├── dataset
└── attack
    ├── fuzzing
    ├── replay
    └── spoofing
```

General help:

```bash
can-scrutiny --help
```


# Example workflow

## 1. Prepare vcan0

```bash
can-scrutiny setup-vcan
```


## 2. Start traffic collection

```bash
can-scrutiny collect \
    --interface vcan0 \
    --capture-id mixed_spoofing_001 \
    --scenario spoofing
```


## 3. Generate an attack

In another terminal:

```bash
can-scrutiny attack spoofing \
    --interface vcan0 \
    --capture-id mixed_spoofing_001 \
    --attack-run-id spoof_mixed_001 \
    --arbitration-id 0x244 \
    --data FFFFFFFFFFFFFFFF \
    --frame-count 10 \
    --interval 0.1
```

This creates Ground Truth:

```text
data/ground_truth/spoof_mixed_001.csv
```


## 4. Generate features

```bash
can-scrutiny features \
    --source-file data/raw/mixed_spoofing_001.csv
```

Output:

```text
data/processed/mixed_spoofing_001_features.csv
```


## 5. Generate the labeled dataset

```bash
can-scrutiny dataset \
    --processed-file data/processed/mixed_spoofing_001_features.csv \
    --ground-truth data/ground_truth/spoof_mixed_001.csv
```

Output:

```text
data/datasets/mixed_spoofing_001_dataset.csv
```


# Development environment

The project is currently developed and tested using:

```text
Kali Linux
Python 3
SocketCAN
vcan
can-utils
python-can
cantools
NumPy
pandas
scikit-learn
matplotlib
joblib
PyYAML
pytest
Jupyter
VS Code
```

ICSim can be used as a separate CAN traffic simulation environment.


# Installation

Clone the repository and enter the project directory.

Create a virtual environment:

```bash
python3 -m venv .venv
```

Activate it:

```bash
source .venv/bin/activate
```

Install the dependencies:

```bash
pip install -r requirements.txt
```

Install CAN Scrutiny in editable mode:

```bash
pip install -e .
```

Verify the CLI:

```bash
can-scrutiny --help
```


# Project structure

```text
can-scrutiny/
├── config/
│   └── config.yaml
├── data/
│   ├── raw/
│   ├── ground_truth/
│   ├── processed/
│   └── datasets/
├── docs/
│   ├── architecture.md
│   ├── attack-generator.md
│   ├── cli.md
│   ├── feature-extraction.md
│   └── dataset-generation.md
├── models/
├── notebooks/
├── results/
│   ├── figures/
│   └── metrics/
├── src/
│   └── can_scrutiny/
│       ├── acquisition/
│       │   ├── collector.py
│       │   └── vcan.py
│       ├── attacks/
│       │   ├── base.py
│       │   ├── ground_truth.py
│       │   ├── fuzzing.py
│       │   ├── replay.py
│       │   └── spoofing.py
│       ├── dataset/
│       │   ├── matcher.py
│       │   └── builder.py
│       ├── detection/
│       ├── features/
│       │   ├── extractor.py
│       │   └── processor.py
│       ├── ml/
│       └── cli.py
├── tests/
├── .gitignore
├── README.md
├── requirements.txt
└── pyproject.toml
```


# Data organization

## Raw captures

```text
data/raw/
```

Contains immutable CANCollector measurements.


## Ground Truth

```text
data/ground_truth/
```

Contains frames injected by CAN Scrutiny attack generators.


## Processed features

```text
data/processed/
```

Contains feature-engineered versions of raw captures.


## Datasets

```text
data/datasets/
```

Contains frame-level labeled datasets prepared for machine-learning processing.


# Testing

Run the complete automated test suite with:

```bash
pytest
```

Current status:

```text
151 passed
```

The automated tests currently cover:

- CAN collection;
- virtual CAN setup;
- CLI behavior;
- Ground Truth logging;
- AttackGenerator lifecycle;
- fuzzing attacks;
- replay attacks;
- spoofing attacks;
- feature extraction;
- feature file processing;
- Ground Truth matching;
- dataset generation;
- frame-level labeling;
- validation and error handling.

Manual integration testing has also been performed using `vcan0`.

The current pipeline has successfully generated a mixed capture containing both normal CAN frames and spoofing attack frames and correctly produced separate frame-level `normal` and `spoofing` labels.


# Current development status

Implemented:

```text
CAN traffic collection                 complete
Virtual CAN setup                      complete
Ground Truth generation                complete
Fuzzing attack                         complete
Replay attack                          complete
Spoofing attack                        complete
Feature extraction                     complete
Offline feature processing             complete
Ground Truth matching                  complete
Dataset generation                     complete
Frame-level labeling                   complete
CLI integration                        complete
Automated tests                        151 passed
```

The project can currently perform the complete pipeline:

```text
CAN traffic
    ↓
collection
    ↓
attack Ground Truth
    ↓
feature extraction
    ↓
frame matching
    ↓
labeled dataset
```


# Next development phase

The next phase is machine-learning dataset preparation and model training.

Planned work includes:

- defining the final ML feature matrix;
- defining the supervised prediction target;
- creating train, validation and test partitions;
- splitting by capture rather than randomly splitting individual CAN frames;
- establishing a baseline classifier;
- training the first CAN attack-detection model;
- evaluating classification performance;
- storing trained models;
- preparing the model for online detection.

The initial planned classification problem is:

```text
NORMAL
FUZZING
REPLAY
SPOOFING
```

After offline model training and evaluation are complete, the final development phase will integrate the trained model with live SocketCAN traffic for online attack detection.