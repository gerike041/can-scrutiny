# CAN Scrutiny Architecture

CAN Scrutiny is a research-oriented automotive CAN intrusion detection system.

The project contains two closely related workflows:

1. an **offline research and data-processing pipeline** used for collecting CAN traffic, generating controlled attacks, extracting features, building datasets, training models, and evaluating them;
2. a **live intrusion detection pipeline** that uses the frozen pretrained production model to monitor a SocketCAN interface and generate event-level IDS alerts.

The live system does not require model training before use.

---

# High-Level Architecture

```text
                          CAN Scrutiny
                               │
             ┌─────────────────┴─────────────────┐
             │                                   │
             ▼                                   ▼
      Offline Pipeline                     Live IDS Pipeline
             │                                   │
             │                                   │
      CAN acquisition                       SocketCAN
             │                                   │
             ▼                                   ▼
    Controlled attacks                  Receiver thread
             │                                   │
             ▼                                   ▼
     Feature extraction                  Feature extraction
             │                                   │
             ▼                                   ▼
    Ground-truth matching               Hybrid RF inference
             │                                   │
             ▼                                   ▼
     Dataset generation                 Frame predictions
             │                                   │
             ▼                                   ▼
      ML training / eval                Window aggregation
                                                 │
                                                 ▼
                                         Event-level alert
```

The offline and live pipelines share important production components, most notably the feature extraction logic and hybrid machine-learning model.

This reduces the risk of differences between training-time and live-time processing.

---

# Main Packages

The main implementation is located under:

```text
src/can_scrutiny/
```

The package is divided by responsibility:

```text
src/can_scrutiny/
├── acquisition/
├── attacks/
├── dataset/
├── detection/
├── experiments/
├── features/
├── ml/
└── cli.py
```

---

# Acquisition

Implementation:

```text
src/can_scrutiny/acquisition/
```

The acquisition subsystem is responsible for interacting with SocketCAN and recording CAN traffic.

Its main responsibilities include:

- receiving CAN frames;
- recording timestamps;
- storing raw CAN captures;
- managing the virtual CAN test interface.

Important components include:

```text
CANCollector
setup_vcan
```

Raw captures contain the original CAN message information together with measurement metadata such as capture identifiers and scenario information.

The acquisition layer provides the starting point for the offline processing pipeline.

---

# Controlled Attack Generation

Implementation:

```text
src/can_scrutiny/attacks/
```

CAN Scrutiny contains controlled attack generators for:

```text
fuzzing
replay
spoofing
```

These components are intended for controlled research and testing environments.

They allow reproducible malicious CAN traffic to be injected into the same SocketCAN network that carries normal simulated traffic.

Attack execution can also produce ground-truth information used later during dataset generation.

Detailed attack behavior is documented in:

```text
docs/attack-generator.md
```

---

# Feature Extraction

Implementation:

```text
src/can_scrutiny/features/
```

The feature extraction subsystem converts CAN frames into machine-learning features.

The production feature extractor is stateful and causal.

This means that features for the current frame may depend on previously observed traffic, but never on future frames.

The extracted information includes:

- CAN identifier properties;
- DLC;
- payload bytes;
- temporal behavior;
- payload-change behavior;
- recent payload history;
- CAN identifier history.

The same production `FeatureExtractor` is used in both offline processing and live detection.

This is an important architectural property because the pretrained model should receive features generated with the same semantics during both training and inference.

For the detailed feature definitions, see:

```text
docs/feature-extraction.md
```

---

# Offline Processing Pipeline

The offline pipeline transforms recorded CAN traffic into labeled machine-learning datasets.

The simplified flow is:

```text
Raw CAN capture
      │
      ▼
FeatureProcessor
      │
      ▼
Processed feature file
      │
      ├───────────────┐
      │               │
      ▼               ▼
DatasetBuilder   Ground-truth files
      │               │
      └───────┬───────┘
              ▼
     Ground-truth matching
              │
              ▼
       Labeled dataset
```

---

## FeatureProcessor

`FeatureProcessor` applies the production feature extraction logic to a raw CAN capture.

The result contains:

- original measurement metadata;
- reconstructed CAN information;
- extracted machine-learning features.

The processor also validates CAN payload and DLC information before constructing CAN message objects.

---

# Ground Truth and Dataset Generation

Implementation:

```text
src/can_scrutiny/dataset/
```

The dataset subsystem combines processed CAN traffic with recorded attack ground truth.

Its purpose is to assign frame-level labels:

```text
normal
fuzzing
replay
spoofing
```

Ground-truth matching uses CAN-frame information and timestamp proximity to associate injected attack frames with their corresponding recorded frames.

The generated dataset retains the extracted features together with traceability information.

The dataset builder is feature-agnostic: additional feature columns can pass through the pipeline without requiring the dataset construction logic to know the complete feature schema.

Detailed documentation:

```text
docs/dataset-generation.md
```

---

# Experiment Automation

Implementation:

```text
src/can_scrutiny/experiments/
```

The experiment subsystem automates repeatable data-generation workflows.

It coordinates operations such as:

```text
traffic collection
attack execution
feature processing
ground-truth handling
dataset generation
```

This allows larger training and evaluation corpora to be generated using predefined experiment configurations instead of manually executing every individual step.

Detailed documentation:

```text
docs/experiment-automation.md
```

---

# Machine-Learning Subsystem

Implementation:

```text
src/can_scrutiny/ml/
```

The ML subsystem contains the functionality required for:

- dataset loading;
- capture-level partitioning;
- model training;
- model persistence;
- evaluation;
- hybrid inference.

The current production IDS uses a two-stage hybrid Random Forest architecture.

---

## Hybrid Random Forest

The production model consists of two classifiers.

### Stage 1 — Attack Detector

Stage 1 performs binary classification:

```text
normal
vs.
attack
```

### Stage 2 — Attack Classifier

Frames classified as attacks are passed to Stage 2:

```text
fuzzing
replay
spoofing
```

The resulting architecture is:

```text
CAN feature vector
       │
       ▼
Stage 1 Random Forest
       │
       ├── Normal ───────────────► normal
       │
       └── Attack
              │
              ▼
       Stage 2 Random Forest
              │
              ├── fuzzing
              ├── replay
              └── spoofing
```

The frozen production model is stored locally under:

```text
models/production/hybrid-random-forest-v2/
├── stage1-attack-detector.joblib
└── stage2-attack-classifier.joblib
```

The binary model files are not intended to be stored directly in the normal Git history.

For distribution, the pretrained production model is provided separately through the project release.

Detailed training and evaluation documentation:

```text
docs/ml-training.md
```

---

# Production Model Features

The complete production `FeatureExtractor` generates 19 features.

The hybrid production model consumes the following selected 11:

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

The model therefore combines:

```text
CAN metadata
+
timing behavior
+
payload history
+
identifier history
```

Detailed definitions are maintained in:

```text
docs/feature-extraction.md
```

---

# Live Intrusion Detection

Implementation:

```text
src/can_scrutiny/detection/
```

The live subsystem uses the pretrained production model to monitor a SocketCAN network in real time.

The high-level flow is:

```text
SocketCAN
    │
    ▼
Receiver thread
    │
    ▼
Timestamped queue
    │
    ▼
LiveDetector
    │
    ▼
FeatureExtractor
    │
    ▼
HybridPredictor
    │
    ▼
Frame-level predictions
    │
    ▼
LiveAlertAggregator
    │
    ▼
LiveAlertDetector
    │
    ▼
IDS alert
```

---

## Receiver and Processing Separation

CAN reception is separated from machine-learning inference.

The receiver thread continuously reads frames from SocketCAN and timestamps them immediately after reception.

The frames are then placed into a thread-safe queue.

The processing side consumes these frames and executes feature extraction and machine-learning inference in batches.

This design prevents Random Forest inference time from distorting temporal CAN features such as inter-arrival times.

---

## LiveDetector

`LiveDetector` connects:

```text
FeatureExtractor
+
HybridPredictor
```

It converts received CAN messages into the exact feature representation expected by the frozen production model and returns structured frame-level predictions.

---

## Batch Inference

Feature extraction remains sequential because several production features depend on previously observed frames.

Random Forest prediction is performed in vectorized batches.

Conceptually:

```text
CAN frames
    │
    ▼
Sequential stateful feature extraction
    │
    ▼
Feature matrix
    │
    ▼
Vectorized model prediction
```

The default maximum inference batch size is:

```text
256
```

---

# Event-Level Detection

The machine-learning classifier operates at frame level.

However, CAN networks generate a very large number of frames.

For this reason:

```text
one attack-classified frame
```

does not automatically become:

```text
one IDS security event
```

CAN Scrutiny introduces an additional event-level decision layer.

---

## LiveAlertAggregator

`LiveAlertAggregator` groups predictions into time windows.

The default duration is:

```text
10 seconds
```

Each completed window contains statistics including:

- total frame count;
- class counts;
- attack rate;
- attack probability statistics;
- attack-related CAN identifier counts.

---

## LiveAlertDetector

`LiveAlertDetector` converts completed windows into IDS events.

The current default operational thresholds are:

```text
fuzzing_count >= 50

spoofing_count >= 50

replay_count / frame_count >= 0.10
```

These thresholds belong to the operational alert layer.

They are separate from the machine-learning model and do not retrain or modify the production Random Forest classifiers.

For the complete live detection design and validation, see:

```text
docs/live-detection.md
```

---

# Command-Line Interface

Implementation:

```text
src/can_scrutiny/cli.py
```

The CLI is the main user-facing interface of CAN Scrutiny.

It provides commands for:

```text
virtual CAN setup
traffic collection
attack generation
feature processing
dataset generation
experiment automation
training-data generation
model training
model evaluation
live intrusion detection
```

Examples:

```bash
can-scrutiny setup-vcan

can-scrutiny collect ...

can-scrutiny attack fuzzing ...

can-scrutiny features ...

can-scrutiny dataset ...

can-scrutiny ml train-hybrid ...

can-scrutiny detect
```

The README contains the basic end-user tutorial.

The complete CLI reference is maintained separately:

```text
docs/cli.md
```

---

# Main Data Flow

The complete research workflow can be represented as:

```text
                    ┌─────────────┐
                    │   ICSim     │
                    └──────┬──────┘
                           │
                           ▼
                       SocketCAN
                           │
             ┌─────────────┴─────────────┐
             │                           │
             ▼                           ▼
       Offline capture               Live IDS
             │                           │
             ▼                           ▼
     Raw CAN measurements         Receiver thread
             │                           │
             ▼                           ▼
     Feature extraction            Feature extraction
             │                           │
             ▼                           ▼
    Ground-truth matching         Production model
             │                           │
             ▼                           ▼
      Labeled datasets            Frame predictions
             │                           │
             ▼                           ▼
        ML training                 Aggregation
             │                           │
             ▼                           ▼
        Evaluation                    Alerts
             │
             ▼
   Frozen production model
             │
             └──────────────────────────► Live IDS
```

The training workflow therefore produces the frozen production artifact used by the live system.

An end user following the project README does not need to execute the training branch of this architecture.

---

# Directory Responsibilities

```text
config/
    Experiment and training-data configurations.

data/
    Raw captures, processed features, ground truth,
    and generated datasets.

docs/
    Technical project documentation.

models/
    Locally stored trained model artifacts.

notebooks/
    Exploratory analysis and model-analysis notebooks.

results/
    Metrics, experiment outputs, figures, and manifests.

scripts/
    Research and feature-experiment scripts.

src/can_scrutiny/
    Production Python package.

tests/
    Automated unit and integration tests.
```

Generated large datasets and trained binary models are intentionally separated from the source-code repository.

---

# Design Principles

Several principles guide the current architecture.

## Shared Production Feature Logic

Offline and live processing use the same feature extraction implementation.

This reduces feature drift between training and inference.

---

## Causal Processing

Historical features may only use information available before the current frame.

This prevents future information from leaking into machine-learning inputs.

---

## Capture-Level Dataset Separation

Dataset splitting is performed at capture level rather than randomly mixing individual frames from the same recording across partitions.

This reduces leakage between training and evaluation data.

---

## Frozen Production Model

The final production model is treated as a fixed artifact during live IDS validation.

Operational alert logic is implemented separately rather than modifying the trained classifier after final model evaluation.

---

## Separation of Classification and Alerting

Frame-level machine-learning classification and event-level intrusion alerting are separate responsibilities.

This allows the live system to tolerate isolated frame-level prediction errors without generating excessive operational alerts.

---

## Reproducibility

Experiment configurations, manifests, evaluation outputs, and deterministic model settings are retained where practical so that the research workflow can be reproduced and inspected.

---

# Related Documentation

Detailed documentation is intentionally separated by subsystem.

```text
docs/attack-generator.md
docs/cli.md
docs/dataset-generation.md
docs/experiment-automation.md
docs/feature-extraction.md
docs/live-detection.md
docs/ml-training.md
```

For users who only want to run the pretrained live IDS, start with:

```text
README.md
```
