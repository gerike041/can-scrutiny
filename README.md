# CAN Scrutiny

CAN Scrutiny is a research-oriented automotive CAN intrusion detection system designed to detect malicious CAN traffic using a pretrained machine-learning model.

The system monitors a SocketCAN interface in real time and supports the detection of three controlled CAN attack categories:

- **Fuzzing**
- **Replay**
- **Spoofing**

The easiest way to try CAN Scrutiny is with a Linux virtual CAN interface and the **ICSim – Instrument Cluster Simulator** project.

> CAN Scrutiny was developed for research, education, and controlled test environments. Do not use the included attack-generation functionality on real vehicles, production CAN networks, or systems without explicit authorization.

---

# Quick Start

This guide shows how to run the complete CAN Scrutiny live intrusion detection system using the provided pretrained production model.

You do **not** need to train a machine-learning model before using the system.

The basic workflow is:

```text
Install CAN Scrutiny
        │
        ▼
Download pretrained model
        │
        ▼
Install and start ICSim
        │
        ▼
Create vcan0
        │
        ▼
Start live detection
        │
        ▼
Generate a controlled attack
        │
        ▼
Observe IDS alert
```

---

# 1. Requirements

CAN Scrutiny is designed primarily for Linux environments with SocketCAN support.

Recommended environment:

- Linux
- Python 3.10 or newer
- Git
- SocketCAN
- can-utils
- Python virtual environment
- ICSim
- SDL2
- SDL2 Image
- Meson
- Ninja

On Debian, Ubuntu, or Kali Linux:

```bash
sudo apt update

sudo apt install \
    python3 \
    python3-venv \
    python3-pip \
    git \
    can-utils \
    meson \
    ninja-build \
    build-essential \
    libsdl2-dev \
    libsdl2-image-dev \
    unzip
```

---

# 2. Clone CAN Scrutiny

Clone the CAN Scrutiny repository:

```bash
git clone https://github.com/gerike041/can-scrutiny.git
cd can-scrutiny
```

Create a Python virtual environment:

```bash
python3 -m venv .venv
```

Activate it:

```bash
source .venv/bin/activate
```

Install CAN Scrutiny and its runtime dependencies:

```bash
pip install -e .
```

Verify the installation:

```bash
can-scrutiny --help
```

You should now see the available CAN Scrutiny commands.

---

# 3. Download the Pretrained Model

The live IDS uses the frozen production model:

```text
hybrid-random-forest-v2
```

The trained model binaries are intentionally not stored directly in the Git repository.

Download the following release asset from the CAN Scrutiny **GitHub Releases** page:

```text
hybrid-random-forest-v2.zip
```

Create the production model directory if necessary:

```bash
mkdir -p models/production
```

Extract the archive:

```bash
unzip hybrid-random-forest-v2.zip \
    -d models/production/
```

After extraction, the expected directory structure is:

```text
models/
└── production/
    └── hybrid-random-forest-v2/
        ├── stage1-attack-detector.joblib
        └── stage2-attack-classifier.joblib
```

CAN Scrutiny uses this directory automatically when:

```bash
can-scrutiny detect
```

is executed without a custom model path.

---

# 4. Install ICSim

The recommended demonstration environment is **ICSim – Instrument Cluster Simulator for SocketCAN**.

Official GitHub project:

```text
zombieCraig/ICSim
```

Clone the ICSim repository:

```bash
cd ..
git clone https://github.com/zombieCraig/ICSim.git
cd ICSim
```

Build the project with Meson:

```bash
meson setup build
meson compile -C build
```

The compiled applications should be available as:

```text
build/icsim
build/controls
```

---

# 5. Create the Virtual CAN Interface

Return to the CAN Scrutiny repository:

```bash
cd ../can-scrutiny
```

Activate the Python environment if necessary:

```bash
source .venv/bin/activate
```

Create and activate the default virtual CAN interface:

```bash
can-scrutiny setup-vcan
```

The default interface is:

```text
vcan0
```

You can verify it manually with:

```bash
ip link show vcan0
```

---

# 6. Start ICSim

Open a new terminal and start the instrument cluster:

```bash
cd /path/to/ICSim
./build/icsim vcan0
```

Open another terminal and start the controls:

```bash
cd /path/to/ICSim
./build/controls vcan0
```

The controls application generates simulated vehicle CAN traffic while the instrument cluster receives the corresponding messages.

At this point, normal simulated CAN traffic should be present on:

```text
vcan0
```

---

# 7. Start Live Intrusion Detection

Open another terminal in the CAN Scrutiny repository:

```bash
cd /path/to/can-scrutiny
source .venv/bin/activate
```

Start the live IDS:

```bash
can-scrutiny detect
```

Example startup output:

```text
CAN Scrutiny live detection started.
Interface: vcan0
Models: models/production/hybrid-random-forest-v2
Attack threshold: 0.50
Alert thresholds: fuzzing>=50, spoofing>=50, replay_rate>=0.10
Statistics window: 10.0 s
Press Ctrl+C to stop.
```

CAN Scrutiny now continuously monitors the SocketCAN interface.

---

# 8. Understanding Normal Output

Individual CAN-frame predictions are hidden by default.

Instead, CAN Scrutiny prints aggregated statistics for completed time windows.

Example:

```text
[LIVE WINDOW] duration=10.00s frames=19680 normal=19325 attack=355 attack_rate=1.80%
  fuzzing=0 replay=355 spoofing=0 mean_score=0.047 max_score=0.992
  top_attack_ids=0x166:27, 0x244:27, 0x13A:24
```

Some individual frames may be classified as attacks even during normal traffic.

This does **not** automatically generate an IDS alert.

CAN Scrutiny separates:

```text
frame-level ML classification
```

from:

```text
event-level intrusion alerting
```

to reduce operational false alarms.

---

# 9. Try a Fuzzing Attack

Keep:

```bash
can-scrutiny detect
```

running.

Open another terminal:

```bash
cd /path/to/can-scrutiny
source .venv/bin/activate
```

Generate a controlled fuzzing attack:

```bash
can-scrutiny attack fuzzing \
    --interface vcan0 \
    --capture-id demo_fuzzing \
    --attack-run-id demo_fuzzing_run \
    --id-min 0x244 \
    --id-max 0x244 \
    --payload-length 8 \
    --frame-count 500 \
    --interval 0.02 \
    --seed 999
```

The attack may span more than one 10-second statistics window depending on when it starts.

Expected event-level output:

```text
[ALERT] FUZZING ATTACK
  evidence=366 frames rate=1.83%
```

The exact evidence count may differ depending on window boundaries.

---

# 10. Try a Spoofing Attack

Generate 500 crafted CAN frames using arbitration ID `0x244`:

```bash
can-scrutiny attack spoofing \
    --interface vcan0 \
    --capture-id demo_spoofing \
    --attack-run-id demo_spoofing_run \
    --arbitration-id 0x244 \
    --data 1122334455667788 \
    --frame-count 500 \
    --interval 0.02
```

Expected event-level output:

```text
[ALERT] SPOOFING ATTACK
  evidence=282 frames rate=1.41%
```

Again, the exact number of predictions inside one aggregation window depends on timing.

---

# 11. Try a Replay Attack

Replay attacks require a CAN Scrutiny raw capture as their source.

Example:

```bash
can-scrutiny attack replay \
    --interface vcan0 \
    --capture-id demo_replay \
    --attack-run-id demo_replay_run \
    --source-file data/raw/replay_source_001.csv \
    --speed 1.0
```

A replay attack typically increases both:

```text
total CAN traffic
```

and:

```text
replay-classified frames
```

Example live result:

```text
[LIVE WINDOW] duration=10.00s frames=30634 normal=17209 attack=13425 attack_rate=43.82%
  fuzzing=0 replay=13425 spoofing=0

[ALERT] REPLAY ATTACK
  evidence=13425 frames rate=43.82%
```

For details about recording CAN traffic and replay sources, see:

```text
docs/attack-generator.md
docs/cli.md
```

---

# How CAN Scrutiny Works

The complete live detection path is:

```text
ICSim / CAN network
        │
        ▼
    SocketCAN
        │
        ▼
Dedicated receiver thread
        │
        ▼
Monotonic receive timestamp
        │
        ▼
Thread-safe queue
        │
        ▼
Sequential feature extraction
        │
        ▼
Batch ML inference
        │
        ▼
Hybrid Random Forest
        │
        ▼
Frame-level predictions
        │
        ▼
10-second aggregation
        │
        ▼
Event-level decision
        │
        ▼
     IDS Alert
```

The receiver and machine-learning processing paths are intentionally separated.

CAN frames are timestamped immediately after reception so that machine-learning inference latency does not distort timing-based features.

For the complete architecture, see:

```text
docs/architecture.md
```

For the detailed live processing design, see:

```text
docs/live-detection.md
```

---

# Hybrid Machine-Learning Model

The production IDS uses a two-stage hybrid Random Forest architecture.

## Stage 1 — Attack Detection

The first classifier determines whether the current CAN frame is:

```text
normal
```

or:

```text
attack
```

The default Stage 1 probability threshold is:

```text
0.50
```

---

## Stage 2 — Attack Classification

Frames identified as attacks are passed to a second Random Forest classifier.

Stage 2 distinguishes between:

```text
fuzzing
replay
spoofing
```

Conceptually:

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

The pretrained model supplied with the project is already trained and evaluated.

Training is **not required** for the Quick Start workflow.

Detailed model-development documentation:

```text
docs/ml-training.md
```

---

# Features

The production `FeatureExtractor` generates 19 features.

These include:

- CAN arbitration ID;
- identifier type;
- DLC;
- payload bytes;
- global inter-arrival time;
- CAN-ID-specific inter-arrival time;
- payload-change information;
- recent payload history;
- recent CAN identifier history.

The final hybrid model uses a selected subset of 11 features:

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

Detailed definitions:

```text
docs/feature-extraction.md
```

---

# Event-Level Alerts

Machine-learning predictions are produced for every CAN frame.

Because a CAN network can contain thousands of frames per second, isolated frame-level errors must not automatically become security alerts.

CAN Scrutiny therefore aggregates predictions into:

```text
10-second windows
```

by default.

The current operational alert rules are:

```text
Fuzzing:
    fuzzing_count >= 50

Spoofing:
    spoofing_count >= 50

Replay:
    replay_count / frame_count >= 0.10
```

These values belong to the event-level decision layer.

They do **not** modify the trained machine-learning model.

Detailed explanation:

```text
docs/live-detection.md
```

---

# Main Components

## Acquisition

Implementation:

```text
src/can_scrutiny/acquisition/
```

Responsible for:

- SocketCAN communication;
- raw CAN traffic collection;
- virtual CAN setup;
- capture metadata.

Detailed architecture:

```text
docs/architecture.md
```

---

## Attack Generation

Implementation:

```text
src/can_scrutiny/attacks/
```

Provides controlled:

- fuzzing;
- replay;
- spoofing

attack generation.

The attack subsystem also generates ground truth for dataset creation.

Documentation:

```text
docs/attack-generator.md
```

---

## Feature Extraction

Implementation:

```text
src/can_scrutiny/features/
```

Responsible for converting CAN traffic into stateful, causal machine-learning features.

Documentation:

```text
docs/feature-extraction.md
```

---

## Dataset Generation

Implementation:

```text
src/can_scrutiny/dataset/
```

Combines processed CAN traffic with attack ground truth to produce frame-level labeled ML datasets.

Documentation:

```text
docs/dataset-generation.md
```

---

## Experiment Automation

Implementation:

```text
src/can_scrutiny/experiments/
```

Coordinates repeatable research workflows including:

```text
collection
→ controlled attack
→ feature extraction
→ ground-truth matching
→ dataset generation
```

Documentation:

```text
docs/experiment-automation.md
```

---

## Machine Learning

Implementation:

```text
src/can_scrutiny/ml/
```

Contains:

- dataset loading;
- capture-level splitting;
- training;
- evaluation;
- hybrid model inference;
- model persistence.

Documentation:

```text
docs/ml-training.md
```

---

## Live Detection

Implementation:

```text
src/can_scrutiny/detection/
```

Responsible for:

- continuous CAN reception;
- receive-time timestamping;
- queue-based buffering;
- batch inference;
- frame-level prediction;
- time-window aggregation;
- event-level IDS alerts.

Documentation:

```text
docs/live-detection.md
```

---

# Command-Line Interface

CAN Scrutiny exposes its functionality through:

```bash
can-scrutiny
```

Main commands:

```text
can-scrutiny setup-vcan

can-scrutiny collect

can-scrutiny attack fuzzing
can-scrutiny attack replay
can-scrutiny attack spoofing

can-scrutiny features

can-scrutiny dataset

can-scrutiny experiment normal
can-scrutiny experiment fuzzing
can-scrutiny experiment replay
can-scrutiny experiment spoofing

can-scrutiny training-data

can-scrutiny ml train
can-scrutiny ml evaluate
can-scrutiny ml train-hybrid
can-scrutiny ml evaluate-hybrid

can-scrutiny detect
```

Display general help:

```bash
can-scrutiny --help
```

Display help for a specific command:

```bash
can-scrutiny detect --help
```

Complete reference:

```text
docs/cli.md
```

---

# Production Model Evaluation

The frozen production model was evaluated once on a new final test corpus containing:

```text
8 captures
1,013,721 CAN frames
```

Final frame-level metrics:

| Metric          |   Result |
| --------------- | -------: |
| Accuracy        | 0.965904 |
| Macro Precision | 0.905789 |
| Macro Recall    | 0.970682 |
| Macro F1        | 0.934583 |

Per-class F1:

| Class    |       F1 |
| -------- | -------: |
| Normal   | 0.981306 |
| Fuzzing  | 0.958434 |
| Replay   | 0.801858 |
| Spoofing | 0.996734 |

Replay remained the most difficult attack class.

The model was frozen before this final test and the final test corpus was not used for further ML tuning.

Detailed results:

```text
docs/ml-training.md
results/ml/hybrid-random-forest-v2/test_metrics.json
```

---

# Live IDS Validation

The completed live IDS was also tested end-to-end using normal ICSim traffic and controlled attack injection.

Observed behavior included:

```text
Normal traffic:
    no event-level IDS alert

Fuzzing:
    FUZZING ATTACK alert

Spoofing:
    SPOOFING ATTACK alert

Replay:
    REPLAY ATTACK alert
```

During the controlled final live test:

```text
500 fuzzing frames
→ 500 fuzzing predictions across affected windows
```

and:

```text
500 spoofing frames
→ 499 spoofing predictions across affected windows
```

Replay attack windows produced replay prediction rates between approximately:

```text
36% and 44%
```

while normal traffic remained well below the configured 10% replay event threshold.

Detailed live results:

```text
docs/live-detection.md
```

---

# Development Installation

The Quick Start installation:

```bash
pip install -e .
```

installs only the runtime dependencies required by CAN Scrutiny.

For development and automated testing:

```bash
pip install -e ".[dev]"
```

For development, testing, notebooks, and analysis:

```bash
pip install -e ".[dev,analysis]"
```

If using the compatibility requirements files:

```bash
pip install -r requirements.txt
```

or:

```bash
pip install -r requirements-dev.txt
```

---

# Testing

Run the complete automated test suite:

```bash
pytest -q
```

Run selected live IDS tests:

```bash
pytest \
    tests/test_live_detector.py \
    tests/test_socketcan_runner.py \
    tests/test_alert_aggregator.py \
    tests/test_alert_detector.py \
    tests/test_cli.py \
    -q
```

---

# Repository Structure

```text
can-scrutiny/
├── config/
│
├── data/
│   ├── raw/
│   ├── processed/
│   ├── ground_truth/
│   └── datasets/
│
├── docs/
│   ├── architecture.md
│   ├── attack-generator.md
│   ├── cli.md
│   ├── dataset-generation.md
│   ├── experiment-automation.md
│   ├── feature-extraction.md
│   ├── live-detection.md
│   └── ml-training.md
│
├── models/
│
├── notebooks/
│
├── results/
│
├── scripts/
│
├── src/
│   └── can_scrutiny/
│       ├── acquisition/
│       ├── attacks/
│       ├── dataset/
│       ├── detection/
│       ├── experiments/
│       ├── features/
│       └── ml/
│
├── tests/
│
├── pyproject.toml
├── requirements.txt
├── requirements-dev.txt
└── README.md
```

Generated datasets and trained model binaries are intentionally excluded from normal Git tracking.

The pretrained production model is distributed separately through GitHub Releases.

---

# Documentation

The README is intended to be the entry point for users who want to install and try CAN Scrutiny.

More detailed technical documentation is maintained separately.

## System Architecture

```text
docs/architecture.md
```

Explains the complete offline and live system architecture.

---

## CLI Reference

```text
docs/cli.md
```

Contains the detailed command-line interface reference.

---

## Attack Generation

```text
docs/attack-generator.md
```

Explains fuzzing, replay, spoofing, and ground-truth generation.

---

## Feature Extraction

```text
docs/feature-extraction.md
```

Documents the complete production feature set and historical feature behavior.

---

## Dataset Generation

```text
docs/dataset-generation.md
```

Explains ground-truth matching and frame-level label generation.

---

## Experiment Automation

```text
docs/experiment-automation.md
```

Documents automated research-data collection workflows.

---

## Machine Learning

```text
docs/ml-training.md
```

Describes the training process, hybrid Random Forest architecture, evaluation, reproducibility, and final test.

---

## Live Detection

```text
docs/live-detection.md
```

Explains the live SocketCAN pipeline, receiver thread, batch inference, aggregation, and event-level IDS alerts.

---

# Research Scope and Limitations

CAN Scrutiny was developed and evaluated in a controlled automotive CAN research environment using simulated CAN traffic.

The current pretrained model should therefore **not** be assumed to generalize automatically to arbitrary real vehicles or CAN networks.

Different environments may contain:

- different arbitration identifiers;
- different message frequencies;
- different payload semantics;
- different ECU behavior;
- different traffic distributions;
- different attack patterns.

Deployment to another CAN environment would require independent data collection and validation and may require:

```text
model retraining
threshold recalibration
or both
```

The current event-level alert thresholds were selected empirically from controlled live measurements.

They should not be interpreted as universal automotive security thresholds.

---

# Academic Context

CAN Scrutiny was developed as part of an academic project investigating machine-learning-based intrusion detection on automotive Controller Area Networks.

The repository contains:

- production source code;
- automated tests;
- research experiment scripts;
- analysis notebooks;
- evaluation metrics;
- technical documentation.

The project separates research-time model development from the final pretrained production IDS used by the Quick Start workflow.

---

# Getting Started

If you only want to try CAN Scrutiny:

```text
1. Install CAN Scrutiny
2. Download the pretrained model release
3. Install ICSim
4. Create vcan0
5. Start ICSim
6. Run can-scrutiny detect
7. Generate a controlled attack
8. Observe the IDS alert
```

For deeper technical information, continue with:

```text
docs/architecture.md
docs/live-detection.md
docs/cli.md
docs/feature-extraction.md
docs/ml-training.md
```
---

# License

CAN Scrutiny is proprietary, source-available research software.

Copyright © 2026 Urbán Gergely Attila. All rights reserved.

CAN Scrutiny is available free of charge for personal, non-commercial, educational, and research purposes under the terms of the [LICENSE](LICENSE) file.

Users may download, install, and execute the software, including its command-line interface, generate research datasets, and train machine-learning models.

Unauthorized redistribution, commercial exploitation, and distribution of modified versions are prohibited, subject to applicable law and GitHub's Terms of Service.

# Official Releases

Official CAN Scrutiny releases are available at:

https://github.com/gerike041/can-scrutiny/releases/latest

Only download pretrained models from trusted sources.

# Security

Please refer to [SECURITY.md](SECURITY.md) for security information and vulnerability reporting.

# Contributing

Bug reports, research feedback, and feature suggestions are welcome.

Please refer to [CONTRIBUTING.md](CONTRIBUTING.md) for further information.