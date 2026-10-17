# CAN Scrutiny

CAN Scrutiny is a research and development project for analysing and detecting malicious activity in automotive Controller Area Network (CAN) communication.

The project is being developed as part of the thesis:

**Autóipari CAN-hálózat védelme**

at Széchenyi István University.

---

## Project Goal

The goal of CAN Scrutiny is to create a software-based experimental environment for automotive CAN intrusion detection.

The system is designed to support the following workflow:

1. CAN traffic acquisition;
2. controlled attack generation;
3. attack ground-truth generation;
4. feature extraction;
5. dataset generation;
6. machine-learning model training and evaluation;
7. online attack detection.

The project currently focuses on the following CAN attack types:

- CAN fuzzing;
- replay attacks;
- CAN spoofing.

The traffic acquisition and attack-generation phases are currently implemented.

---

## High-Level Architecture

```mermaid
flowchart TB
    CLI["CAN Scrutiny CLI"]

    CLI --> VCAN["Virtual CAN Setup"]
    CLI --> COLLECT["CAN Data Acquisition"]
    CLI --> ATTACK["Attack Generation"]

    A["CAN Traffic / ICSim"] --> B["SocketCAN / vcan0"]

    ATTACK --> B
    B --> COLLECT

    ATTACK --> GT["Ground-Truth Logging"]

    COLLECT --> FE["Feature Extraction"]

    subgraph ML["Offline Machine Learning"]
        FE --> DS["Dataset Generation"]
        GT --> DS
        DS --> TRAIN["Model Training"]
        TRAIN --> MODEL["Trained Model"]
    end

    FE --> DETECT["Online Detection"]
    MODEL --> DETECT
    DETECT --> RESULT["Detection Result"]
```

The current implementation covers:

```text
CAN interface setup
        ↓
CAN traffic acquisition
        ↓
controlled attack generation
        ↓
ground-truth generation
```

Feature extraction, dataset generation and machine-learning components represent the next development phase.

---

## Implemented Components

### CANCollector

`CANCollector` records CAN traffic from a configured SocketCAN interface.

It stores raw CAN frames in structured CSV files and records:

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

Raw captures are stored in:

```text
data/raw/
```

Example:

```text
data/raw/normal_001.csv
```

The Collector does not classify individual CAN frames.

The `scenario` field describes the context of the complete capture.

Therefore:

```text
scenario != frame-level attack label
```

For example, a capture with:

```text
scenario = fuzzing
```

may contain both legitimate traffic and fuzzing frames.

---

### AttackGenerator

The common `AttackGenerator` infrastructure manages:

- SocketCAN connection handling;
- attack execution lifecycle;
- CAN frame injection;
- ground-truth logging;
- cleanup after attack execution;
- transmission error handling.

All implemented attacks use the common:

```text
_send_and_log()
```

mechanism.

A CAN frame is added to the ground-truth data only after successful transmission.

Current attack implementations:

```text
AttackGenerator
├── FuzzingAttack
├── ReplayAttack
└── SpoofingAttack
```

---

### GroundTruthLogger

Attack-generated CAN frames are recorded separately from raw CAN traffic.

Ground-truth files are stored in:

```text
data/ground_truth/
```

The current schema is:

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

Example:

```text
data/ground_truth/fuzz_001.csv
```

This file contains only frames successfully injected by the corresponding attack execution.

This separation allows later dataset-generation components to determine which collected frames originated from controlled attacks.

---

## Implemented Attacks

### FuzzingAttack

The FuzzingAttack generates random standard CAN frames.

Configurable parameters include:

- number of frames;
- delay between frames;
- minimum CAN ID;
- maximum CAN ID;
- payload length;
- random seed.

The random seed allows reproducible fuzzing experiments.

Example:

```bash
can-scrutiny attack fuzzing \
    --capture-id fuzzing_test_001 \
    --attack-run-id fuzz_001 \
    --frame-count 100 \
    --interval 0.01 \
    --seed 42
```

The current implementation uses standard 11-bit CAN identifiers:

```text
0x000 – 0x7FF
```

and classical CAN payloads of up to 8 bytes.

---

### ReplayAttack

ReplayAttack reads CAN frames from a previously recorded CANCollector CSV file and transmits them again.

The replay preserves:

- arbitration ID;
- extended ID flag;
- payload;
- DLC;
- frame order;
- relative timing.

Example:

```bash
can-scrutiny attack replay \
    --capture-id replay_test_001 \
    --attack-run-id replay_001 \
    --source-file data/raw/manual_test_002.csv
```

Replay speed can also be modified:

```bash
can-scrutiny attack replay \
    --capture-id replay_test_002 \
    --attack-run-id replay_002 \
    --source-file data/raw/manual_test_002.csv \
    --speed 2.0
```

Where:

```text
1.0 = original timing
2.0 = twice the original speed
0.5 = half the original speed
```

ReplayAttack validates the source data before transmission.

Validation includes:

- required CSV columns;
- CAN identifier range;
- DLC;
- payload length;
- relative timestamps;
- monotonically increasing timing.

---

### SpoofingAttack

SpoofingAttack injects crafted CAN frames using a selected arbitration identifier.

Example:

```bash
can-scrutiny attack spoofing \
    --capture-id spoofing_test_001 \
    --attack-run-id spoof_001 \
    --arbitration-id 0x244 \
    --data FFFFFFFFFFFFFFFF \
    --frame-count 10 \
    --interval 0.1
```

This produces frames equivalent to:

```text
0x244#FFFFFFFFFFFFFFFF
```

The implementation supports:

- standard 11-bit CAN identifiers;
- extended 29-bit CAN identifiers;
- configurable payload;
- configurable frame count;
- configurable transmission interval.

---

## Command-Line Interface

CAN Scrutiny provides a command-line interface for the implemented components.

General help:

```bash
can-scrutiny --help
```

Current structure:

```text
can-scrutiny
├── setup-vcan
├── collect
└── attack
    ├── fuzzing
    ├── replay
    └── spoofing
```

Detailed command documentation is available in:

```text
docs/cli.md
```

---

## Virtual CAN Setup

CAN Scrutiny can prepare a Linux virtual CAN interface.

Basic usage:

```bash
can-scrutiny setup-vcan
```

The default interface is:

```text
vcan0
```

The command:

1. checks whether the interface exists;
2. loads the `vcan` kernel module when necessary;
3. creates the virtual CAN interface when necessary;
4. activates the interface;
5. verifies that the interface is available.

A different interface can also be specified:

```bash
can-scrutiny setup-vcan --interface vcan1
```

---

## CAN Traffic Collection

Start a normal CAN measurement:

```bash
can-scrutiny collect \
    --capture-id normal_001 \
    --scenario normal
```

Available scenarios:

```text
normal
fuzzing
replay
spoofing
```

The default CAN interface is:

```text
vcan0
```

The default output directory is:

```text
data/raw/
```

Collection continues until manually stopped, for example with:

```text
Ctrl+C
```

---

## Recommended Attack Experiment Workflow

A typical experiment uses two terminals.

### Terminal 1 — CANCollector

For example:

```bash
can-scrutiny collect \
    --capture-id fuzzing_test_001 \
    --scenario fuzzing
```

### Terminal 2 — AttackGenerator

```bash
can-scrutiny attack fuzzing \
    --capture-id fuzzing_test_001 \
    --attack-run-id fuzz_001 \
    --seed 42
```

Both components use the same:

```text
capture_id = fuzzing_test_001
```

After the attack finishes, stop CANCollector.

The resulting files are:

```text
data/raw/fuzzing_test_001.csv
data/ground_truth/fuzz_001.csv
```

Their responsibilities are different:

```text
data/raw/
    complete CAN traffic observed during the experiment

data/ground_truth/
    CAN frames known to have been injected by AttackGenerator
```

---

## Development Environment

The current development and testing environment includes:

| Component | Purpose |
| --- | --- |
| Kali Linux | Development operating system |
| VMware | Virtualized development environment |
| SocketCAN | Linux CAN communication framework |
| vcan | Virtual CAN interface support |
| can-utils | CAN traffic monitoring and manual testing |
| ICSim | Simulated automotive CAN environment |
| Python 3 | Main implementation language |
| python-can | Python CAN communication |
| cantools | CAN-related data processing |
| pandas | Dataset processing |
| NumPy | Numerical processing |
| scikit-learn | Machine-learning framework |
| Matplotlib | Result visualization |
| joblib | Model persistence |
| PyYAML | Configuration processing |
| pytest | Automated testing |
| VS Code | Development environment |
| Jupyter | Data exploration and ML experiments |

---

## Installation

Clone the repository and enter the project directory.

Create a Python virtual environment:

```bash
python3 -m venv .venv
```

Activate it:

```bash
source .venv/bin/activate
```

Install the required dependencies:

```bash
pip install -r requirements.txt
```

Install CAN Scrutiny in editable mode:

```bash
pip install -e .
```

The CLI should then be available:

```bash
can-scrutiny --help
```

---

## Project Structure

```text
can-scrutiny/
├── config/
│   └── config.yaml
│
├── data/
│   ├── raw/
│   ├── ground_truth/
│   ├── processed/
│   └── datasets/
│
├── docs/
│   ├── architecture.md
│   ├── attack-generator.md
│   └── cli.md
│
├── models/
├── notebooks/
│
├── results/
│   ├── figures/
│   └── metrics/
│
├── src/
│   └── can_scrutiny/
│       ├── acquisition/
│       │   ├── collector.py
│       │   └── vcan.py
│       │
│       ├── attacks/
│       │   ├── base.py
│       │   ├── ground_truth.py
│       │   ├── fuzzing.py
│       │   ├── replay.py
│       │   └── spoofing.py
│       │
│       ├── dataset/
│       ├── detection/
│       ├── features/
│       ├── ml/
│       └── cli.py
│
├── tests/
├── pyproject.toml
├── requirements.txt
└── README.md
```

---

## Data Organization

CAN Scrutiny separates raw experimental data from derived data.

```text
data/
├── raw/
│   └── traffic recorded by CANCollector
│
├── ground_truth/
│   └── known attack-generated CAN frames
│
├── processed/
│   └── derived and processed data
│
└── datasets/
    └── machine-learning datasets
```

Raw measurements and ground-truth files are treated as experimental source data.

Later processing stages must not modify them in place.

Derived data should instead be written to:

```text
data/processed/
```

or:

```text
data/datasets/
```

---

## Capture ID and Attack Run ID

CAN Scrutiny separates two identifiers.

### `capture_id`

Identifies the complete CAN measurement.

Example:

```text
fuzzing_test_001
```

The same identifier should normally be shared by the Collector and AttackGenerator during one experiment.

### `attack_run_id`

Identifies one particular attack execution.

Example:

```text
fuzz_001
```

It also determines the ground-truth filename:

```text
data/ground_truth/fuzz_001.csv
```

This separation allows the architecture to support multiple attack runs inside a single measurement in later development stages.

---

## Testing

CAN Scrutiny uses `pytest` for automated testing.

Run all tests with:

```bash
pytest -v
```

At the completion of the initial CAN acquisition and attack-generation development milestone:

```text
74 tests are passing
```

The test suite currently covers:

- CANCollector frame serialization;
- relative timestamp calculation;
- CAN interface validation;
- virtual CAN setup;
- CLI argument parsing;
- CLI default values;
- CLI error handling;
- ground-truth logging;
- protection against ground-truth overwrite;
- AttackGenerator lifecycle;
- CAN transmission and logging;
- attack cleanup after failures;
- fuzzing frame generation;
- reproducible fuzzing using random seeds;
- fuzzing timing;
- replay source parsing;
- replay timing;
- replay speed modification;
- replay data validation;
- spoofing frame creation;
- spoofing timing;
- standard CAN ID validation;
- extended CAN ID validation;
- spoofing payload validation;
- CLI integration for all implemented attack types.

Manual end-to-end integration tests have also been performed using:

```text
SocketCAN
vcan0
CANCollector
FuzzingAttack
ReplayAttack
SpoofingAttack
GroundTruthLogger
```

No physical CAN hardware is required for the current development tests.

---

## Current Development Status

### Implemented

```text
Project structure                   ✓
Python package                      ✓
SocketCAN traffic acquisition       ✓
CANCollector                        ✓
Raw CSV storage                     ✓
Virtual CAN setup                   ✓
Command-line interface              ✓
AttackGenerator infrastructure      ✓
GroundTruthLogger                   ✓
FuzzingAttack                       ✓
ReplayAttack                        ✓
SpoofingAttack                      ✓
Automated testing                   ✓
vcan0 integration testing           ✓
```

### Next Development Phase

The next major development phase is:

```text
Feature Extraction
        ↓
Dataset Generation
        ↓
Machine-Learning Model Training
        ↓
Model Evaluation
        ↓
Online Detection
```

The next immediate component is the **Feature Extraction** subsystem.

Its purpose will be to transform raw CAN communication into machine-learning features while keeping the same feature-generation logic available for both offline model training and later online detection.

---

## Planned Machine-Learning Workflow

The intended high-level machine-learning workflow is:

```text
CANCollector raw data
        +
AttackGenerator ground truth
        ↓
Feature Extraction
        ↓
Dataset Generation
        ↓
Train / Validation / Test split
        ↓
Model Training
        ↓
Evaluation
        ↓
Trained Model
        ↓
Online Detection
```

The machine-learning implementation is intentionally developed after the acquisition and attack-generation infrastructure so that model development is based on reproducible and correctly labelled CAN measurements.

---

## Documentation

Additional technical documentation is available in:

```text
docs/
```

Current documentation includes:

```text
architecture.md
    CANCollector and software architecture

attack-generator.md
    common attack-generation and ground-truth architecture

cli.md
    command-line interface reference
```

---

## Development Status

CAN Scrutiny is currently under active development as an academic research project.

The implemented acquisition and attack-generation components are functional and tested.

The feature-engineering, dataset-generation, machine-learning and online-detection components remain under development and may evolve as the experimental methodology is refined.