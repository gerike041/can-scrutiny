# Experiment Automation

## Purpose

The Experiment Automation component provides a reproducible way to generate labeled CAN datasets for machine-learning experiments.

Before this component was introduced, CAN Scrutiny required the individual processing stages to be executed manually:

```text
CAN collection
→ attack generation
→ feature extraction
→ Ground Truth matching
→ dataset generation
```

The ExperimentRunner coordinates these existing components and executes the complete workflow automatically.

The automation does not replace the individual CAN Scrutiny components. Instead, it orchestrates the already implemented and tested collector, attack generators, feature processor and dataset builder.

---

## Architecture

Implementation:

```text
src/can_scrutiny/experiments/runner.py
```

The automated processing flow is:

```text
ICSim / CAN traffic
        |
        v
ExperimentRunner
        |
        +----------------------+
        |                      |
        v                      v
CANCollector             Attack Generator
        |                      |
        |                      v
        |                Ground Truth
        |                      |
        v                      |
Raw CAN capture               |
        |                      |
        v                      |
FeatureProcessor              |
        |                      |
        v                      |
Processed features            |
        |                      |
        +----------+-----------+
                   |
                   v
           DatasetBuilder
                   |
                   v
            Labeled dataset
```

Supported experiment scenarios are:

```text
normal
fuzzing
replay
spoofing
```

---

## ExperimentRunner

The `ExperimentRunner` coordinates a complete measurement run.

Its responsibilities include:

- starting the CAN collector;
- controlling the total experiment duration;
- starting an attack at a configured point in time;
- waiting for the attack to complete;
- stopping the collector gracefully;
- executing feature extraction;
- supplying generated Ground Truth files to the DatasetBuilder;
- generating the final labeled dataset;
- verifying that expected output files were created;
- preventing accidental overwriting of previous experiment data;
- propagating errors when one processing stage fails.

The runner uses the existing CAN Scrutiny CLI commands internally instead of implementing duplicate collection or attack-generation logic.

---

## Experiment output

A successful experiment may generate files in several directories.

For example:

```text
capture_id = spoofing_001
attack_run_id = spoofing_run_001
```

produces:

```text
data/raw/spoofing_001.csv

data/ground_truth/spoofing_run_001.csv

data/processed/spoofing_001_features.csv

data/datasets/spoofing_001_dataset.csv
```

Normal experiments do not generate Ground Truth because no attack frames are injected.

---

## Normal experiment

A normal experiment records CAN traffic without injecting an attack.

Example:

```bash
can-scrutiny experiment normal \
    --capture-id normal_001 \
    --duration 60
```

Processing flow:

```text
collector starts
        |
        v
normal CAN traffic
        |
        v
collector stops
        |
        v
feature extraction
        |
        v
dataset generation
```

Because no Ground Truth is supplied, every frame receives:

```text
label = normal
```

---

## Attack experiment timing

Attack experiments contain both normal traffic and injected attack traffic.

For example:

```text
experiment duration = 60 seconds
attack start        = 15 seconds
attack duration     = 30 seconds
```

results in:

```text
0 s                 15 s                 45 s                 60 s
|--------------------|====================|---------------------|
    normal traffic         attack              normal traffic
```

The collector remains active during the entire experiment.

This means that attack datasets can contain both:

```text
label = normal
```

and:

```text
label = fuzzing
label = replay
label = spoofing
```

depending on the injected frames recorded in Ground Truth.

The `scenario` column continues to describe the complete experimental context and must not be interpreted as the frame-level target.

---

## Fuzzing experiment

Example:

```bash
can-scrutiny experiment fuzzing \
    --capture-id fuzzing_001 \
    --attack-run-id fuzzing_run_001 \
    --duration 60 \
    --attack-start 15 \
    --attack-duration 30 \
    --interval 0.01 \
    --seed 42
```

The number of generated fuzzing frames is calculated from:

```text
attack_duration / interval
```

For example:

```text
30 seconds / 0.01 seconds = 3000 frames
```

Supported fuzzing experiment parameters include:

```text
--capture-id
--attack-run-id
--interface
--duration
--attack-start
--attack-duration
--interval
--id-min
--id-max
--payload-length
--seed
```

---

## Spoofing experiment

Example:

```bash
can-scrutiny experiment spoofing \
    --capture-id spoofing_001 \
    --attack-run-id spoofing_run_001 \
    --duration 60 \
    --attack-start 15 \
    --attack-duration 30 \
    --arbitration-id 0x244 \
    --data FFFFFFFFFFFFFFFF \
    --interval 0.1
```

The spoofing generator repeatedly transmits the selected CAN frame during the configured attack period.

Ground Truth contains only frames successfully injected by the attack generator.

---

## Replay experiment

Replay experiments use an existing raw CAN capture as the attack source.

Example:

```bash
can-scrutiny experiment replay \
    --capture-id replay_001 \
    --attack-run-id replay_run_001 \
    --source-file data/raw/normal_001.csv \
    --duration 70 \
    --attack-start 5 \
    --speed 1.0
```

The replay source duration is estimated from its `relative_time` values.

The configured replay speed modifies the expected replay duration:

```text
speed = 1.0
→ original timing

speed = 2.0
→ approximately twice as fast

speed = 0.5
→ approximately twice as long
```

The ExperimentRunner verifies that the replay attack can fit completely inside the configured experiment duration.

Replay integration with the complete automated experiment pipeline is still undergoing final real-traffic validation.

---

## CLI structure

The experiment functionality is available through:

```text
can-scrutiny experiment
├── normal
├── fuzzing
├── replay
└── spoofing
```

General help:

```bash
can-scrutiny experiment --help
```

Scenario-specific help:

```bash
can-scrutiny experiment normal --help

can-scrutiny experiment fuzzing --help

can-scrutiny experiment replay --help

can-scrutiny experiment spoofing --help
```

---

## Timestamp handling

During the first real ICSim pilot measurement, SocketCAN timestamps were observed to occasionally move backwards by approximately one microsecond.

Example:

```text
1793108064.342326
1793108064.342325
```

The original timestamp is retained because it is required for:

- traceability;
- Ground Truth matching;
- preserving the timestamp received from SocketCAN.

However, timing-based machine-learning features require a monotonic time source.

The collector therefore uses:

```python
time.monotonic()
```

to calculate:

```text
relative_time
```

The architecture is consequently:

```text
SocketCAN message.timestamp
        |
        +--> raw timestamp
        |
        +--> Ground Truth matching


time.monotonic()
        |
        +--> relative_time
                 |
                 +--> FeatureExtractor
                         |
                         +--> inter_arrival_time
                         |
                         +--> id_inter_arrival_time
```

The FeatureProcessor uses `relative_time` when calculating timing features while preserving the original timestamp as metadata.

This prevents small SocketCAN timestamp regressions from producing invalid or negative timing features.

---

## Output protection

Experiment output files are not overwritten automatically.

Before starting a measurement, the ExperimentRunner verifies that the expected files do not already exist.

This includes:

```text
raw capture
processed feature file
Ground Truth file
labeled dataset
```

If a conflicting output exists, the experiment terminates before collection begins.

This protects previously recorded measurement data.

---

## Error handling

The ExperimentRunner stops processing when an individual stage fails.

For example:

```text
collector failure
attack failure
feature extraction failure
Ground Truth file missing
dataset generation failure
```

causes the complete experiment to report an error instead of silently continuing with incomplete data.

The collector is stopped using `SIGINT` to allow normal cleanup.

If it does not stop within the configured timeout, progressively stronger termination methods are used.

---

## Automated testing

Experiment automation is covered by:

```text
tests/test_experiment_runner.py
tests/test_cli.py
```

The tests cover:

- normal experiment orchestration;
- fuzzing experiment orchestration;
- spoofing experiment orchestration;
- replay experiment orchestration;
- attack command construction;
- Ground Truth propagation;
- replay duration calculation;
- replay speed validation;
- experiment timing validation;
- output overwrite protection;
- collector early termination;
- collector shutdown;
- command failure propagation;
- CLI parsing;
- CLI default values;
- CLI custom parameters;
- user-friendly error handling.

Additional regression tests cover the monotonic `relative_time` implementation and timing-feature extraction.

The complete CAN Scrutiny automated test suite currently contains:

```text
227 passed
```

---

## Real integration testing

The Experiment Automation component has been tested with ICSim and `vcan0`.

### Normal pilot

The automated normal experiment produced:

```text
9709 frames
9709 normal labels
0 attack_run_id values
```

This validated:

```text
ICSim
→ CANCollector
→ raw capture
→ FeatureProcessor
→ DatasetBuilder
→ labeled normal dataset
```

### Fuzzing pilot

A real fuzzing experiment produced:

```text
Dataset frames: 15851

normal:  15551
fuzzing:   300

Ground Truth frames:       300
attack-run labeled frames: 300
```

Therefore:

```text
fuzzing labels
=
Ground Truth frames
=
attack_run_id labeled frames
```

### Spoofing pilot

The spoofing experiment was successfully executed using real ICSim background traffic.

The generated dataset contained normal background frames and Ground Truth-matched spoofing frames, validating the complete spoofing experiment pipeline.

### Replay pilot

Replay experiment validation is the remaining real-traffic pilot before full training dataset generation begins.

---

## Current status

Experiment Automation version 1 is implemented.

Completed:

```text
ExperimentRunner             implemented
normal automation            implemented
fuzzing automation           implemented
replay automation            implemented
spoofing automation          implemented
experiment CLI               implemented
output protection            implemented
error handling               implemented
timestamp regression fix     implemented
automated tests              implemented
normal real pilot            validated
fuzzing real pilot           validated
spoofing real pilot          validated
```

Remaining immediate validation:

```text
replay real pilot
```

After successful replay validation, the experiment system can be used to generate the full machine-learning training dataset.