# Experiment Automation

CAN Scrutiny contains an experiment automation layer for generating repeatable CAN research datasets.

The experiment subsystem coordinates multiple lower-level components into one controlled workflow.

Implementation:

```text
src/can_scrutiny/experiments/
```

The main goal is to automate the sequence:

```text
CAN traffic collection
        │
        ▼
controlled attack execution
        │
        ▼
raw capture
        │
        ▼
feature extraction
        │
        ▼
ground-truth matching
        │
        ▼
labeled dataset
```

This reduces manual work and makes repeated data-generation experiments more consistent.

---

# Main Component

The central orchestration component is:

```text
ExperimentRunner
```

Implementation:

```text
src/can_scrutiny/experiments/runner.py
```

`ExperimentRunner` coordinates:

- CAN traffic collection;
- attack timing;
- attack execution;
- raw capture generation;
- feature processing;
- ground-truth handling;
- labeled dataset generation.

---

# Supported Experiment Types

The experiment subsystem supports four main scenarios:

```text
normal
fuzzing
replay
spoofing
```

CLI usage:

```bash
can-scrutiny experiment <scenario> ...
```

---

# Normal Experiment

A normal experiment records CAN traffic without intentionally injecting an attack.

Example:

```bash
can-scrutiny experiment normal \
    --capture-id normal_001 \
    --duration 60
```

The high-level flow is:

```text
start CAN collection
        │
        ▼
collect normal traffic
        │
        ▼
stop collection
        │
        ▼
feature extraction
        │
        ▼
dataset generation
        │
        ▼
all frames labeled normal
```

Because no controlled attack is executed, no attack ground-truth file is required.

---

# Fuzzing Experiment

A fuzzing experiment combines background CAN traffic with controlled fuzzing traffic.

Example:

```bash
can-scrutiny experiment fuzzing \
    --capture-id fuzzing_001 \
    --attack-run-id fuzzing_run_001 \
    --duration 60 \
    --attack-start 15 \
    --attack-duration 30 \
    --interval 0.01
```

Conceptually:

```text
experiment start
      │
      ▼
CAN collection starts
      │
      ▼
normal background traffic
      │
      ▼
attack_start reached
      │
      ▼
FuzzingAttack
      │
      ├── inject frames
      └── record ground truth
      │
      ▼
attack_duration ends
      │
      ▼
normal background traffic
      │
      ▼
experiment ends
```

The final capture therefore contains:

```text
normal traffic
+
fuzzing traffic
```

The dataset builder later assigns labels at frame level using the generated ground truth.

---

# Replay Experiment

A replay experiment retransmits frames from a previously recorded CAN Scrutiny raw capture.

Example:

```bash
can-scrutiny experiment replay \
    --capture-id replay_001 \
    --attack-run-id replay_run_001 \
    --source-file data/raw/replay_source_001.csv \
    --duration 60 \
    --attack-start 15 \
    --speed 1.0
```

The replay source is a separate previously recorded capture.

Conceptually:

```text
Replay source capture
        │
        ▼
ReplayAttack
        │
        ▼
retransmitted CAN frames
        │
        ▼
active experiment CAN network
```

Normal background traffic continues while replay traffic is injected.

---

# Spoofing Experiment

A spoofing experiment injects crafted CAN frames using a selected arbitration identifier and payload.

Example:

```bash
can-scrutiny experiment spoofing \
    --capture-id spoofing_001 \
    --attack-run-id spoofing_run_001 \
    --arbitration-id 0x244 \
    --data 1122334455667788 \
    --duration 60 \
    --attack-start 15 \
    --attack-duration 30 \
    --interval 0.1
```

The experiment contains:

```text
normal traffic
+
crafted spoofing frames
```

The attack frames are recorded separately in ground truth.

---

# Common Experiment Parameters

The main experiment commands share a common set of parameters.

---

## `--capture-id`

Required.

Unique identifier of the recorded experiment capture.

Example:

```text
fuzzing_001
```

This identifier is later retained through the feature and dataset pipelines.

---

## `--interface`

SocketCAN interface used during the experiment.

Default:

```text
vcan0
```

Example:

```bash
can-scrutiny experiment normal \
    --capture-id normal_001 \
    --interface vcan0
```

---

## `--duration`

Total experiment duration in seconds.

Default:

```text
60.0
```

---

## `--raw-directory`

Directory for raw CAN captures.

Default:

```text
data/raw
```

---

## `--processed-directory`

Directory for processed feature files.

Default:

```text
data/processed
```

---

## `--ground-truth-directory`

Directory for generated attack ground truth.

Default:

```text
data/ground_truth
```

---

## `--dataset-directory`

Directory for generated labeled datasets.

Default:

```text
data/datasets
```

---

## `--timestamp-tolerance`

Ground-truth matching tolerance.

Default:

```text
0.005 seconds
```

or:

```text
5 ms
```

---

# Attack Experiment Parameters

Attack scenarios also use:

```text
--attack-run-id
--attack-start
```

---

## `--attack-run-id`

Unique identifier of the controlled attack execution.

Example:

```text
spoofing_run_001
```

This value connects generated ground truth to the associated attack execution.

---

## `--attack-start`

Time after experiment start when the attack begins.

Default:

```text
15.0 seconds
```

For example:

```text
experiment duration: 60 s
attack start:        15 s
```

means the first 15 seconds contain only background traffic before the attack begins.

---

# Attack Duration

Fuzzing and spoofing experiments support:

```text
--attack-duration
```

Default:

```text
30 seconds
```

Example:

```text
0 s        15 s                45 s        60 s
│-----------│--------------------│-----------│
   normal        attack active       normal
```

This structure allows the same capture to contain:

```text
pre-attack normal traffic
attack period
post-attack normal traffic
```

which is useful for realistic mixed-traffic datasets.

---

# Experiment Pipeline

A typical attack experiment follows this sequence:

```text
1. Validate experiment configuration
2. Start CANCollector
3. Wait until attack_start
4. Execute attack generator
5. Continue collection
6. Stop CANCollector
7. Process raw capture
8. Load generated ground truth
9. Build labeled dataset
10. Return experiment result
```

Each stage has a separate responsibility.

---

# Acquisition Stage

The experiment runner uses:

```text
CANCollector
```

from:

```text
src/can_scrutiny/acquisition/
```

The collector records the complete traffic visible on the selected SocketCAN interface.

This includes both:

```text
normal background CAN traffic
+
injected attack traffic
```

The collector does not decide which frames are malicious.

It only records observed traffic.

---

# Attack Stage

Controlled malicious traffic is produced by:

```text
FuzzingAttack
ReplayAttack
SpoofingAttack
```

from:

```text
src/can_scrutiny/attacks/
```

The attack component is also responsible for producing the corresponding attack ground truth.

Detailed documentation:

```text
docs/attack-generator.md
```

---

# Feature Processing Stage

After CAN collection completes, the raw capture is processed by:

```text
FeatureProcessor
```

The processor applies the production feature extractor to every recorded frame.

Conceptually:

```text
raw capture
    │
    ▼
FeatureProcessor
    │
    ▼
processed feature file
```

The experiment automation therefore uses the same feature logic as the rest of the project.

Detailed documentation:

```text
docs/feature-extraction.md
```

---

# Dataset Generation Stage

The processed capture and any generated ground-truth files are passed to:

```text
DatasetBuilder
```

The dataset builder performs frame-level ground-truth matching.

The final dataset therefore contains:

```text
normal
fuzzing
replay
spoofing
```

labels at frame level.

The experiment scenario itself is not used as the authoritative ML label.

Detailed documentation:

```text
docs/dataset-generation.md
```

---

# Experiment Result

After a successful experiment, the runner returns references to the generated artifacts.

Typical outputs include:

```text
raw capture
ground-truth file(s)
processed feature file
labeled dataset
```

The CLI reports these paths.

Example:

```text
Experiment completed successfully.
Raw capture: data/raw/fuzzing_001.csv
Ground Truth: data/ground_truth/fuzzing_run_001.csv
Processed features: data/processed/fuzzing_001.csv
Dataset: data/datasets/fuzzing_001.csv
```

The exact filenames depend on the configured identifiers and directories.

---

# Standalone Attack vs Automated Experiment

These two workflows should not be confused.

## Standalone Attack

Example:

```bash
can-scrutiny attack fuzzing ...
```

This primarily performs:

```text
attack generation
+
ground-truth recording
```

It does not automatically perform the complete data-processing pipeline.

This mode is useful for:

- live IDS testing;
- demonstrations;
- manual experiments;
- debugging.

---

## Automated Experiment

Example:

```bash
can-scrutiny experiment fuzzing ...
```

This coordinates the complete workflow:

```text
collection
+
attack
+
feature processing
+
dataset generation
```

This mode is intended for reproducible research data generation.

---

# Experiment Automation vs Training-Data Workflow

CAN Scrutiny also contains a higher-level:

```text
training-data
```

workflow.

The relationship is:

```text
training-data configuration
          │
          ▼
TrainingDataRunner
          │
          ▼
multiple experiment executions
          │
          ▼
ExperimentRunner
```

`ExperimentRunner` handles one experiment at a time.

`TrainingDataRunner` coordinates many experiments according to a predefined plan.

---

# TrainingDataRunner

Implementation:

```text
src/can_scrutiny/experiments/training_data.py
```

The training-data workflow can automate the collection of a larger research corpus.

Example:

```bash
can-scrutiny training-data \
    --config config/training-data-v2.yaml
```

The configuration defines multiple captures and activity profiles.

---

# Training-Data Configuration

Training-data plans are loaded by:

```text
TrainingDataConfigLoader
```

Implementation:

```text
src/can_scrutiny/experiments/training_config.py
```

Example configuration files are stored under:

```text
config/
```

Current project configuration examples include:

```text
training-data.yaml
training-data-v2.yaml
training-data-smoke.yaml
training-data-smoke-full.yaml
training-data-final-test.yaml
```

These files represent different data-generation purposes and experiment sets.

---

# Training-Data Validation

A training-data plan can be validated before collection.

Example:

```bash
can-scrutiny training-data \
    --config config/training-data-v2.yaml \
    validate
```

Validation checks the configured plan and summarizes information such as:

```text
capture count
ML capture count
replay-source capture count
total frame count
attack frame count
```

This allows configuration problems to be detected before long-running data collection begins.

---

# Interactive Collection

By default, training-data collection may request operator confirmation before selected captures.

This allows the researcher to prepare the desired simulated driving or activity condition before collection starts.

The operator interaction is handled through activity profiles.

Implementation:

```text
src/can_scrutiny/experiments/activity_profiles.py
```

---

# Non-Interactive Collection

To disable operator prompts:

```bash
can-scrutiny training-data \
    --config config/training-data-v2.yaml \
    --non-interactive
```

This is useful for automated or unattended runs where no manual preparation is required.

---

# Resume Support

Interrupted training-data collection can be resumed.

Example:

```bash
can-scrutiny training-data \
    --config config/training-data-v2.yaml \
    --resume
```

Already completed captures can be skipped while incomplete work continues.

This is useful when generating large corpora consisting of many separate experiments.

---

# Replay Source Captures

Replay experiments require previously recorded CAN traffic.

For this reason the training-data workflow can distinguish between:

```text
ML captures
```

and:

```text
replay-source captures
```

Replay-source captures are used as attack inputs rather than directly as attack-labeled ML captures.

This separation prevents the role of source traffic and evaluated replay traffic from being confused.

---

# Directory Flow

A complete automated experiment may produce files across:

```text
data/raw/
data/processed/
data/ground_truth/
data/datasets/
```

Conceptually:

```text
data/raw/
    │
    ▼
data/processed/
    │
    ├────────────── data/ground_truth/
    │                      │
    └──────────────┬───────┘
                   ▼
             data/datasets/
```

Large generated datasets are intentionally not expected to be committed directly to normal Git history.

---

# Reproducibility

Experiment automation improves reproducibility by making important parameters explicit.

Examples include:

```text
capture identifier
attack-run identifier
CAN interface
experiment duration
attack start time
attack duration
CAN identifier range
payload
frame interval
replay source
replay speed
random seed
```

Configuration-driven training-data generation further reduces the need to manually recreate experiment parameters.

---

# Failure Handling

An automated experiment contains multiple dependent stages.

If one stage fails, later stages should not silently continue using invalid or missing outputs.

Examples include:

```text
CAN interface unavailable
collector failure
attack failure
invalid replay source
feature-processing failure
ground-truth mismatch
dataset-generation failure
```

The experiment should fail explicitly so that incomplete output is not mistaken for a valid research result.

---

# Relationship to Live Detection

Experiment automation is primarily an offline research workflow.

The live IDS uses:

```bash
can-scrutiny detect
```

and does not require an `ExperimentRunner`.

However, the same attack generators can be used during live validation.

For example:

```text
Terminal 1:
    can-scrutiny detect

Terminal 2:
    can-scrutiny attack spoofing ...
```

Detailed live IDS documentation:

```text
docs/live-detection.md
```

---

# Typical Research Workflow

A typical development workflow may look like:

```text
1. Configure experiment plan
2. Generate controlled captures
3. Validate collected data
4. Build labeled datasets
5. Create capture-level split manifest
6. Train model
7. Evaluate model
8. Freeze production model
9. Integrate production model into live IDS
10. Validate live detection separately
```

The experiment subsystem primarily supports steps:

```text
1–4
```

while the machine-learning subsystem handles later model-development stages.

---

# CLI Examples

## Normal

```bash
can-scrutiny experiment normal \
    --capture-id normal_001 \
    --duration 60
```

## Fuzzing

```bash
can-scrutiny experiment fuzzing \
    --capture-id fuzzing_001 \
    --attack-run-id fuzzing_run_001 \
    --duration 60 \
    --attack-start 15 \
    --attack-duration 30
```

## Replay

```bash
can-scrutiny experiment replay \
    --capture-id replay_001 \
    --attack-run-id replay_run_001 \
    --source-file data/raw/replay_source_001.csv \
    --duration 60 \
    --attack-start 15
```

## Spoofing

```bash
can-scrutiny experiment spoofing \
    --capture-id spoofing_001 \
    --attack-run-id spoofing_run_001 \
    --arbitration-id 0x244 \
    --data 1122334455667788 \
    --duration 60 \
    --attack-start 15 \
    --attack-duration 30
```

---

# Related Documentation

Quick Start:

```text
README.md
```

System architecture:

```text
docs/architecture.md
```

Attack generation:

```text
docs/attack-generator.md
```

CLI reference:

```text
docs/cli.md
```

Feature extraction:

```text
docs/feature-extraction.md
```

Dataset generation:

```text
docs/dataset-generation.md
```

Machine-learning workflow:

```text
docs/ml-training.md
```

Live IDS:

```text
docs/live-detection.md
```
