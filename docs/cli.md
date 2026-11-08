# CAN Scrutiny Command-Line Interface

CAN Scrutiny provides a unified command-line interface through:

```bash
can-scrutiny
```

The CLI covers the complete project workflow:

- virtual CAN interface setup;
- CAN traffic collection;
- controlled attack generation;
- feature extraction;
- dataset generation;
- experiment automation;
- training-data generation;
- machine-learning training;
- machine-learning evaluation;
- live intrusion detection.

For users who only want to try the pretrained live IDS, start with the project:

```text
README.md
```

---

# General Help

Display the available top-level commands:

```bash
can-scrutiny --help
```

Command-specific help is available with:

```bash
can-scrutiny <command> --help
```

For example:

```bash
can-scrutiny detect --help
```

---

# setup-vcan

Creates and activates a virtual CAN interface.

Basic usage:

```bash
can-scrutiny setup-vcan
```

Default interface:

```text
vcan0
```

Use another interface name:

```bash
can-scrutiny setup-vcan \
    --interface vcan1
```

## Options

```text
--interface
```

Virtual CAN interface to configure.

Default:

```text
vcan0
```

---

# collect

Collect CAN traffic from a SocketCAN interface and store it as a raw CSV capture.

Example:

```bash
can-scrutiny collect \
    --interface vcan0 \
    --capture-id normal_demo_001 \
    --scenario normal
```

## Required options

### `--capture-id`

Unique identifier of the measurement session.

Example:

```text
normal_demo_001
```

### `--scenario`

Measurement scenario.

Supported values:

```text
normal
fuzzing
replay
spoofing
```

---

## Optional options

### `--interface`

SocketCAN interface.

Default:

```text
vcan0
```

### `--output-directory`

Directory for raw capture files.

Default:

```text
data/raw
```

---

# attack

Generate controlled CAN attack traffic.

Available attack types:

```text
fuzzing
replay
spoofing
```

Usage:

```bash
can-scrutiny attack <attack-type> ...
```

Detailed implementation information is available in:

```text
docs/attack-generator.md
```

---

# attack fuzzing

Generate random CAN payloads within a selected CAN identifier range.

Example:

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

## Required options

### `--capture-id`

Identifier of the CAN capture associated with the attack.

### `--attack-run-id`

Unique identifier of the attack execution.

---

## Optional options

### `--interface`

Default:

```text
vcan0
```

### `--frame-count`

Number of fuzzing frames.

Default:

```text
100
```

### `--interval`

Delay between generated frames in seconds.

Default:

```text
0.01
```

### `--id-min`

Minimum CAN identifier.

Default:

```text
0x000
```

Decimal and hexadecimal values are accepted.

### `--id-max`

Maximum CAN identifier.

Default:

```text
0x7FF
```

### `--payload-length`

Payload length in bytes.

Default:

```text
8
```

### `--seed`

Optional random seed for reproducible fuzzing traffic.

---

# attack replay

Replay CAN frames from a previously recorded CAN Scrutiny raw capture.

Example:

```bash
can-scrutiny attack replay \
    --interface vcan0 \
    --capture-id demo_replay \
    --attack-run-id demo_replay_run \
    --source-file data/raw/replay_source_001.csv \
    --speed 1.0
```

## Required options

### `--capture-id`

Identifier of the associated CAN capture.

### `--attack-run-id`

Unique identifier of the replay attack.

### `--source-file`

Path to the previously recorded raw CAN CSV file.

---

## Optional options

### `--interface`

Default:

```text
vcan0
```

### `--speed`

Replay speed multiplier.

Default:

```text
1.0
```

---

# attack spoofing

Inject crafted CAN frames using a selected arbitration identifier and payload.

Example:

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

## Required options

### `--capture-id`

Identifier of the associated CAN capture.

### `--attack-run-id`

Unique attack execution identifier.

### `--arbitration-id`

CAN arbitration identifier.

Both decimal and hexadecimal formats are accepted.

### `--data`

CAN payload encoded as hexadecimal bytes.

Example:

```text
1122334455667788
```

---

## Optional options

### `--interface`

Default:

```text
vcan0
```

### `--frame-count`

Default:

```text
100
```

### `--interval`

Delay between spoofed frames.

Default:

```text
0.01
```

### `--extended-id`

Use a 29-bit extended CAN identifier.

---

# features

Process a raw CAN capture and extract production machine-learning features.

Example:

```bash
can-scrutiny features \
    --source-file data/raw/normal_001.csv
```

## Required options

### `--source-file`

Raw CANCollector CSV file.

---

## Optional options

### `--output-directory`

Default:

```text
data/processed
```

### `--output-file`

Explicit output file path.

If omitted, the processor generates the output path automatically.

Detailed feature definitions:

```text
docs/feature-extraction.md
```

---

# dataset

Build a labeled machine-learning dataset from a processed feature file and optional attack ground truth.

Example:

```bash
can-scrutiny dataset \
    --processed-file data/processed/fuzzing_001.csv \
    --ground-truth data/ground_truth/fuzzing_run_001.csv
```

Normal captures may be built without a ground-truth file.

---

## Required options

### `--processed-file`

Processed feature CSV.

---

## Optional options

### `--ground-truth`

Path to a ground-truth CSV.

This option may be specified multiple times.

Example:

```bash
can-scrutiny dataset \
    --processed-file data/processed/example.csv \
    --ground-truth data/ground_truth/run_001.csv \
    --ground-truth data/ground_truth/run_002.csv
```

### `--output-directory`

Default:

```text
data/datasets
```

### `--output-file`

Explicit output file path.

### `--timestamp-tolerance`

Maximum timestamp difference used for ground-truth matching.

Default:

```text
0.005
```

seconds.

Detailed documentation:

```text
docs/dataset-generation.md
```

---

# experiment

Run automated controlled CAN experiments.

Available experiment types:

```text
normal
fuzzing
replay
spoofing
```

Usage:

```bash
can-scrutiny experiment <type> ...
```

The experiment workflow can automate:

```text
CAN collection
→ attack execution
→ feature extraction
→ ground-truth matching
→ dataset generation
```

Detailed documentation:

```text
docs/experiment-automation.md
```

---

# experiment normal

Example:

```bash
can-scrutiny experiment normal \
    --capture-id normal_001 \
    --duration 60
```

Common options include:

```text
--capture-id
--interface
--duration
--raw-directory
--processed-directory
--ground-truth-directory
--dataset-directory
--timestamp-tolerance
```

---

# experiment fuzzing

Example:

```bash
can-scrutiny experiment fuzzing \
    --capture-id fuzzing_001 \
    --attack-run-id fuzzing_run_001 \
    --duration 60 \
    --attack-start 15 \
    --attack-duration 30
```

Additional options:

```text
--attack-run-id
--attack-start
--attack-duration
--interval
--id-min
--id-max
--payload-length
--seed
```

---

# experiment replay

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

Additional options:

```text
--attack-run-id
--attack-start
--source-file
--speed
```

---

# experiment spoofing

Example:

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

Additional options:

```text
--attack-run-id
--attack-start
--attack-duration
--interval
--arbitration-id
--data
```

---

# training-data

Run larger training-data collection workflows using a YAML configuration.

Example:

```bash
can-scrutiny training-data \
    --config config/training-data-v2.yaml
```

The default operation is:

```text
collect
```

---

## Validate a training-data configuration

```bash
can-scrutiny training-data \
    --config config/training-data-v2.yaml \
    validate
```

Validation checks the configured capture plan before data collection.

---

## Non-interactive mode

```bash
can-scrutiny training-data \
    --config config/training-data-v2.yaml \
    --non-interactive
```

---

## Resume an interrupted collection

```bash
can-scrutiny training-data \
    --config config/training-data-v2.yaml \
    --resume
```

---

# ml

Machine-learning operations are grouped under:

```bash
can-scrutiny ml
```

Available commands:

```text
train
evaluate
train-hybrid
evaluate-hybrid
```

The Quick Start workflow in the project README does not require these commands because it uses the pretrained production model.

Detailed ML documentation:

```text
docs/ml-training.md
```

---

# ml train

Train one of the legacy supported machine-learning models.

Example:

```bash
can-scrutiny ml train \
    --model random-forest
```

## Required options

### `--model`

Model type.

Supported values are defined by:

```text
SUPPORTED_MODELS
```

---

## Optional options

### `--manifest-file`

Default:

```text
results/ml/split_manifest.json
```

### `--models-directory`

Default:

```text
models
```

### `--results-directory`

Default:

```text
results/ml
```

---

# ml evaluate

Evaluate a previously trained legacy ML model.

Example:

```bash
can-scrutiny ml evaluate \
    --model random-forest \
    --partition validation
```

## Required options

```text
--model
--partition
```

Supported partitions are defined by:

```text
SUPPORTED_PARTITIONS
```

---

# ml train-hybrid

Train the production two-stage hybrid Random Forest architecture.

Example:

```bash
can-scrutiny ml train-hybrid
```

Default configuration:

```text
Manifest:
    results/ml/split_manifest_v2.json

Dataset directory:
    data/datasets_v2

Output directory:
    models/production/hybrid-random-forest-v2
```

---

## Options

### `--manifest`

Dataset split manifest.

### `--dataset-directory`

Directory containing labeled datasets.

### `--output-directory`

Directory for generated model files.

### `--overwrite`

Allow existing hybrid model files to be replaced.

Example:

```bash
can-scrutiny ml train-hybrid \
    --overwrite
```

The production model should normally be treated as frozen after final evaluation.

---

# ml evaluate-hybrid

Evaluate the hybrid production architecture on a selected dataset partition.

Example:

```bash
can-scrutiny ml evaluate-hybrid \
    --partition validation
```

## Required options

### `--partition`

Supported values are defined by:

```text
SUPPORTED_HYBRID_PARTITIONS
```

---

## Optional options

### `--manifest`

Default:

```text
results/ml/split_manifest_v2.json
```

### `--dataset-directory`

Default:

```text
data/datasets_v2
```

### `--models-directory`

Default:

```text
models/production/hybrid-random-forest-v2
```

### `--results-directory`

Default:

```text
results/ml
```

### `--attack-threshold`

Stage 1 attack probability threshold.

Default:

```text
0.50
```

---

# detect

Run the live CAN intrusion detection system.

This is the main command used by end users of the pretrained CAN Scrutiny system.

Basic usage:

```bash
can-scrutiny detect
```

Default configuration:

```text
Interface:
    vcan0

Models directory:
    models/production/hybrid-random-forest-v2

Stage 1 attack threshold:
    0.50

Receive timeout:
    1.0 seconds

Batch size:
    256 frames

Statistics window:
    10 seconds

Fuzzing alert threshold:
    50 predictions

Spoofing alert threshold:
    50 predictions

Replay alert threshold:
    10%
```

Detailed architecture and live validation:

```text
docs/live-detection.md
```

---

## `--interface`

SocketCAN interface to monitor.

Default:

```text
vcan0
```

Example:

```bash
can-scrutiny detect \
    --interface can0
```

---

## `--models-directory`

Directory containing the frozen hybrid production models.

Default:

```text
models/production/hybrid-random-forest-v2
```

Expected files:

```text
stage1-attack-detector.joblib
stage2-attack-classifier.joblib
```

Example:

```bash
can-scrutiny detect \
    --models-directory models/production/hybrid-random-forest-v2
```

---

## `--attack-threshold`

Stage 1 attack probability threshold.

Default:

```text
0.50
```

This threshold belongs to the machine-learning classifier.

It is different from the event-level alert thresholds.

Example:

```bash
can-scrutiny detect \
    --attack-threshold 0.50
```

---

# Live Processing Options

## `--receive-timeout`

SocketCAN receive timeout.

Default:

```text
1.0
```

seconds.

---

## `--batch-size`

Maximum number of CAN frames processed in one machine-learning inference batch.

Default:

```text
256
```

Example:

```bash
can-scrutiny detect \
    --batch-size 512
```

Feature extraction remains sequential because historical features are stateful.

The Random Forest prediction step is vectorized.

---

## `--window-duration`

Duration of one live aggregation window.

Default:

```text
10.0
```

seconds.

Example:

```bash
can-scrutiny detect \
    --window-duration 10
```

Only completed windows are evaluated for event-level alerts.

A partial final window printed during shutdown is not evaluated for an alert.

---

# Live Alert Options

## `--fuzzing-alert-count`

Minimum number of fuzzing predictions in one completed window required to generate:

```text
[ALERT] FUZZING ATTACK
```

Default:

```text
50
```

Example:

```bash
can-scrutiny detect \
    --fuzzing-alert-count 50
```

---

## `--spoofing-alert-count`

Minimum number of spoofing predictions in one completed window required for:

```text
[ALERT] SPOOFING ATTACK
```

Default:

```text
50
```

---

## `--replay-alert-rate`

Minimum replay prediction ratio required for a replay event.

The rate is calculated as:

```text
replay_count / frame_count
```

Default:

```text
0.10
```

which corresponds to:

```text
10%
```

Example:

```bash
can-scrutiny detect \
    --replay-alert-rate 0.10
```

---

# Live Output Options

## `--show-frame-predictions`

Print individual frames classified as attacks.

Example:

```bash
can-scrutiny detect \
    --show-frame-predictions
```

Without this option, frame-level predictions are hidden to avoid excessive terminal output.

---

## `--show-normal`

Print normal frame predictions as well.

Example:

```bash
can-scrutiny detect \
    --show-normal
```

This may generate thousands of terminal lines per second and should therefore mainly be used for debugging.

---

## `--max-messages`

Stop automatically after processing a selected number of CAN frames.

Example:

```bash
can-scrutiny detect \
    --max-messages 10000
```

By default there is no frame limit.

---

# Example Live Output

Normal traffic:

```text
[LIVE WINDOW] duration=10.00s frames=19680 normal=19325 attack=355 attack_rate=1.80%
  fuzzing=0 replay=355 spoofing=0 mean_score=0.047 max_score=0.992
```

No event-level alert is generated if the configured attack-specific thresholds are not reached.

---

## Fuzzing Alert

```text
[LIVE WINDOW] duration=10.00s frames=20035 normal=19303 attack=732 attack_rate=3.65%
  fuzzing=366 replay=366 spoofing=0 mean_score=0.067 max_score=1.000

[ALERT] FUZZING ATTACK
  evidence=366 frames rate=1.83%
```

---

## Spoofing Alert

```text
[ALERT] SPOOFING ATTACK
  evidence=282 frames rate=1.41%
```

---

## Replay Alert

```text
[LIVE WINDOW] duration=10.00s frames=30634 normal=17209 attack=13425 attack_rate=43.82%
  fuzzing=0 replay=13425 spoofing=0

[ALERT] REPLAY ATTACK
  evidence=13425 frames rate=43.82%
```

---

# Typical End-User Workflow

A user who wants to try the pretrained system only needs the following main commands:

```bash
can-scrutiny setup-vcan
```

Start ICSim and its controls.

Then:

```bash
can-scrutiny detect
```

Optionally generate a controlled attack:

```bash
can-scrutiny attack fuzzing ...
```

or:

```bash
can-scrutiny attack spoofing ...
```

or:

```bash
can-scrutiny attack replay ...
```

Model training is not required for this workflow.

See:

```text
README.md
```

for the complete Quick Start tutorial.

---

# Command Summary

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

---

# Related Documentation

Quick Start and pretrained live IDS tutorial:

```text
README.md
```

System architecture:

```text
docs/architecture.md
```

Live intrusion detection:

```text
docs/live-detection.md
```

Attack generation:

```text
docs/attack-generator.md
```

Feature extraction:

```text
docs/feature-extraction.md
```

Dataset generation:

```text
docs/dataset-generation.md
```

Experiment automation:

```text
docs/experiment-automation.md
```

Machine-learning training and evaluation:

```text
docs/ml-training.md
```
