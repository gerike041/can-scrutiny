# CAN Scrutiny Command-Line Interface

## Purpose

The CAN Scrutiny command-line interface provides a unified way to access the main functions of the project.

The CLI currently supports:

- virtual CAN interface setup;
- CAN traffic collection;
- CAN fuzzing attack generation;
- CAN replay attack generation.

The command-line entry point is:

```bash
can-scrutiny
```

General help is available with:

```bash
can-scrutiny --help
```

## Command Structure

```text
can-scrutiny
├── setup-vcan
├── collect
└── attack
    ├── fuzzing
    └── replay
```

---

# `setup-vcan`

## Purpose

The `setup-vcan` command prepares a Linux virtual CAN interface for the CAN Scrutiny test environment.

Basic usage:

```bash
can-scrutiny setup-vcan
```

The default interface is:

```text
vcan0
```

A different virtual CAN interface can be specified:

```bash
can-scrutiny setup-vcan --interface vcan1
```

## Behaviour

The command:

1. checks whether the requested virtual CAN interface exists;
2. loads the Linux `vcan` kernel module when required;
3. creates the interface when required;
4. activates the interface when required;
5. verifies that the interface exists and is administratively UP.

If the interface already exists and is active, no configuration changes are performed.

Example:

```text
Virtual CAN interface 'vcan0' is ready.
```

System-level interface configuration may require `sudo` privileges.

---

# `collect`

## Purpose

The `collect` command starts the CANCollector and records CAN traffic from a SocketCAN interface.

Basic usage:

```bash
can-scrutiny collect \
    --capture-id normal_001 \
    --scenario normal
```

## Arguments

### `--interface`

SocketCAN interface used for traffic collection.

Default:

```text
vcan0
```

Example:

```bash
--interface vcan1
```

### `--capture-id`

Required unique identifier for the measurement.

Example:

```bash
--capture-id normal_001
```

The capture is stored using this identifier.

### `--scenario`

Required description of the measurement scenario.

Supported values:

```text
normal
fuzzing
replay
spoofing
```

Example:

```bash
--scenario fuzzing
```

The scenario describes the context of the complete measurement and must not be interpreted as a frame-level attack label.

### `--output-directory`

Directory used for raw CAN captures.

Default:

```text
data/raw
```

## Output

A measurement is stored as:

```text
data/raw/<capture_id>.csv
```

Example:

```text
data/raw/normal_001.csv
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

## Example

```bash
can-scrutiny collect \
    --interface vcan0 \
    --capture-id fuzzing_test_001 \
    --scenario fuzzing
```

The collection continues until it is stopped, for example with:

```text
Ctrl+C
```

---

# `attack`

## Purpose

The `attack` command provides controlled CAN attack generation for experimental measurements.

Available attack types currently are:

```text
fuzzing
replay
```

Attack help:

```bash
can-scrutiny attack --help
```

All attack implementations use the common AttackGenerator infrastructure.

Successfully injected frames are automatically recorded as ground-truth data in:

```text
data/ground_truth/
```

---

# `attack fuzzing`

## Purpose

The `fuzzing` attack generates random standard CAN frames and injects them into the configured CAN interface.

Basic usage:

```bash
can-scrutiny attack fuzzing \
    --capture-id fuzzing_001 \
    --attack-run-id fuzz_001
```

## Arguments

### `--interface`

CAN interface used for injection.

Default:

```text
vcan0
```

### `--capture-id`

Required identifier of the CANCollector measurement associated with the attack.

Example:

```bash
--capture-id fuzzing_001
```

The same `capture_id` should be used by the CANCollector when the attack is recorded.

### `--attack-run-id`

Required unique identifier of the attack execution.

Example:

```bash
--attack-run-id fuzz_001
```

The identifier is also used for the ground-truth filename.

Example:

```text
data/ground_truth/fuzz_001.csv
```

### `--frame-count`

Number of fuzzing frames to generate.

Default:

```text
100
```

Example:

```bash
--frame-count 500
```

### `--interval`

Delay between generated CAN frames in seconds.

Default:

```text
0.01
```

Example:

```bash
--interval 0.1
```

### `--id-min`

Minimum generated CAN arbitration ID.

Default:

```text
0x000
```

Decimal and hexadecimal values are accepted.

Example:

```bash
--id-min 0x100
```

### `--id-max`

Maximum generated CAN arbitration ID.

Default:

```text
0x7FF
```

Example:

```bash
--id-max 0x500
```

The current implementation generates standard 11-bit CAN identifiers.

### `--payload-length`

Generated CAN payload length in bytes.

Default:

```text
8
```

Supported range for the current classical CAN implementation:

```text
0–8
```

### `--seed`

Optional random seed.

Example:

```bash
--seed 42
```

Using the same attack configuration and the same seed produces the same generated CAN frame sequence.

This supports reproducible experiments.

## Example

```bash
can-scrutiny attack fuzzing \
    --capture-id fuzzing_test_001 \
    --attack-run-id fuzz_001 \
    --frame-count 100 \
    --interval 0.01 \
    --seed 42
```

---

# `attack replay`

## Purpose

The `replay` attack reads CAN frames from a previously recorded CANCollector CSV file and injects them again into the CAN bus.

The original frame order and relative timing are preserved.

Basic usage:

```bash
can-scrutiny attack replay \
    --capture-id replay_test_001 \
    --attack-run-id replay_001 \
    --source-file data/raw/normal_001.csv
```

## Arguments

### `--interface`

CAN interface used for replay.

Default:

```text
vcan0
```

### `--capture-id`

Required identifier of the new measurement containing the replay attack.

Example:

```bash
--capture-id replay_test_001
```

### `--attack-run-id`

Required unique identifier of the replay execution.

Example:

```bash
--attack-run-id replay_001
```

Ground-truth data is stored using this identifier:

```text
data/ground_truth/replay_001.csv
```

### `--source-file`

Required path to the previously recorded CANCollector CSV file.

Example:

```bash
--source-file data/raw/manual_test_002.csv
```

The replay implementation reads:

```text
relative_time
arbitration_id
is_extended_id
dlc
data
```

from the source capture.

### `--speed`

Replay speed multiplier.

Default:

```text
1.0
```

Examples:

```text
1.0 = original timing
2.0 = twice as fast
0.5 = half speed
```

Example:

```bash
--speed 2.0
```

The value must be greater than zero.

## Example

Replay with the original timing:

```bash
can-scrutiny attack replay \
    --capture-id replay_test_001 \
    --attack-run-id replay_001 \
    --source-file data/raw/manual_test_002.csv
```

Replay at twice the original speed:

```bash
can-scrutiny attack replay \
    --capture-id replay_test_002 \
    --attack-run-id replay_002 \
    --source-file data/raw/manual_test_002.csv \
    --speed 2.0
```

---

# Ground-Truth Data

Attack commands automatically generate ground-truth CSV files.

Location:

```text
data/ground_truth/
```

Ground-truth records currently contain:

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

The ground-truth data identifies CAN frames that were successfully injected by CAN Scrutiny.

This is intentionally separate from CANCollector raw data.

Example:

```text
data/raw/replay_test_001.csv
```

contains everything observed by the Collector during the measurement, while:

```text
data/ground_truth/replay_001.csv
```

contains only frames injected by the ReplayAttack.

Therefore:

```text
scenario != frame-level attack label
```

Frame-level labels will later be constructed by the dataset-generation component.

---

# Recommended Experimental Workflow

A typical attack measurement uses two terminals.

## Terminal 1 — CANCollector

Example:

```bash
can-scrutiny collect \
    --capture-id fuzzing_test_001 \
    --scenario fuzzing
```

## Terminal 2 — AttackGenerator

Example:

```bash
can-scrutiny attack fuzzing \
    --capture-id fuzzing_test_001 \
    --attack-run-id fuzz_001 \
    --seed 42
```

Both commands should use the same:

```text
capture_id
```

After the attack finishes, stop the Collector with:

```text
Ctrl+C
```

The resulting data is separated into:

```text
data/raw/
└── complete observed CAN traffic

data/ground_truth/
└── known attack-generated CAN frames
```

---

# Error Handling

The CLI converts common runtime errors into user-readable messages.

Example:

```text
ERROR: CAN interface 'vcan0' does not exist.
```

When using a virtual CAN interface, it can normally be prepared with:

```bash
can-scrutiny setup-vcan
```

Existing raw captures and ground-truth files are not automatically overwritten.

A new `capture_id` or `attack_run_id` must be used for a new independent experiment.

---

# Testing

The CLI and its underlying components are tested using `pytest`.

Run the complete automated test suite:

```bash
pytest -v
```

The tests currently cover:

- CLI parsing;
- CLI default arguments;
- invalid argument handling;
- CANCollector invocation;
- virtual CAN setup;
- fuzzing attack configuration;
- fuzzing attack execution;
- replay attack configuration;
- replay attack execution;
- user-friendly error handling.

The attack implementations also have separate unit tests for their attack-specific behaviour.

Manual integration tests are performed using:

```text
SocketCAN
vcan0
CANCollector
AttackGenerator
```

without requiring physical CAN hardware.

---

# Current CLI Status

Implemented:

```text
can-scrutiny setup-vcan       ✓
can-scrutiny collect          ✓
can-scrutiny attack fuzzing   ✓
can-scrutiny attack replay    ✓
```

Planned:

```text
can-scrutiny attack spoofing
```