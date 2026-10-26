# CAN Scrutiny Command-Line Interface

## Purpose

The CAN Scrutiny command-line interface provides a unified way to access the main components of the project.

The current CLI supports:

- virtual CAN interface setup;
- CAN traffic collection;
- feature extraction;
- dataset generation;
- fuzzing attack generation;
- replay attack generation;
- spoofing attack generation.

The CLI entry point is:

```text
can-scrutiny
```

The current command structure is:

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


## General help

The available commands can be displayed with:

```bash
can-scrutiny --help
```

Help for an individual command can be displayed with:

```bash
can-scrutiny <command> --help
```

Examples:

```bash
can-scrutiny collect --help
```

```bash
can-scrutiny features --help
```

```bash
can-scrutiny dataset --help
```

```bash
can-scrutiny attack fuzzing --help
```


# Virtual CAN setup

## setup-vcan

The `setup-vcan` command prepares a Linux virtual CAN interface using SocketCAN.

Example:

```bash
can-scrutiny setup-vcan
```

The default interface is:

```text
vcan0
```

A different interface can be specified with:

```bash
can-scrutiny setup-vcan \
    --interface vcan1
```

The command performs the following operations:

1. checks whether the requested CAN interface already exists;
2. loads the Linux `vcan` kernel module if required;
3. creates the virtual CAN interface;
4. brings the interface up;
5. verifies that the interface is available.

This command is mainly intended for development and testing environments where physical CAN hardware is not available.


# CAN traffic collection

## collect

The `collect` command captures CAN frames from a SocketCAN interface and stores them in a CSV file.

Example:

```bash
can-scrutiny collect \
    --interface vcan0 \
    --capture-id normal_001 \
    --scenario normal
```

The default interface is:

```text
vcan0
```

The default output directory is:

```text
data/raw
```

A custom output directory can be specified with:

```bash
can-scrutiny collect \
    --capture-id normal_001 \
    --scenario normal \
    --output-directory data/raw
```

Each capture is identified by a unique:

```text
capture_id
```

The `capture_id` represents one complete measurement run.

Supported scenarios are:

```text
normal
fuzzing
replay
spoofing
```

The `scenario` describes the experimental context of the complete capture.

It must not be interpreted as a frame-level attack label.

For example:

```text
scenario = fuzzing
```

may still contain both normal background traffic and injected fuzzing frames.


## Collector output format

The collector writes:

```text
data/raw/<capture_id>.csv
```

The CSV schema is:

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

Example:

```text
data/raw/normal_001.csv
```

Raw CAN captures are treated as source data and should not be modified after collection.


# Feature extraction

## features

The `features` command converts a CANCollector CSV file into a processed feature CSV file.

Example:

```bash
can-scrutiny features \
    --source-file data/raw/manual_test_002.csv
```

The default output directory is:

```text
data/processed
```

Therefore the example above creates:

```text
data/processed/manual_test_002_features.csv
```


## Feature extraction options

The input file is specified with:

```text
--source-file
```

Example:

```bash
can-scrutiny features \
    --source-file data/raw/capture_001.csv
```

A custom output directory can be specified with:

```text
--output-directory
```

Example:

```bash
can-scrutiny features \
    --source-file data/raw/capture_001.csv \
    --output-directory results/features
```

A complete custom output path can be specified with:

```text
--output-file
```

Example:

```bash
can-scrutiny features \
    --source-file data/raw/capture_001.csv \
    --output-file data/processed/custom_features.csv
```


## Feature extraction process

The processing flow is:

```text
raw CAN CSV
    |
    v
FeatureProcessor
    |
    v
can.Message
    |
    v
FeatureExtractor
    |
    v
processed feature CSV
```

The `FeatureProcessor` handles CSV input and output.

The `FeatureExtractor` contains the actual feature calculation logic.

No separate feature calculation is implemented in the CLI.

This allows the same feature extraction logic to be reused later by the online detection component.


## Feature output

The processed file contains metadata and machine-learning features.

Metadata columns:

```text
timestamp
relative_time
channel
capture_id
scenario
```

Current machine-learning features:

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

Metadata such as `scenario` is retained for traceability but is not automatically used as a machine-learning input feature.

This separation helps prevent data leakage.


# Dataset generation

## dataset

The `dataset` command combines a processed feature CSV file with optional attack Ground Truth files and creates a frame-level labeled dataset.

Example without Ground Truth:

```bash
can-scrutiny dataset \
    --processed-file data/processed/normal_001_features.csv
```

Default output:

```text
data/datasets/normal_001_dataset.csv
```

When no Ground Truth files are provided, every frame receives:

```text
label = normal
```

and:

```text
attack_run_id = empty
```


## Dataset generation with Ground Truth

For an attack capture, a Ground Truth file can be provided with:

```bash
can-scrutiny dataset \
    --processed-file data/processed/fuzzing_test_001_features.csv \
    --ground-truth data/ground_truth/fuzz_001.csv
```

Frames matched to the Ground Truth receive the corresponding attack label.

For example:

```text
label = fuzzing
attack_run_id = fuzz_001
```

Frames without a Ground Truth match receive:

```text
label = normal
attack_run_id = empty
```


## Multiple Ground Truth files

The `--ground-truth` option can be specified multiple times.

Example:

```bash
can-scrutiny dataset \
    --processed-file data/processed/capture_007_features.csv \
    --ground-truth data/ground_truth/fuzz_007.csv \
    --ground-truth data/ground_truth/spoof_003.csv
```

This allows one capture to contain multiple attack runs or attack types.


## Dataset options

The processed feature file is specified with:

```text
--processed-file
```

Ground Truth files are specified with:

```text
--ground-truth
```

The option may be provided multiple times.

The default output directory is:

```text
data/datasets
```

A custom output directory can be selected with:

```text
--output-directory
```

Example:

```bash
can-scrutiny dataset \
    --processed-file data/processed/capture_001_features.csv \
    --output-directory results/datasets
```

A complete custom output file can be specified with:

```text
--output-file
```

Example:

```bash
can-scrutiny dataset \
    --processed-file data/processed/capture_001_features.csv \
    --output-file data/datasets/custom_dataset.csv
```


## Timestamp tolerance

The CANCollector and GroundTruthLogger record timestamps independently.

Therefore exact timestamp equality is not required during frame matching.

The default matching tolerance is:

```text
0.005 seconds
```

which corresponds to:

```text
5 milliseconds
```

The tolerance can be changed with:

```text
--timestamp-tolerance
```

Example:

```bash
can-scrutiny dataset \
    --processed-file data/processed/capture_001_features.csv \
    --ground-truth data/ground_truth/attack_001.csv \
    --timestamp-tolerance 0.010
```

This allows a maximum timestamp difference of 10 milliseconds.

The tolerance should only be increased after examining the actual timestamp differences between the CANCollector and Ground Truth data.


## Actual CLI help output

The Dataset Generation command help can be displayed with:

```bash
can-scrutiny dataset --help
```

Current output:

```text
usage: can-scrutiny dataset [-h] --processed-file PROCESSED_FILE
                            [--ground-truth GROUND_TRUTH]
                            [--output-directory OUTPUT_DIRECTORY]
                            [--output-file OUTPUT_FILE]
                            [--timestamp-tolerance TIMESTAMP_TOLERANCE]

options:
  -h, --help            show this help message and exit
  --processed-file PROCESSED_FILE
                        Path to the processed feature CSV file.
  --ground-truth GROUND_TRUTH
                        Path to a ground-truth CSV file. Can be specified
                        multiple times.
  --output-directory OUTPUT_DIRECTORY
                        Directory for generated datasets. Default:
                        data/datasets
  --output-file OUTPUT_FILE
                        Optional explicit dataset output file path.
  --timestamp-tolerance TIMESTAMP_TOLERANCE
                        Maximum timestamp difference in seconds when matching
                        ground-truth frames. Default: 0.005
```


## Dataset generation process

The processing flow is:

```text
processed feature CSV
        |
        +-------------------+
                            |
                            v
                   GroundTruthMatcher
                            ^
                            |
        +-------------------+
        |
Ground Truth CSV file(s)

                            |
                            v
                     DatasetBuilder
                            |
                            v
                    labeled dataset
```

The detailed implementation and matching rules are documented in:

```text
docs/dataset-generation.md
```


## Frame-level labels

Supported labels are:

```text
normal
fuzzing
replay
spoofing
```

A processed frame with no Ground Truth match receives:

```text
label = normal
```

A processed frame matched to a Ground Truth frame receives the corresponding `attack_type` as its label.


## Scenario versus label

The `scenario` column describes the experimental context of the complete capture.

The `label` column describes one specific CAN frame.

For example:

```text
scenario = spoofing
label = normal
```

means that the frame was observed during a spoofing experiment but was not generated by the spoofing attack.

Another frame may contain:

```text
scenario = spoofing
label = spoofing
```

which means that Ground Truth confirms the frame was injected by the spoofing attack generator.

The `scenario` column must therefore not be used as the machine-learning prediction target.


## Dataset output

The generated dataset keeps the processed feature columns and adds:

```text
label
attack_run_id
```

Example:

```text
scenario,label,attack_run_id
spoofing,normal,
spoofing,normal,
spoofing,spoofing,spoof_mixed_001
```

The `label` column is intended to become the supervised machine-learning target.

The `attack_run_id` column is retained for experiment traceability and must not be used directly as a machine-learning input feature.


# Attack generation

## attack

Attack generators are accessed through the `attack` command.

The currently supported attacks are:

```text
fuzzing
replay
spoofing
```

General help:

```bash
can-scrutiny attack --help
```


# Fuzzing attack

## attack fuzzing

The fuzzing attack generates CAN frames with randomized identifiers and payload data.

Example:

```bash
can-scrutiny attack fuzzing \
    --capture-id fuzzing_test_001 \
    --attack-run-id fuzz_001 \
    --frame-count 100 \
    --interval 0.01
```

The default interface is:

```text
vcan0
```


## Fuzzing options

The main options include:

```text
--interface
--capture-id
--attack-run-id
--frame-count
--interval
--id-min
--id-max
--payload-length
--seed
```

Example with a restricted CAN ID range:

```bash
can-scrutiny attack fuzzing \
    --capture-id fuzzing_test_001 \
    --attack-run-id fuzz_001 \
    --id-min 0x100 \
    --id-max 0x200 \
    --frame-count 100
```

The seed option allows reproducible random attack traffic.

Example:

```bash
can-scrutiny attack fuzzing \
    --capture-id fuzzing_test_001 \
    --attack-run-id fuzz_001 \
    --seed 42
```


# Replay attack

## attack replay

The replay attack reads CAN frames from an existing CANCollector CSV file and injects them back onto the CAN bus.

Example:

```bash
can-scrutiny attack replay \
    --capture-id replay_test_001 \
    --attack-run-id replay_001 \
    --source-file data/raw/manual_test_002.csv
```

The replay implementation preserves:

- CAN arbitration identifiers;
- standard or extended identifier format;
- DLC;
- payload;
- frame order;
- relative timing between frames.


## Replay speed

The replay speed can be changed with:

```text
--speed
```

Normal speed:

```text
--speed 1.0
```

Twice the original speed:

```text
--speed 2.0
```

Half the original speed:

```text
--speed 0.5
```

Example:

```bash
can-scrutiny attack replay \
    --capture-id replay_test_001 \
    --attack-run-id replay_001 \
    --source-file data/raw/manual_test_002.csv \
    --speed 2.0
```


# Spoofing attack

## attack spoofing

The spoofing attack repeatedly transmits an attacker-selected payload using a selected CAN arbitration identifier.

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

The main options include:

```text
--interface
--capture-id
--attack-run-id
--arbitration-id
--data
--frame-count
--interval
--extended-id
```

The payload is supplied as hexadecimal data.

Example:

```text
--data 11223344
```

represents four payload bytes:

```text
11 22 33 44
```


## Extended CAN identifiers

Extended CAN identifiers can be used with:

```text
--extended-id
```

Example:

```bash
can-scrutiny attack spoofing \
    --capture-id spoofing_extended_001 \
    --attack-run-id spoof_extended_001 \
    --arbitration-id 0x123456 \
    --data 1122334455667788 \
    --extended-id
```


# Ground Truth

Every successfully injected attack frame is recorded separately by the `GroundTruthLogger`.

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

The Ground Truth file contains only frames injected by CAN Scrutiny.

Normal background CAN traffic is not written to the Ground Truth file.


## capture_id and attack_run_id

The two identifiers have different purposes.

`capture_id` identifies one complete CAN traffic collection.

Example:

```text
capture_id = fuzzing_test_001
```

`attack_run_id` identifies one specific attack execution.

Example:

```text
attack_run_id = fuzz_001
```

A single capture may contain more than one attack run.

This separation is used for dataset generation and experimental traceability.


# Recommended workflow

The current complete CAN Scrutiny processing workflow is described below.


## 1. Prepare the virtual CAN interface

```bash
can-scrutiny setup-vcan
```


## 2. Start CAN traffic collection

Example:

```bash
can-scrutiny collect \
    --interface vcan0 \
    --capture-id mixed_spoofing_001 \
    --scenario spoofing
```

The collector records all CAN traffic visible on the interface.


## 3. Generate attack traffic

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

The resulting source files include:

```text
data/raw/mixed_spoofing_001.csv
```

and:

```text
data/ground_truth/spoof_mixed_001.csv
```


## 4. Extract machine-learning features

```bash
can-scrutiny features \
    --source-file data/raw/mixed_spoofing_001.csv
```

This produces:

```text
data/processed/mixed_spoofing_001_features.csv
```


## 5. Generate the labeled dataset

```bash
can-scrutiny dataset \
    --processed-file data/processed/mixed_spoofing_001_features.csv \
    --ground-truth data/ground_truth/spoof_mixed_001.csv
```

This produces:

```text
data/datasets/mixed_spoofing_001_dataset.csv
```


## Complete current processing chain

```text
CAN traffic / ICSim
        |
        v
SocketCAN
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
        +---------------------------+
                                    |
                                    v
                           DatasetBuilder
                                    ^
                                    |
        +---------------------------+
        |
data/ground_truth/
        |
        v
GroundTruthMatcher
        |
        v
data/datasets/
```


# Error handling

The CLI converts expected runtime errors into user-readable messages.

Example:

```text
ERROR: CAN interface 'vcan0' does not exist.
```

When a virtual CAN interface is missing, it can be created with:

```bash
can-scrutiny setup-vcan
```

Feature processing errors are also reported through the CLI.

Dataset generation errors are handled in the same way.

Examples of conditions that may stop dataset generation include:

- missing processed feature file;
- missing Ground Truth file;
- incompatible `capture_id` values;
- malformed CAN data;
- duplicate Ground Truth sequences;
- unsupported attack types;
- Ground Truth frames that cannot be matched.

Expected runtime failures terminate with a non-zero exit status.

Existing raw, processed and dataset files are not overwritten automatically.


# Testing

CLI behavior is covered by automated tests.

The tests verify:

- command parsing;
- default argument values;
- custom argument handling;
- component invocation;
- user-friendly error handling;
- fuzzing attack CLI integration;
- replay attack CLI integration;
- spoofing attack CLI integration;
- feature extraction CLI integration;
- dataset generation CLI integration;
- multiple Ground Truth arguments;
- timestamp tolerance handling.

The complete CAN Scrutiny automated test suite currently contains:

```text
151 passed
```


# Current CLI status

The following CLI components are currently implemented:

```text
setup-vcan        implemented
collect           implemented
features          implemented
dataset           implemented
attack fuzzing    implemented
attack replay     implemented
attack spoofing   implemented
```

The current CLI supports the complete processing chain from CAN traffic collection to frame-level labeled dataset generation.

The next planned CLI functionality will be added during the machine-learning training, model evaluation and online detection development.