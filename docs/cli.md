# CAN Scrutiny Command-Line Interface

## Purpose

The CAN Scrutiny command-line interface provides a unified way to access the main components of the project.

The current CLI supports:

- virtual CAN interface setup;
- CAN traffic collection;
- feature extraction;
- fuzzing attack generation;
- replay attack generation;
- spoofing attack generation.

The CLI entry point is:

can-scrutiny

The current command structure is:

can-scrutiny
├── setup-vcan
├── collect
├── features
└── attack
    ├── fuzzing
    ├── replay
    └── spoofing


## General help

The available commands can be displayed with:

can-scrutiny --help

Help for an individual command can be displayed with:

can-scrutiny <command> --help

For example:

can-scrutiny collect --help

or:

can-scrutiny attack fuzzing --help


# Virtual CAN setup

## setup-vcan

The setup-vcan command prepares a Linux virtual CAN interface using SocketCAN.

Example:

can-scrutiny setup-vcan

The default interface is:

vcan0

A different interface can be specified with:

can-scrutiny setup-vcan \
    --interface vcan1

The command performs the following operations:

1. checks whether the requested CAN interface already exists;
2. loads the Linux vcan kernel module if required;
3. creates the virtual CAN interface;
4. brings the interface up;
5. verifies that the interface is available.

This command is mainly intended for development and testing environments where physical CAN hardware is not available.


# CAN traffic collection

## collect

The collect command captures CAN frames from a SocketCAN interface and stores them in a CSV file.

Example:

can-scrutiny collect \
    --interface vcan0 \
    --capture-id normal_001 \
    --scenario normal

The default interface is:

vcan0

The output directory defaults to:

data/raw

A custom output directory can be specified with:

can-scrutiny collect \
    --capture-id normal_001 \
    --scenario normal \
    --output-directory data/raw

Each capture is identified by a unique:

capture_id

The capture identifier represents one complete measurement run.

Supported scenarios are:

normal
fuzzing
replay
spoofing

The scenario describes the purpose or experimental context of the capture.

It must not be interpreted as a frame-level attack label.

A capture with:

scenario = fuzzing

may contain both normal CAN traffic and injected fuzzing frames.


## Collector output format

The collector writes:

data/raw/<capture_id>.csv

The CSV schema is:

timestamp
relative_time
arbitration_id
is_extended_id
dlc
data
channel
capture_id
scenario

Example output:

data/raw/normal_001.csv

Raw CAN captures are treated as source data and should not be modified after collection.


# Feature extraction

## features

The features command converts a CANCollector CSV file into a processed feature CSV file.

Example:

can-scrutiny features \
    --source-file data/raw/manual_test_002.csv

The default output directory is:

data/processed

Therefore the example above creates:

data/processed/manual_test_002_features.csv


## Feature extraction options

The input file is specified with:

--source-file

Example:

can-scrutiny features \
    --source-file data/raw/capture_001.csv

A custom output directory can be specified with:

--output-directory

Example:

can-scrutiny features \
    --source-file data/raw/capture_001.csv \
    --output-directory results/features

A complete custom output path can be specified with:

--output-file

Example:

can-scrutiny features \
    --source-file data/raw/capture_001.csv \
    --output-file data/processed/custom_features.csv


## Feature extraction process

The processing flow is:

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

The FeatureProcessor is responsible for file processing.

The FeatureExtractor contains the actual machine-learning feature calculation logic.

No separate feature calculation is implemented in the CLI.

This allows the same FeatureExtractor implementation to be reused later by the online detection component.


## Feature output

The processed file contains metadata and machine-learning features.

Metadata columns:

timestamp
relative_time
channel
capture_id
scenario

Current machine-learning features:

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

Metadata such as:

scenario

is retained for traceability but is not automatically used as a machine-learning input feature.

This separation is important to prevent data leakage.


# Attack generation

## attack

Attack generators are accessed through the attack command.

The currently supported attacks are:

fuzzing
replay
spoofing

General help:

can-scrutiny attack --help


# Fuzzing attack

## attack fuzzing

The fuzzing attack generates CAN frames with randomized identifiers and payload data.

Example:

can-scrutiny attack fuzzing \
    --capture-id fuzzing_test_001 \
    --attack-run-id fuzz_001 \
    --frame-count 100 \
    --interval 0.01

The default interface is:

vcan0


## Fuzzing options

The main options include:

--interface
--capture-id
--attack-run-id
--frame-count
--interval
--id-min
--id-max
--payload-length
--seed

Example with a restricted CAN ID range:

can-scrutiny attack fuzzing \
    --capture-id fuzzing_test_001 \
    --attack-run-id fuzz_001 \
    --id-min 0x100 \
    --id-max 0x200 \
    --frame-count 100

The seed option allows reproducible random attack traffic.

Example:

can-scrutiny attack fuzzing \
    --capture-id fuzzing_test_001 \
    --attack-run-id fuzz_001 \
    --seed 42


# Replay attack

## attack replay

The replay attack reads CAN frames from an existing CANCollector CSV file and injects them back onto the CAN bus.

Example:

can-scrutiny attack replay \
    --capture-id replay_test_001 \
    --attack-run-id replay_001 \
    --source-file data/raw/manual_test_002.csv

The replay implementation preserves:

- CAN arbitration identifiers;
- standard or extended identifier format;
- DLC;
- payload;
- frame order;
- relative timing between frames.


## Replay speed

The replay speed can be changed with:

--speed

Normal speed:

--speed 1.0

Twice the original speed:

--speed 2.0

Half the original speed:

--speed 0.5

Example:

can-scrutiny attack replay \
    --capture-id replay_test_001 \
    --attack-run-id replay_001 \
    --source-file data/raw/manual_test_002.csv \
    --speed 2.0


# Spoofing attack

## attack spoofing

The spoofing attack repeatedly transmits an attacker-selected payload using a selected CAN arbitration identifier.

Example:

can-scrutiny attack spoofing \
    --capture-id spoofing_test_001 \
    --attack-run-id spoof_001 \
    --arbitration-id 0x244 \
    --data FFFFFFFFFFFFFFFF \
    --frame-count 10 \
    --interval 0.1

The main options include:

--interface
--capture-id
--attack-run-id
--arbitration-id
--data
--frame-count
--interval
--extended-id

The payload is supplied as hexadecimal data.

For example:

--data 11223344

represents four payload bytes:

11 22 33 44


## Extended CAN identifiers

Extended CAN identifiers can be used with:

--extended-id

Example:

can-scrutiny attack spoofing \
    --capture-id spoofing_extended_001 \
    --attack-run-id spoof_extended_001 \
    --arbitration-id 0x123456 \
    --data 1122334455667788 \
    --extended-id


# Ground truth

Every successfully injected attack frame is recorded separately by the GroundTruthLogger.

Ground-truth files are stored in:

data/ground_truth/<attack_run_id>.csv

The schema is:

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

The ground-truth file contains only frames injected by CAN Scrutiny.

Normal background CAN traffic is not written to the attack ground-truth file.


## capture_id and attack_run_id

The two identifiers have different purposes.

capture_id identifies one complete CAN traffic collection.

Example:

capture_id = fuzzing_test_001

attack_run_id identifies one specific attack execution.

Example:

attack_run_id = fuzz_001

A single capture may later contain more than one attack run.

This separation is important for dataset generation and experimental traceability.


# Recommended attack collection workflow

The recommended workflow uses two terminals.

## Terminal 1

Start the CAN collector:

can-scrutiny collect \
    --interface vcan0 \
    --capture-id fuzzing_test_001 \
    --scenario fuzzing

The collector records all CAN traffic visible on the interface.


## Terminal 2

Run the selected attack:

can-scrutiny attack fuzzing \
    --interface vcan0 \
    --capture-id fuzzing_test_001 \
    --attack-run-id fuzz_001 \
    --frame-count 100 \
    --interval 0.01

The resulting files are:

data/raw/fuzzing_test_001.csv

and:

data/ground_truth/fuzz_001.csv

The raw capture contains all observed traffic.

The ground-truth file contains only the injected attack frames.


# Recommended feature extraction workflow

After a CAN capture is complete, machine-learning features can be generated with:

can-scrutiny features \
    --source-file data/raw/fuzzing_test_001.csv

This produces:

data/processed/fuzzing_test_001_features.csv

The current processing chain is therefore:

CAN traffic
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

Ground-truth information is intentionally not used during feature extraction.

Ground truth will be combined with processed feature files later during Dataset Generation.


# Error handling

The CLI converts expected runtime errors into user-readable messages.

Example:

ERROR: CAN interface 'vcan0' does not exist.

When a virtual CAN interface is missing, the user can create it with:

can-scrutiny setup-vcan

Feature processing errors are also reported through the CLI.

For example, invalid or missing source files cause the command to terminate with a non-zero exit code.

Existing processed files are not overwritten automatically.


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
- feature extraction CLI integration.

The complete CAN Scrutiny automated test suite currently contains:

106 passed


# Current CLI status

The following CLI components are currently implemented:

setup-vcan        implemented
collect           implemented
attack fuzzing    implemented
attack replay     implemented
attack spoofing   implemented
features          implemented

The next planned CLI functionality will be added as the Dataset Generation and machine-learning components are implemented.