# Dataset Generation

## Purpose

The Dataset Generation component combines processed CAN features with attack ground-truth information and creates frame-level labeled datasets for machine-learning training and evaluation.

The component assigns one label to every CAN frame.

Supported labels are:

normal
fuzzing
replay
spoofing

The dataset generation process does not use the capture scenario as the frame-level label.

This distinction is important because a capture recorded during an attack scenario may contain both normal background traffic and injected attack frames.

For example:

scenario = spoofing

does not mean that every frame in the capture is a spoofing frame.

Only frames that can be matched to Ground Truth information receive the spoofing label.

All other frames are labeled as normal.


## Architecture

The Dataset Generation processing flow is:

data/processed/<capture_id>_features.csv
                    |
                    |
                    +--------------------+
                                         |
                                         v
                              GroundTruthMatcher
                                         ^
                                         |
                    +--------------------+
                    |
data/ground_truth/<attack_run_id>.csv

                                         |
                                         v
                                  DatasetBuilder
                                         |
                                         v
data/datasets/<capture_id>_dataset.csv


The main components are:

GroundTruthMatcher
DatasetBuilder


## GroundTruthMatcher

Implementation:

src/can_scrutiny/dataset/matcher.py

The GroundTruthMatcher identifies which processed CAN frames correspond to frames injected by the CAN Scrutiny attack generators.

This is necessary because the raw CAN capture contains all observed traffic, while Ground Truth contains only frames that were successfully injected by the attack generator.


## Matching problem

The Collector and the AttackGenerator record timestamps independently.

Therefore the timestamp stored by the CANCollector and the timestamp stored by the GroundTruthLogger for the same CAN frame may differ slightly.

For this reason, exact timestamp equality is not used.

Incorrect approach:

collector_timestamp == ground_truth_timestamp

Instead, frames are compared using their CAN frame properties and a configurable timestamp tolerance.


## Frame signature

A CAN frame is identified using a FrameSignature.

The signature contains:

arbitration_id
is_extended_id
dlc
data
channel

Timestamp is intentionally not part of the signature.

The signature allows the matcher to first identify frames with identical CAN content and then use timestamp proximity to select the correct occurrence.


## Frame identity

The FrameSignature class contains:

arbitration_id

The CAN arbitration identifier.

is_extended_id

Indicates whether the identifier uses the standard or extended CAN format.

dlc

The Data Length Code.

data

The original CAN payload.

channel

The SocketCAN channel from which the frame originated.

For example:

arbitration_id = 0x244
is_extended_id = false
dlc = 8
data = FFFFFFFFFFFFFFFF
channel = vcan0


## Timestamp tolerance

The default timestamp tolerance is:

0.005 seconds

which corresponds to:

5 milliseconds

A candidate processed frame is accepted only if:

absolute(processed_timestamp - ground_truth_timestamp)
<= timestamp_tolerance

For example:

Processed frame timestamp:
100.0048

Ground Truth timestamp:
100.0052

Difference:

0.0004 seconds
= 0.4 milliseconds

The difference is below the default 5 millisecond tolerance, therefore the frame can be considered a candidate match.


## Closest frame selection

Multiple identical CAN frames may occur close to each other.

This is especially common during spoofing or replay attacks.

For example:

0x244#FFFFFFFFFFFFFFFF
0x244#FFFFFFFFFFFFFFFF
0x244#FFFFFFFFFFFFFFFF

If more than one candidate frame has the same FrameSignature and falls within the timestamp tolerance, the matcher selects the processed frame with the smallest timestamp difference.

If timestamp differences are identical, the lower processed frame index is preferred.


## One-to-one matching

Each processed CAN frame can be matched at most once.

This prevents multiple Ground Truth entries from being assigned to the same captured CAN frame.

For example:

Ground Truth frame 0 -> Processed frame 100
Ground Truth frame 1 -> Processed frame 101
Ground Truth frame 2 -> Processed frame 102

The same processed frame cannot be reused for another Ground Truth entry.


## Match failure

If a Ground Truth frame cannot be matched to any processed frame, dataset generation fails.

The frame is not silently ignored.

This prevents attack frames from being incorrectly labeled as normal.

For example:

Ground Truth indicates:
spoofing attack frame

but no corresponding processed frame can be found.

In this situation the Dataset Generation component raises an error instead of generating potentially incorrect training data.


## ProcessedFrame

ProcessedFrame represents one frame from the processed feature file.

It contains:

index
timestamp
FrameSignature

The index uniquely identifies the frame inside the processed capture.


## GroundTruthFrame

GroundTruthFrame represents one frame recorded by the GroundTruthLogger.

It contains:

timestamp
attack_run_id
capture_id
attack_type
sequence_number
FrameSignature


## FrameLabel

FrameLabel contains the result assigned to a matched processed frame.

It contains:

label
attack_run_id

For example:

label = spoofing
attack_run_id = spoof_001


## DatasetBuilder

Implementation:

src/can_scrutiny/dataset/builder.py

The DatasetBuilder creates the final labeled dataset.

Its responsibilities are:

- read the processed feature CSV;
- validate the processed data;
- reconstruct original CAN payloads from byte features;
- read one or more Ground Truth files;
- validate Ground Truth information;
- verify capture identifiers;
- call GroundTruthMatcher;
- assign frame-level labels;
- write the labeled dataset CSV;
- prevent accidental file overwriting;
- remove partially created output files if processing fails.


## Input processed feature file

The DatasetBuilder consumes the output of FeatureProcessor.

Example:

data/processed/capture_001_features.csv

The processed file contains metadata and the machine-learning feature columns.


## Payload reconstruction

The processed feature file no longer contains the original hexadecimal data field.

Instead, payload data is stored as:

byte_0
byte_1
byte_2
byte_3
byte_4
byte_5
byte_6
byte_7

The DatasetBuilder reconstructs the original payload using the DLC.

For example:

dlc = 3

byte_0 = 17
byte_1 = 34
byte_2 = 51
byte_3 = 0
byte_4 = 0
byte_5 = 0
byte_6 = 0
byte_7 = 0

becomes:

11 22 33

in hexadecimal form.

Bytes outside the DLC are expected to contain zero padding.


## Ground Truth input

The DatasetBuilder can process zero, one, or multiple Ground Truth files.

Example with one attack run:

data/ground_truth/spoof_001.csv

A single capture may also contain several attack runs.

For example:

capture_007

Ground Truth files:

fuzz_007.csv
spoof_003.csv
replay_004.csv

All Ground Truth files must reference the same capture_id as the processed feature file.


## Normal captures

A dataset can be generated without any Ground Truth files.

Example:

can-scrutiny dataset \
    --processed-file data/processed/normal_001_features.csv

Because no attack frames are specified, every processed frame receives:

label = normal

attack_run_id = empty


## Attack captures

When a processed frame matches a Ground Truth frame, its label is taken from:

attack_type

Supported values are:

fuzzing
replay
spoofing

The corresponding attack_run_id is also stored.


## Frame-level labeling

Frames without a Ground Truth match receive:

label = normal

attack_run_id = empty

Frames with a Ground Truth match receive:

label = attack_type

attack_run_id = matching attack run


Example:

scenario,label,attack_run_id

spoofing,normal,
spoofing,normal,
spoofing,spoofing,spoof_mixed_001
spoofing,spoofing,spoof_mixed_001


This demonstrates the distinction between scenario and frame-level label.


## Scenario and label

The scenario column describes the experimental context of the complete capture.

The label column describes the actual classification target for one CAN frame.

Example:

scenario = spoofing
label = normal

means:

the frame was observed during a spoofing experiment, but the frame itself was not injected by the spoofing attack generator.

Example:

scenario = spoofing
label = spoofing

means:

the frame was observed during a spoofing experiment and Ground Truth confirms that it was injected by the spoofing attack generator.


## Dataset output

By default:

data/processed/<capture_id>_features.csv

is converted into:

data/datasets/<capture_id>_dataset.csv


For example:

data/processed/spoofing_test_001_features.csv

becomes:

data/datasets/spoofing_test_001_dataset.csv


The processed columns are retained and the following columns are added:

label
attack_run_id


## Machine-learning target

The label column is intended to become the supervised machine-learning target.

Possible values are:

normal
fuzzing
replay
spoofing

The attack_run_id column is retained for experiment traceability.

It must not be used directly as a machine-learning input feature.


## Data leakage prevention

The following metadata must not automatically be used as ML input features:

timestamp
relative_time
channel
capture_id
scenario
attack_run_id
label

The label column is the prediction target.

The remaining metadata is retained for experiment management, traceability, dataset splitting, and analysis.

The scenario column must not be used as an ML input because it directly describes the experimental setup and could allow the model to learn information that would not be available during real online detection.


## Multiple attack runs

The DatasetBuilder supports multiple Ground Truth files for one processed capture.

Example:

can-scrutiny dataset \
    --processed-file data/processed/capture_007_features.csv \
    --ground-truth data/ground_truth/fuzz_007.csv \
    --ground-truth data/ground_truth/spoof_003.csv

This allows one dataset to contain multiple attack types.

For example:

normal
normal
fuzzing
fuzzing
normal
spoofing
spoofing
normal


## Ground Truth sequence validation

Every attack frame contains:

attack_run_id
sequence_number

The pair:

(attack_run_id, sequence_number)

must be unique.

Duplicate Ground Truth sequence entries are rejected.

This helps prevent the same injected attack event from being represented more than once because of duplicated Ground Truth data.


## capture_id validation

All rows inside one processed feature file must contain the same capture_id.

Every supplied Ground Truth file must also reference that same capture_id.

For example:

Processed capture:

capture_id = capture_001

Ground Truth:

capture_id = capture_999

is rejected.


## CLI

Dataset Generation can be executed using:

can-scrutiny dataset \
    --processed-file data/processed/capture_001_features.csv

Attack Ground Truth can be supplied with:

can-scrutiny dataset \
    --processed-file data/processed/fuzzing_test_001_features.csv \
    --ground-truth data/ground_truth/fuzz_001.csv

Multiple Ground Truth files can be specified:

can-scrutiny dataset \
    --processed-file data/processed/capture_007_features.csv \
    --ground-truth data/ground_truth/fuzz_007.csv \
    --ground-truth data/ground_truth/spoof_003.csv


## Output directory

The default output directory is:

data/datasets

A different directory can be selected with:

--output-directory


Example:

can-scrutiny dataset \
    --processed-file data/processed/capture_001_features.csv \
    --output-directory results/datasets


## Explicit output file

A complete output path can be specified using:

--output-file

Example:

can-scrutiny dataset \
    --processed-file data/processed/capture_001_features.csv \
    --output-file data/datasets/custom_dataset.csv


## Timestamp tolerance

The matching tolerance can be configured using:

--timestamp-tolerance

Default:

0.005

Example:

can-scrutiny dataset \
    --processed-file data/processed/capture_001_features.csv \
    --ground-truth data/ground_truth/attack_001.csv \
    --timestamp-tolerance 0.010

This corresponds to a 10 millisecond maximum timestamp difference.

The tolerance should not be increased without examining the actual Collector and Ground Truth timestamp differences because an unnecessarily large tolerance may increase the risk of incorrect matching.


## Validation

The Dataset Generation component validates several conditions, including:

- processed file exists;
- Ground Truth files exist;
- required CSV columns exist;
- processed capture contains CAN frames;
- Ground Truth files contain CAN frames;
- capture_id values are consistent;
- CAN IDs are valid;
- DLC values are valid;
- reconstructed payload bytes are valid;
- payload padding is valid;
- Ground Truth DLC matches payload length;
- attack_type is supported;
- sequence numbers are valid;
- Ground Truth sequence entries are unique;
- Ground Truth file paths are unique;
- processed frame indices are unique;
- timestamps are finite;
- timestamp tolerance is valid;
- each Ground Truth frame can be matched.

Invalid data causes dataset generation to fail rather than generating potentially incorrect machine-learning training data.


## Testing

Dataset Generation is covered by automated tests for:

GroundTruthMatcher
DatasetBuilder
CLI integration

The tests verify:

- exact timestamp matching;
- timestamp-tolerant matching;
- closest frame selection;
- one-to-one frame matching;
- repeated identical attack frames;
- standard and extended CAN identifier separation;
- payload matching;
- channel matching;
- unmatched Ground Truth handling;
- normal frame labeling;
- fuzzing labeling;
- spoofing labeling;
- multiple attack types;
- multiple Ground Truth files;
- capture_id validation;
- sequence validation;
- output protection;
- malformed input handling;
- CLI argument handling;
- user-friendly CLI errors.

The complete CAN Scrutiny automated test suite currently contains:

151 passed


## Integration testing

Dataset Generation was also tested with real CAN Scrutiny captures using vcan0.

A spoofing capture containing only injected frames produced:

scenario,label,attack_run_id

spoofing,spoofing,spoof_001
spoofing,spoofing,spoof_001
spoofing,spoofing,spoof_001


A mixed capture containing normal traffic and spoofing attack traffic produced:

scenario,label,attack_run_id

spoofing,normal,
spoofing,normal,
spoofing,spoofing,spoof_mixed_001
spoofing,spoofing,spoof_mixed_001


This confirms that frame-level labeling is based on Ground Truth matching rather than the scenario column.


## Current status

Dataset Generation version 1 is complete.

Implemented components:

GroundTruthMatcher
DatasetBuilder
Dataset Generation CLI
frame-level labeling
multiple Ground Truth support
normal/fuzzing/replay/spoofing labels
timestamp-tolerant matching
one-to-one matching
input validation
automated tests
real mixed-traffic integration testing

The next development phase is machine-learning dataset preparation and model training.

This phase will include:

- selecting the final ML feature matrix;
- defining the prediction target;
- splitting data by capture instead of randomly splitting individual frames;
- creating training, validation and test sets;
- establishing a baseline classifier;
- training the first attack-detection model;
- evaluating model performance.