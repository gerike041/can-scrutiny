# Feature Extraction

## Purpose

The Feature Extraction component converts raw CAN frames into numerical features that can later be used by machine-learning models.

The same feature extraction logic is intended to be used during both offline dataset generation and future online attack detection.

This prevents differences between training-time and runtime feature calculation.

## Architecture

The offline processing flow is:

```mermaid
flowchart TB
    1["CANCollector"] -->
    2["data/raw/<capture_id>.csv"] -->
    3["FeatureProcessor"] -->
    4["can.Message"] -->
    5["FeatureExtractor"] -->
    6["data/processed/<capture_id>_features.csv"]
```
The FeatureProcessor is responsible for reading and writing CSV files.

The FeatureExtractor contains the actual feature calculation logic.

The FeatureExtractor does not know whether a frame is normal or malicious and does not assign attack labels.

Label generation is handled later by the Dataset Generation component.

## FeatureExtractor

Implementation:

src/can_scrutiny/features/extractor.py

The FeatureExtractor processes CAN frames sequentially and maintains state derived from previously processed frames.

State is stored separately for each CAN identity using:

(arbitration_id, is_extended_id)

This prevents standard and extended CAN identifiers with the same numeric value from sharing history.

The extractor must be reset before processing a new capture.

## Extracted features

The current feature set contains 15 features:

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

### arbitration_id

The numerical CAN arbitration identifier.

### is_extended_id

Indicates whether the frame uses the extended CAN identifier format.

The value is represented numerically:

0 = standard identifier
1 = extended identifier

### dlc

The Data Length Code of the CAN frame.

The current implementation supports Classical CAN frames with payload lengths between 0 and 8 bytes.

### byte_0 ... byte_7

The CAN payload is represented as eight numerical byte features.

Frames shorter than eight bytes are padded with zero values.

For example:

CAN payload:

11 22 33

becomes:

byte_0 = 17
byte_1 = 34
byte_2 = 51
byte_3 = 0
byte_4 = 0
byte_5 = 0
byte_6 = 0
byte_7 = 0

The values are represented as decimal integers between 0 and 255.

The original DLC is retained, therefore zero padding does not replace the actual payload length information.

### inter_arrival_time

Time elapsed since the previous CAN frame in the complete capture.

For the first frame:

inter_arrival_time = 0.0

### id_inter_arrival_time

Time elapsed since the previous frame with the same CAN identity.

The CAN identity is defined as:

(arbitration_id, is_extended_id)

For the first occurrence of a CAN identity:

id_inter_arrival_time = 0.0

### same_payload_as_previous_id

Indicates whether the payload is identical to the previous payload seen for the same CAN identity.

0 = different payload or first occurrence
1 = identical payload

### changed_byte_count

Number of payload byte positions that changed compared with the previous frame having the same CAN identity.

Payload length changes are also detected.

For example:

Previous payload:
11 22 33

Current payload:
11 FF 33

produces:

changed_byte_count = 1

For the first occurrence of a CAN identity:

changed_byte_count = 0

## Feature state

The FeatureExtractor maintains:

previous global timestamp
previous timestamp for each CAN identity
previous payload for each CAN identity

The state must never continue across separate captures.

Therefore FeatureProcessor calls:

extractor.reset()

before processing every input file.

## FeatureProcessor

Implementation:

src/can_scrutiny/features/processor.py

FeatureProcessor converts CANCollector CSV files into processed feature files.

Its responsibilities are:

- validate the source CSV structure;
- reconstruct can.Message objects;
- call FeatureExtractor for every frame;
- preserve selected metadata;
- write the processed feature CSV;
- prevent accidental output file overwriting;
- remove partially generated output files when processing fails.

FeatureProcessor does not contain feature-calculation logic.

## Input format

FeatureProcessor expects the CANCollector schema:

timestamp
relative_time
arbitration_id
is_extended_id
dlc
data
channel
capture_id
scenario

## Processed output

By default:

data/raw/<capture_id>.csv

is converted into:

data/processed/<capture_id>_features.csv

The output contains metadata followed by the extracted features.

Metadata:

timestamp
relative_time
channel
capture_id
scenario

These columns are retained for later processing and traceability.

They are not automatically part of the machine-learning feature vector.

In particular, scenario must not be used directly as an ML input feature because this would introduce data leakage.

The actual ML feature columns are defined by:

FeatureExtractor.FEATURE_NAMES

## Validation

The component validates several properties of the input data, including:

- finite timestamps;
- monotonically increasing timestamps;
- valid Classical CAN DLC values;
- agreement between DLC and payload length;
- valid standard and extended arbitration ID ranges;
- valid CSV boolean values;
- required CSV columns;
- presence of at least one CAN frame.

Invalid input causes processing to fail instead of silently creating an incorrect dataset.

## CLI

Feature extraction can be executed with:

can-scrutiny features \
    --source-file data/raw/manual_test_002.csv

Default output:

data/processed/manual_test_002_features.csv

A different output directory can be selected with:

can-scrutiny features \
    --source-file data/raw/manual_test_002.csv \
    --output-directory results/features

An explicit output file can also be provided:

can-scrutiny features \
    --source-file data/raw/manual_test_002.csv \
    --output-file data/processed/custom_features.csv

## Testing

The Feature Extraction implementation is covered by unit tests for:

FeatureExtractor
FeatureProcessor
CLI integration

The complete CAN Scrutiny test suite currently contains:

106 passed

A manual integration test was also completed successfully using an existing CANCollector capture.

The resulting processed CSV contained the expected payload, timing and payload-change features.

## Current status

Feature Extraction version 1 is complete.

The next development phase is Dataset Generation, where processed feature rows will be combined with Ground Truth information to generate frame-level labels for machine-learning training.



