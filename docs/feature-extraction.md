# Feature Extraction

CAN Scrutiny converts raw CAN frames into numerical features that can be consumed by machine-learning models.

The production feature extraction pipeline is implemented in:

```text
src/can_scrutiny/features/
```

The main components are:

```text
FeatureExtractor
FeatureProcessor
```

`FeatureExtractor` generates the feature values for individual CAN frames.

`FeatureProcessor` applies the extractor to recorded raw CAN captures and stores the resulting processed dataset.

The same production feature extraction logic is used by both:

```text
offline processing
+
live intrusion detection
```

This is an important design property because the trained production model should receive features with the same semantics during training, evaluation, and live inference.

---

# Design Principles

The feature extraction subsystem follows several important rules.

## Stateful Processing

Some features depend on previously observed CAN frames.

Examples include:

```text
inter_arrival_time
id_inter_arrival_time
payload_repeat_count_last_20
id_count_last_100
```

The extractor therefore maintains internal state between frames.

---

## Causal Processing

Feature extraction is causal.

For frame:

```text
n
```

the feature values may only depend on frames:

```text
0 ... n-1
```

The current frame is added to the historical state only **after** its features have been calculated.

This prevents future or current-frame information from incorrectly influencing historical features.

---

## Sequential Order

Frames must be processed in chronological order.

The extractor validates that timestamps are monotonically non-decreasing.

Temporal features are only meaningful when CAN frames are processed in their original traffic order.

---

# Production Feature Set

The current production `FeatureExtractor` generates:

```text
19 features
```

The exact feature order is:

```text
1.  arbitration_id
2.  is_extended_id
3.  dlc
4.  byte_0
5.  byte_1
6.  byte_2
7.  byte_3
8.  byte_4
9.  byte_5
10. byte_6
11. byte_7
12. inter_arrival_time
13. id_inter_arrival_time
14. same_payload_as_previous_id
15. changed_byte_count
16. payload_repeat_count_last_20
17. payload_unique_ratio_last_20
18. id_seen_before
19. id_count_last_100
```

These features can be grouped into:

```text
CAN metadata
payload bytes
timing behavior
payload-change behavior
payload history
CAN identifier history
```

---

# CAN Metadata Features

## arbitration_id

The CAN arbitration identifier of the current frame.

Example:

```text
0x244
```

is represented numerically by its integer value.

This feature allows the model to learn behavior associated with specific CAN identifiers.

---

## is_extended_id

Indicates whether the frame uses a standard or extended CAN identifier.

Conceptually:

```text
0 = standard identifier
1 = extended identifier
```

---

## dlc

The Data Length Code of the CAN frame.

It represents the number of data bytes contained in the message.

For classical CAN this normally falls within:

```text
0 ... 8
```

---

# Payload Byte Features

The production extractor exposes the payload as eight separate numerical features:

```text
byte_0
byte_1
byte_2
byte_3
byte_4
byte_5
byte_6
byte_7
```

Each feature represents one payload byte.

If a CAN frame contains fewer than eight data bytes, the remaining feature positions are represented consistently by the processing pipeline.

The raw byte features are useful for:

- exploratory analysis;
- model experiments;
- payload-sensitive classification;
- compatibility with earlier feature sets.

However, the current hybrid production model does **not** directly use these eight raw payload-byte features.

---

# Timing Features

Timing behavior is important on CAN networks because many legitimate messages are transmitted periodically.

Unexpected timing changes may indicate injected or replayed traffic.

CAN Scrutiny therefore extracts both global and identifier-specific timing information.

---

## inter_arrival_time

Time elapsed since the previously processed CAN frame.

Conceptually:

```text
current_timestamp
-
previous_global_timestamp
```

For the first processed frame:

```text
inter_arrival_time = 0.0
```

This feature describes the global traffic timing pattern.

---

## id_inter_arrival_time

Time elapsed since the previous frame with the same arbitration identifier.

Conceptually:

```text
current_timestamp
-
previous_timestamp_for_same_id
```

If the arbitration identifier has not previously been observed:

```text
id_inter_arrival_time = 0.0
```

This feature can capture changes in the normal transmission period of individual CAN message types.

---

# Payload Change Features

## same_payload_as_previous_id

Indicates whether the current payload is identical to the previous payload observed for the same arbitration identifier.

Conceptually:

```text
1 = payload unchanged
0 = payload different or no previous payload exists
```

This feature can capture unusual repetition behavior.

---

## changed_byte_count

Counts how many payload-byte positions changed compared with the previous frame using the same arbitration identifier.

Conceptually:

```text
previous payload:
11 22 33 44

current payload:
11 FF 33 AA

changed_byte_count = 2
```

If the identifier has not previously been observed, there is no earlier payload to compare against.

---

# Payload History Features

Payload history features describe how frequently recent payload patterns repeat for the same CAN identifier.

The production extractor maintains a history of:

```text
20 payloads
```

for each relevant identifier context.

---

## payload_repeat_count_last_20

Counts how many times the current payload occurred in the recent payload history before the current frame is added to that history.

Conceptually:

```text
recent history:
AA
BB
AA
CC

current payload:
AA

payload_repeat_count_last_20 = 2
```

The current frame itself is not counted.

This preserves causal processing.

---

## payload_unique_ratio_last_20

Measures the diversity of recent payload values.

Conceptually:

```text
unique payload count
--------------------
history size
```

A higher value indicates that recent payloads are more diverse.

A lower value indicates repeated payload patterns.

For a frame with no previous payload history, the production extractor uses:

```text
payload_unique_ratio_last_20 = 1.0
```

This gives a defined value even at the beginning of a stream.

---

# CAN Identifier History Features

CAN Scrutiny also monitors how recently and how frequently arbitration identifiers have appeared.

---

## id_seen_before

Indicates whether the current arbitration identifier has previously been observed.

Conceptually:

```text
0 = first observation
1 = identifier already observed
```

This can help identify unexpected identifiers appearing on the network.

---

## id_count_last_100

Counts how many times the current arbitration identifier appeared among the previous:

```text
100 CAN frames
```

The current frame is not included in this history before its feature value is calculated.

Example:

```text
previous 100 frames:
ID 0x244 occurred 14 times

current frame:
ID 0x244

id_count_last_100 = 14
```

This feature represents short-term identifier frequency.

---

# Historical State

The production extractor maintains multiple pieces of internal state.

Conceptually this includes:

```text
previous global timestamp

previous timestamp by CAN ID

previous payload by CAN ID

recent payload history

set of previously seen CAN IDs

recent global CAN ID history

recent CAN ID occurrence counts
```

The state is updated only after the current frame's feature vector has been created.

The processing order is therefore:

```text
current CAN frame
      │
      ▼
read previous state
      │
      ▼
calculate features
      │
      ▼
return feature vector
      │
      ▼
update historical state
```

---

# FeatureExtractor Reset

The extractor provides a reset operation.

Resetting removes all historical information, including:

```text
previous timestamps
previous payloads
payload histories
identifier histories
seen-ID information
```

After a reset, the next frame is treated as the beginning of a new independent CAN stream.

This is important when processing separate captures.

Historical state from one capture must not leak into another.

---

# Input Validation

The feature extraction pipeline validates CAN message data before processing.

Important validation areas include:

```text
timestamps
arbitration identifiers
DLC
payload length
```

---

## Timestamp Validation

Timestamps must be finite numerical values.

Frames must also be processed in chronological order.

A decreasing timestamp is rejected because historical timing features would otherwise become invalid.

---

## CAN Identifier Validation

The arbitration identifier must be valid for the selected identifier type.

The extractor distinguishes between:

```text
standard CAN identifiers
extended CAN identifiers
```

---

## DLC and Payload Validation

The processing pipeline verifies that the DLC and payload length are consistent before constructing the CAN message used by the feature extractor.

This prevents malformed raw capture rows from silently entering the feature pipeline.

---

# FeatureProcessor

Implementation:

```text
src/can_scrutiny/features/processor.py
```

`FeatureProcessor` applies the stateful extractor to complete raw CAN captures.

The processing flow is:

```text
raw CAN CSV
     │
     ▼
row validation
     │
     ▼
CAN message reconstruction
     │
     ▼
FeatureExtractor
     │
     ▼
processed feature CSV
```

The extractor is reset before processing an independent capture.

---

# Raw Capture Input

The raw acquisition format includes fields such as:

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

These values provide both:

```text
CAN frame information
+
measurement metadata
```

The raw payload is reconstructed before feature extraction.

---

# Processed Output

The processed output preserves important traceability metadata together with the extracted features.

This allows later stages to connect a feature row back to:

```text
capture
scenario
timestamp
original CAN frame
```

The processed file can then be passed to:

```text
DatasetBuilder
```

for ground-truth matching and label assignment.

---

# Complete Offline Flow

```text
CANCollector
     │
     ▼
raw capture
     │
     ▼
FeatureProcessor
     │
     ▼
FeatureExtractor
     │
     ▼
processed features
     │
     ▼
DatasetBuilder
```

Detailed dataset documentation:

```text
docs/dataset-generation.md
```

---

# Live Feature Extraction

The same production `FeatureExtractor` is also used by:

```text
LiveDetector
```

The live flow is:

```text
SocketCAN frame
      │
      ▼
receive timestamp
      │
      ▼
FeatureExtractor
      │
      ▼
production features
      │
      ▼
HybridPredictor
```

This means that offline and live inference share the same feature semantics.

Detailed live detection documentation:

```text
docs/live-detection.md
```

---

# Hybrid Production Model Feature Selection

Although the production extractor generates 19 features, the final hybrid Random Forest model uses only 11.

The selected production model features are:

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

The following raw payload-byte features are **not directly consumed** by the final hybrid model:

```text
byte_0
byte_1
byte_2
byte_3
byte_4
byte_5
byte_6
byte_7
```

The complete feature extractor retains them because they remain useful for:

- dataset inspection;
- experiments;
- backward compatibility;
- alternative models;
- future analysis.

---

# Why Historical Features Are Used

Raw CAN metadata alone cannot describe all temporal and behavioral characteristics of CAN traffic.

Historical features allow the model to observe patterns such as:

```text
message frequency changes
unexpected repetition
payload diversity changes
new CAN identifiers
short-term CAN ID frequency
identifier-specific timing changes
```

These patterns are especially relevant for attacks where the injected frame may look syntactically valid but behaves differently from normal traffic over time.

---

# Production Feature Summary

| Feature                        | Category        | Used by Hybrid Model |
| ------------------------------ | --------------- | -------------------- |
| `arbitration_id`               | CAN metadata    | Yes                  |
| `is_extended_id`               | CAN metadata    | Yes                  |
| `dlc`                          | CAN metadata    | Yes                  |
| `byte_0`                       | Payload         | No                   |
| `byte_1`                       | Payload         | No                   |
| `byte_2`                       | Payload         | No                   |
| `byte_3`                       | Payload         | No                   |
| `byte_4`                       | Payload         | No                   |
| `byte_5`                       | Payload         | No                   |
| `byte_6`                       | Payload         | No                   |
| `byte_7`                       | Payload         | No                   |
| `inter_arrival_time`           | Timing          | Yes                  |
| `id_inter_arrival_time`        | Timing          | Yes                  |
| `same_payload_as_previous_id`  | Payload change  | Yes                  |
| `changed_byte_count`           | Payload change  | Yes                  |
| `payload_repeat_count_last_20` | Payload history | Yes                  |
| `payload_unique_ratio_last_20` | Payload history | Yes                  |
| `id_seen_before`               | ID history      | Yes                  |
| `id_count_last_100`            | ID history      | Yes                  |

Total extracted:

```text
19
```

Used by the production hybrid model:

```text
11
```

---

# Related Documentation

System architecture:

```text
docs/architecture.md
```

Dataset generation:

```text
docs/dataset-generation.md
```

Machine-learning training:

```text
docs/ml-training.md
```

Live intrusion detection:

```text
docs/live-detection.md
```

CLI reference:

```text
docs/cli.md
```
