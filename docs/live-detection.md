# Live Detection

CAN Scrutiny provides a live intrusion detection pipeline for monitoring CAN traffic through a SocketCAN interface.

The live detection subsystem uses the pretrained production hybrid Random Forest model and converts frame-level machine-learning predictions into event-level intrusion alerts.

The default production model is:

```text
models/production/hybrid-random-forest-v2/
├── stage1-attack-detector.joblib
└── stage2-attack-classifier.joblib
```

The live detector supports the following attack classes:

- fuzzing
- replay
- spoofing

---

## Overview

The live detection pipeline is:

```text
SocketCAN
    │
    ▼
Dedicated receiver thread
    │
    ▼
Monotonic receive timestamp
    │
    ▼
Thread-safe queue
    │
    ▼
Batch processing
    │
    ▼
FeatureExtractor
    │
    ▼
Hybrid Random Forest
    │
    ├── Stage 1: Normal / Attack
    │
    └── Stage 2: Fuzzing / Replay / Spoofing
    │
    ▼
Frame-level prediction
    │
    ▼
LiveAlertAggregator
    │
    ▼
10-second window summary
    │
    ▼
LiveAlertDetector
    │
    ▼
Event-level IDS alert
```

The live system is intentionally divided into separate responsibilities:

- CAN frame reception
- timestamp generation
- feature extraction
- machine-learning inference
- time-window aggregation
- event-level alert generation

This separation prevents machine-learning processing latency from directly influencing CAN reception timing.

---

# Components

## LiveDetector

Implementation:

```text
src/can_scrutiny/detection/live_detector.py
```

`LiveDetector` connects the production `FeatureExtractor` to the pretrained `HybridPredictor`.

Its responsibilities are:

1. receive one or more CAN frames together with their timestamps;
2. extract the production features;
3. select the features required by the hybrid model;
4. execute the pretrained hybrid classifier;
5. return structured frame-level detection results.

A result contains information including:

```text
timestamp
arbitration_id
is_extended_id
dlc
label_id
label
is_attack
attack_probability
```

The supported labels are:

```text
normal
fuzzing
replay
spoofing
```

---

## Stateful Feature Extraction

The live detector uses the same production `FeatureExtractor` that is used in the offline processing pipeline.

This is important because several features depend on previous CAN traffic.

Examples include:

```text
inter_arrival_time
id_inter_arrival_time
same_payload_as_previous_id
changed_byte_count
payload_repeat_count_last_20
payload_unique_ratio_last_20
id_seen_before
id_count_last_100
```

Feature extraction is therefore stateful and causal.

The state of frame `n` may only depend on frames that were observed before frame `n`.

Future frames are never used to generate the features of an earlier frame.

---

# Hybrid Model Features

The production `FeatureExtractor` produces 19 features.

The hybrid production classifier uses the following selected 11 features:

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

The raw payload-byte features remain part of the complete feature extraction pipeline but are not directly used by the current hybrid production model.

For the full feature description, see:

```text
docs/feature-extraction.md
```

---

# SocketCANLiveRunner

Implementation:

```text
src/can_scrutiny/detection/socketcan_runner.py
```

`SocketCANLiveRunner` is responsible for receiving CAN frames from the selected SocketCAN interface and forwarding them to the live detector.

The default interface is:

```text
vcan0
```

The runner uses a producer-consumer architecture.

---

## Receiver Thread

CAN reception runs in a dedicated thread.

Conceptually:

```text
SocketCAN
    │
    ▼
bus.recv()
    │
    ▼
time.monotonic()
    │
    ▼
queue
```

Each CAN frame receives its live processing timestamp immediately after it is received from SocketCAN.

The timestamp is produced using a monotonic clock.

This ensures that temporal features are based on the frame reception sequence and are not affected by system wall-clock corrections.

---

## Why Reception Is Separated from ML Inference

An earlier implementation performed reception and machine-learning inference sequentially:

```text
recv
 ↓
ML inference
 ↓
recv
 ↓
ML inference
```

This introduced an important timing problem.

While the Random Forest classifier was processing one batch, additional CAN frames accumulated in the SocketCAN receive buffer.

When the program later read those frames, they were timestamped close together even though they had actually arrived over a larger time interval.

This distorted temporal features such as:

```text
inter_arrival_time
id_inter_arrival_time
```

The effect was visible in normal ICSim traffic.

Before separating CAN reception from ML inference, normal traffic produced approximately:

```text
8.1–8.8% frame-level attack predictions
```

After introducing the dedicated receiver thread, the same normal live environment typically produced approximately:

```text
1–3% frame-level attack predictions
```

This confirmed that receive-time timestamping must remain independent from machine-learning execution time.

---

# Queue and Batch Processing

The receiver thread places timestamped CAN frames into a thread-safe queue.

The processing side builds batches from the queue and passes them to:

```text
LiveDetector.process_batch()
```

Feature extraction remains sequential inside a batch because the feature extractor maintains historical state.

The machine-learning prediction itself is executed in vectorized batch mode.

This results in the following compromise:

```text
Sequential:
    feature extraction

Vectorized:
    Random Forest inference
```

The default maximum batch size is:

```text
256 frames
```

It can be changed through the CLI:

```bash
can-scrutiny detect --batch-size 512
```

---

# Frame-Level Prediction

The hybrid model performs two-stage classification.

## Stage 1

Stage 1 decides whether the current frame represents:

```text
normal
or
attack
```

The default attack probability threshold is:

```text
0.50
```

---

## Stage 2

Frames classified as attacks are passed to Stage 2.

Stage 2 selects one of:

```text
fuzzing
replay
spoofing
```

The result is still a frame-level classification.

A single frame classified as an attack does not automatically become an IDS event.

---

# Why Event-Level Aggregation Is Required

Automotive CAN networks may contain thousands of frames per second.

Even a relatively low frame-level false-positive rate can therefore generate a large number of individual attack predictions.

For example, approximately:

```text
20,000 frames / 10 seconds
```

with a:

```text
1.5% frame-level false-positive rate
```

already corresponds to approximately:

```text
300 false-positive frame classifications
```

per 10-second interval.

Printing every such prediction as a separate security alert would make the system operationally unusable.

CAN Scrutiny therefore separates:

```text
ML classification
```

from:

```text
IDS event generation
```

---

# LiveAlertAggregator

Implementation:

```text
src/can_scrutiny/detection/alert_aggregator.py
```

`LiveAlertAggregator` groups frame-level predictions into fixed-duration time windows.

The default window duration is:

```text
10 seconds
```

For each completed window it produces a `LiveWindowSummary`.

The summary includes:

```text
frame_count
normal_count
fuzzing_count
replay_count
spoofing_count
attack_count
attack_rate
mean_attack_probability
max_attack_probability
attack_id_counts
```

The most frequently detected attack-related CAN identifiers are also stored.

Example:

```text
[LIVE WINDOW] duration=10.00s frames=19680 normal=19325 attack=355 attack_rate=1.80%
  fuzzing=0 replay=355 spoofing=0 mean_score=0.047 max_score=0.992
  top_attack_ids=0x166:27, 0x244:27, 0x13A:24
```

A partial window produced when the program is stopped is printed for diagnostic purposes but is not used to generate an event-level alert.

---

# LiveAlertDetector

Implementation:

```text
src/can_scrutiny/detection/alert_detector.py
```

`LiveAlertDetector` converts completed `LiveWindowSummary` objects into operational IDS alerts.

The current default thresholds are:

```text
Fuzzing:
    fuzzing_count >= 50

Spoofing:
    spoofing_count >= 50

Replay:
    replay_count / frame_count >= 0.10
```

These thresholds are configurable through the CLI.

Example:

```bash
can-scrutiny detect \
    --fuzzing-alert-count 50 \
    --spoofing-alert-count 50 \
    --replay-alert-rate 0.10
```

These values belong to the event-level decision layer.

They do not modify the trained Random Forest models and do not change the Stage 1 machine-learning attack threshold.

---

# Why the Attack Types Use Different Alert Rules

The three attack classes showed different behavior during controlled live measurements.

## Fuzzing

Normal traffic typically produced:

```text
fuzzing_count ≈ 0
```

During the controlled fuzzing experiment, the injected attack produced hundreds of fuzzing predictions.

A count-based threshold is therefore suitable for the current environment.

---

## Spoofing

Normal traffic also typically produced:

```text
spoofing_count = 0
```

Controlled spoofing caused several hundred spoofing predictions concentrated around the injected arbitration identifier.

A count-based threshold is therefore used.

---

## Replay

Replay behaves differently.

Normal traffic contains some frame-level replay false positives.

Typical normal windows contained several hundred replay classifications among approximately 20,000 frames.

During a replay attack, however, the replay ratio increased dramatically.

For this reason replay detection uses a rate:

```text
replay_rate =
    replay_count / frame_count
```

instead of a fixed frame count.

The current default event threshold is:

```text
replay_rate >= 10%
```

---

# Live Validation

The final live validation used normal ICSim traffic and controlled attack generators.

The live detector was allowed to observe normal traffic before, between, and after the attack executions.

No event-level alerts were generated during the observed normal intervals.

---

## Fuzzing Validation

A controlled fuzzing attack injected:

```text
500 frames
```

The live summaries contained:

```text
134 fuzzing predictions
366 fuzzing predictions
```

across two consecutive aggregation windows.

Total:

```text
500 fuzzing predictions
```

The system generated:

```text
[ALERT] FUZZING ATTACK
```

during both affected windows.

---

## Spoofing Validation

A controlled spoofing attack injected:

```text
500 frames
```

The live summaries contained:

```text
217 spoofing predictions
282 spoofing predictions
```

Total:

```text
499 spoofing predictions
```

The system generated:

```text
[ALERT] SPOOFING ATTACK
```

during both affected windows.

The attack traffic used arbitration ID:

```text
0x244
```

and this identifier also became dominant among the attack-related CAN IDs during the spoofing windows.

---

## Replay Validation

Normal traffic typically produced replay rates of only a few percent.

During the controlled replay attack the observed replay rates were:

```text
38.99%
43.82%
44.03%
36.21%
```

All attack windows were therefore well above the configured:

```text
10%
```

replay event threshold.

The system generated:

```text
[ALERT] REPLAY ATTACK
```

for each affected completed window.

After replay traffic stopped, the replay rate returned to the normal range and event-level alerts stopped.

---

# Normal Live Baseline

During the final end-to-end live validation, normal traffic still contained some frame-level attack predictions, primarily classified as replay.

This is expected because the machine-learning classifier is not perfect at frame level.

However, these predictions remained below the event-level thresholds.

The important distinction is:

```text
Frame-level false positive
        ≠
Event-level IDS alert
```

The aggregation and decision layers are specifically intended to prevent isolated or low-rate frame-level errors from becoming operational intrusion alerts.

---

# CLI Usage

Start live detection with:

```bash
can-scrutiny detect
```

Default configuration:

```text
Interface:
    vcan0

Production model:
    models/production/hybrid-random-forest-v2

Stage 1 attack threshold:
    0.50

Batch size:
    256

Statistics window:
    10 seconds

Fuzzing alert threshold:
    50 predictions

Spoofing alert threshold:
    50 predictions

Replay alert threshold:
    10%
```

---

## Show Frame-Level Predictions

Frame-level predictions are hidden by default.

To display attack-classified frames:

```bash
can-scrutiny detect --show-frame-predictions
```

This option is primarily intended for debugging and analysis.

---

## Show All Frames

To also print normal frames:

```bash
can-scrutiny detect --show-normal
```

This produces a very large amount of terminal output on high-frequency CAN traffic and is therefore not recommended for normal operation.

---

## Select a CAN Interface

```bash
can-scrutiny detect --interface can0
```

or:

```bash
can-scrutiny detect --interface vcan0
```

---

## Select a Different Model Directory

```bash
can-scrutiny detect \
    --models-directory models/production/hybrid-random-forest-v2
```

---

# Stopping Live Detection

Press:

```text
Ctrl+C
```

The SocketCAN receiver is stopped, the CAN bus is closed, and the remaining partial statistics window is printed.

The partial final window is not evaluated by `LiveAlertDetector`.

This prevents very short incomplete windows from generating unstable event-level alerts.

---

# Testing

The live detection subsystem is covered by automated tests.

Relevant test files include:

```text
tests/test_live_detector.py
tests/test_socketcan_runner.py
tests/test_alert_aggregator.py
tests/test_alert_detector.py
tests/test_cli.py
```

Run them with:

```bash
pytest \
    tests/test_live_detector.py \
    tests/test_socketcan_runner.py \
    tests/test_alert_aggregator.py \
    tests/test_alert_detector.py \
    tests/test_cli.py \
    -q
```

The complete project test suite can be executed with:

```bash
pytest -q
```

---

# Limitations

The current live IDS was developed and evaluated in the controlled CAN environment used by the CAN Scrutiny project.

The current production model should therefore not be assumed to generalize automatically to arbitrary vehicles or CAN networks.

Different environments may contain:

- different arbitration identifiers;
- different frame frequencies;
- different payload semantics;
- different ECU behavior;
- different traffic distributions;
- different attack characteristics.

The event-level thresholds were selected empirically from controlled live measurements in the current test environment.

They are operational decision parameters and should not be interpreted as universal security thresholds.

A deployment to another CAN network would require independent data collection, validation, and potentially model retraining or threshold recalibration.

---

# Related Documentation

For the overall system architecture:

```text
docs/architecture.md
```

For feature extraction:

```text
docs/feature-extraction.md
```

For the command-line interface:

```text
docs/cli.md
```

For attack generation:

```text
docs/attack-generator.md
```

For model training and evaluation:

```text
docs/ml-training.md
```
