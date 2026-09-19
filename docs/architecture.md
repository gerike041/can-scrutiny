# CAN Scrutiny Software Architecture

## CANCollector

### Purpose

The CANCollector component is responsible for acquiring CAN frames from a configured SocketCAN interface and storing the received communication in a structured raw-data format.

The component forms the data acquisition layer of CAN Scrutiny and provides the input data required by later processing stages.

### Responsibilities

The CANCollector is responsible for:

- connecting to the configured SocketCAN interface;
- receiving CAN frames;
- recording the timestamp of each received frame;
- recording the CAN arbitration identifier;
- recording whether the frame uses a standard or extended CAN identifier;
- recording the Data Length Code (DLC);
- recording the CAN payload without modification;
- associating the measurement with a capture identifier;
- associating the measurement with a scenario;
- storing the captured frames in the raw-data directory.

### Non-Responsibilities

The CANCollector does not:

- perform attack detection;
- generate machine-learning features;
- train or execute machine-learning models;
- modify received CAN frames;
- determine the final classification label of individual CAN frames.

### Input

The component receives CAN frames from a SocketCAN-compatible CAN interface.

The interface is defined in the project configuration.

Current development interface:

```text
vcan0
```

### Output

Each measurement session produces one raw CSV file using the capture identifier as the file name:

```text
data/raw/<capture_id>.csv
```

The raw measurement contains the following fields:

| Field | Description |
| --- | --- |
| timestamp | Timestamp of the received CAN frame in seconds |
| relative_time | Time elapsed since the beginning of the capture in seconds |
| arbitration_id | Numerical CAN arbitration identifier |
| is_extended_id | Indicates whether the frame uses an extended CAN identifier |
| dlc | Data Length Code |
| data | CAN payload represented as a hexadecimal string |
| channel | CAN interface from which the frame was received |
| capture_id | Identifier of the measurement session |
| scenario | Scenario under which the measurement was performed |

#### Example

```text
TODO!!
```

### Capture Identifier

Every measurement session must have a unique capture identifier.

Examples:

```text
normal_001
normal_002
fuzzing_001
replay_001
spoofing_001
```

The capture identifier allows complete measurement sessions to be kept together during later machine-learning dataset splitting.

### Scenario

The scenario field describes the context in which the measurement was recorded.

Initial scenario types are:

```text
normal
fuzzing
replay
spoofing
```

The scenario does not automatically represent the classification label of every individual CAN frame.

During an attack scenario, legitimate CAN traffic and injected attack traffic may exist simultaneously. Frame-level ground-truth labels will therefore be handled separately during dataset construction.

### Data Preservation

Files stored in `data/raw/` represent the original collected measurements.

Raw measurement files must not be modified by later processing stages.

Processed versions of the measurements must be written to:

```text
data/processed/
```

or:

```text
data/datasets/
```