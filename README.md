# CAN Scrutiny

CAN Scrutiny is a research and development project for detecting malicious activity in automotive Controller Area Network (CAN) communication.

The project is being developed as part of the thesis **"Autóipari CAN-hálózat védelme"** at Széchenyi István University.

## Project Goal

The goal of the project is to create a software-based CAN intrusion detection environment capable of collecting CAN traffic, generating controlled attack scenarios, processing communication data, and detecting abnormal or malicious behaviour using machine learning methods.

The project currently focuses on the following attack types:

- Replay attacks
- ECU spoofing
- CAN fuzzing

## High-Level Architecture

The system is designed around the following high-level architecture:

```mermaid
flowchart TB
    A["CAN Traffic / ICSim"] --> B["SocketCAN / vcan0"]
    B --> C["CAN Data Acquisition"]
    C --> D["Feature Extraction"]

    subgraph ML["Offline Machine Learning"]
        E["Dataset Generation"] --> F["Model Training"]
        F --> G["Trained Model"]
    end

    D --> E
    D --> H["Online Detection"]
    G --> H
    H --> I["Detection Result"]
```

The training and detection processes are separated. Collected CAN traffic is first processed into datasets that can be used to train and evaluate machine learning models. A trained model can later be used by the online detection component to analyse CAN traffic.

## Development Environment

The current development and testing environment is based on:

| Component | Purpose |
| --- | --- |
| Kali Linux | Development operating system |
| VMware | Virtualized test environment |
| SocketCAN | Linux CAN communication framework |
| vcan0 | Virtual CAN interface |
| can-utils | CAN traffic generation and monitoring |
| ICSim | Simulated automotive CAN environment |
| Python 3 | Main implementation language |
| python-can | CAN communication from Python |
| cantools | CAN-related data processing |
| pandas / NumPy | Dataset and numerical processing |
| scikit-learn | Machine learning |
| Matplotlib | Result visualization |
| VS Code | Development environment |
| Jupyter | Data exploration and ML experiments |

## Project Structure

```text
can-scrutiny/
├── config/
├── data/
│   ├── raw/
│   ├── processed/
│   └── datasets/
├── docs/
├── models/
├── notebooks/
├── results/
├── src/
│   └── can_scrutiny/
│       ├── acquisition/
│       ├── attacks/
│       ├── dataset/
│       ├── detection/
│       ├── features/
│       └── ml/
├── tests/
├── pyproject.toml
├── requirements.txt
└── README.md
```