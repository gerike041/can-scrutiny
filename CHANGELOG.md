# Changelog

All notable changes to CAN Scrutiny will be documented in this file.

## [Unreleased]

## [1.0.1]

### Added

- Proprietary source-available software license.
- Security policy (SECURITY.md).
- Contribution guidelines (CONTRIBUTING.md).
- GitHub Actions continuous integration pipeline.
- Automated testing across Python 3.10, 3.11, and 3.12.
- Automated dependency vulnerability scanning with pip-audit.
- CodeQL static application security testing.
- Dependabot dependency monitoring.

### Changed

- Updated project licensing and package metadata.
- Updated README with licensing, security, and contribution information.
- Extended Git ignore rules for sensitive local files and build artifacts.

### Security

- Hardened GitHub Actions using full-length commit SHA references.
- Restricted workflow permissions.
- Updated the minimum setuptools version to address identified vulnerabilities.
- Introduced automated security checks into the development lifecycle.

### Compatibility

- No changes to the existing command-line interface.
- No changes to the intrusion detection algorithms.
- No changes to the pretrained hybrid Random Forest model.
- Original research results remain unchanged.

## [1.0.0]

### Added

- SocketCAN-based CAN traffic acquisition.
- Controlled fuzzing, replay, and spoofing simulation.
- Stateful CAN feature extraction.
- Automated dataset generation.
- Ground-truth matching.
- Machine-learning training and evaluation pipelines.
- Two-stage Hybrid Random Forest intrusion detection.
- Pretrained production model.
- Real-time CAN intrusion detection.
- Event-level attack alerts.
- Command-line interface.
- Automated tests and technical documentation.

### Evaluation

- Final test corpus: 1,013,721 CAN frames across 8 captures.
- Accuracy: 96.59%.
- Macro F1-score: 93.46%.

### Known Limitations

- Developed and evaluated primarily in simulated CAN environments.
- Generalization to arbitrary real-world vehicle networks has not been established.
- The software is not certified for safety-critical production environments.