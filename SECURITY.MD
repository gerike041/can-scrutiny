# Security Policy

## Supported Versions

Security maintenance is focused on the latest official CAN Scrutiny release.

Older versions may not receive security updates.

## Reporting a Vulnerability

If you discover a security vulnerability, please report it privately to the repository owner using GitHub Private Vulnerability Reporting, when available.

Please include:

- A description of the vulnerability.
- The affected software version.
- The affected component.
- Steps required to reproduce the issue in an authorized test environment.
- Potential security impact.

Do not publish sensitive information, credentials, or unresolved vulnerability details in public issues.

## Authorized Use

CAN Scrutiny is intended for automotive cybersecurity research, education, and controlled testing.

Attack-generation functionality must only be used in isolated or explicitly authorized test environments.

CAN Scrutiny is a research-oriented intrusion detection system and is not certified for safety-critical automotive production environments.

## Machine-Learning Model Security

Only load pretrained models obtained from official CAN Scrutiny releases or generated in trusted local environments.

Serialized Python model files from untrusted sources may execute arbitrary code when loaded.

Verify release integrity before loading downloaded model artifacts.

## Official Distribution

Official CAN Scrutiny releases are distributed through:

https://github.com/gerike041/can-scrutiny/releases

Unofficial distributions are not maintained or endorsed by the project owner.