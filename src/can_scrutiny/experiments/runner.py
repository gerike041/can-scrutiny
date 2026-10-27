import csv
import math
import signal
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class ExperimentResult:
    """Files produced by one automated CAN experiment."""

    capture_id: str
    scenario: str
    raw_file: Path
    processed_file: Path
    dataset_file: Path
    ground_truth_files: tuple[Path, ...]


class ExperimentRunner:
    """Orchestrate CAN collection, attack generation and dataset creation."""

    SUPPORTED_SCENARIOS = {
        "normal",
        "fuzzing",
        "replay",
        "spoofing",
    }

    def __init__(
        self,
        raw_directory: str = "data/raw",
        processed_directory: str = "data/processed",
        ground_truth_directory: str = "data/ground_truth",
        dataset_directory: str = "data/datasets",
        command: str = "can-scrutiny",
        collector_stop_timeout: float = 5.0,
        timestamp_tolerance: float = 0.005,
    ):
        self.raw_directory = Path(
            raw_directory
        )

        self.processed_directory = Path(
            processed_directory
        )

        self.ground_truth_directory = Path(
            ground_truth_directory
        )

        self.dataset_directory = Path(
            dataset_directory
        )

        self.command = command

        if (
            not math.isfinite(
                collector_stop_timeout
            )
            or collector_stop_timeout <= 0
        ):
            raise ValueError(
                "collector_stop_timeout must be "
                "finite and greater than zero."
            )

        if (
            not math.isfinite(
                timestamp_tolerance
            )
            or timestamp_tolerance < 0
        ):
            raise ValueError(
                "timestamp_tolerance must be "
                "finite and non-negative."
            )

        self.collector_stop_timeout = (
            collector_stop_timeout
        )

        self.timestamp_tolerance = (
            timestamp_tolerance
        )

    def run_normal(
        self,
        capture_id: str,
        duration: float = 60.0,
        interface: str = "vcan0",
    ) -> ExperimentResult:
        """Run a normal-traffic experiment."""

        return self._run_experiment(
            capture_id=capture_id,
            scenario="normal",
            duration=duration,
            interface=interface,
            attack_start=None,
            attack_command=None,
            ground_truth_files=[],
        )

    def run_fuzzing(
        self,
        capture_id: str,
        attack_run_id: str,
        duration: float = 60.0,
        attack_start: float = 15.0,
        attack_duration: float = 30.0,
        interval: float = 0.01,
        interface: str = "vcan0",
        id_min: int = 0,
        id_max: int = 0x7FF,
        payload_length: int = 8,
        seed: int | None = None,
    ) -> ExperimentResult:
        """Run an automated fuzzing experiment."""

        self._validate_attack_window(
            duration=duration,
            attack_start=attack_start,
            attack_duration=attack_duration,
        )

        if (
            not math.isfinite(interval)
            or interval <= 0
        ):
            raise ValueError(
                "interval must be finite "
                "and greater than zero."
            )

        frame_count = max(
            1,
            int(
                attack_duration
                / interval
            ),
        )

        attack_command = [
            "attack",
            "fuzzing",
            "--interface",
            interface,
            "--capture-id",
            capture_id,
            "--attack-run-id",
            attack_run_id,
            "--frame-count",
            str(frame_count),
            "--interval",
            str(interval),
            "--id-min",
            hex(id_min),
            "--id-max",
            hex(id_max),
            "--payload-length",
            str(payload_length),
        ]

        if seed is not None:
            attack_command.extend(
                [
                    "--seed",
                    str(seed),
                ]
            )

        ground_truth_file = (
            self.ground_truth_directory
            / f"{attack_run_id}.csv"
        )

        return self._run_experiment(
            capture_id=capture_id,
            scenario="fuzzing",
            duration=duration,
            interface=interface,
            attack_start=attack_start,
            attack_command=attack_command,
            ground_truth_files=[
                ground_truth_file
            ],
        )

    def run_spoofing(
        self,
        capture_id: str,
        attack_run_id: str,
        arbitration_id: int,
        data: str,
        duration: float = 60.0,
        attack_start: float = 15.0,
        attack_duration: float = 30.0,
        interval: float = 0.1,
        interface: str = "vcan0",
    ) -> ExperimentResult:
        """Run an automated spoofing experiment."""

        self._validate_attack_window(
            duration=duration,
            attack_start=attack_start,
            attack_duration=attack_duration,
        )

        if (
            not math.isfinite(interval)
            or interval <= 0
        ):
            raise ValueError(
                "interval must be finite "
                "and greater than zero."
            )

        frame_count = max(
            1,
            int(
                attack_duration
                / interval
            ),
        )

        attack_command = [
            "attack",
            "spoofing",
            "--interface",
            interface,
            "--capture-id",
            capture_id,
            "--attack-run-id",
            attack_run_id,
            "--arbitration-id",
            hex(arbitration_id),
            "--data",
            data,
            "--frame-count",
            str(frame_count),
            "--interval",
            str(interval),
        ]

        ground_truth_file = (
            self.ground_truth_directory
            / f"{attack_run_id}.csv"
        )

        return self._run_experiment(
            capture_id=capture_id,
            scenario="spoofing",
            duration=duration,
            interface=interface,
            attack_start=attack_start,
            attack_command=attack_command,
            ground_truth_files=[
                ground_truth_file
            ],
        )

    def run_replay(
        self,
        capture_id: str,
        attack_run_id: str,
        source_file: str,
        duration: float = 60.0,
        attack_start: float = 15.0,
        speed: float = 1.0,
        interface: str = "vcan0",
    ) -> ExperimentResult:
        """Run an automated replay experiment."""

        source_path = Path(
            source_file
        )

        if not source_path.exists():
            raise RuntimeError(
                f"Replay source file does not exist: "
                f"{source_path}"
            )

        if (
            not math.isfinite(speed)
            or speed <= 0
        ):
            raise ValueError(
                "speed must be finite "
                "and greater than zero."
            )

        replay_duration = (
            self._estimate_replay_duration(
                source_path
            )
            / speed
        )

        self._validate_attack_window(
            duration=duration,
            attack_start=attack_start,
            attack_duration=replay_duration,
        )

        attack_command = [
            "attack",
            "replay",
            "--interface",
            interface,
            "--capture-id",
            capture_id,
            "--attack-run-id",
            attack_run_id,
            "--source-file",
            str(source_path),
            "--speed",
            str(speed),
        ]

        ground_truth_file = (
            self.ground_truth_directory
            / f"{attack_run_id}.csv"
        )

        return self._run_experiment(
            capture_id=capture_id,
            scenario="replay",
            duration=duration,
            interface=interface,
            attack_start=attack_start,
            attack_command=attack_command,
            ground_truth_files=[
                ground_truth_file
            ],
        )

    def _run_experiment(
        self,
        capture_id: str,
        scenario: str,
        duration: float,
        interface: str,
        attack_start: float | None,
        attack_command: list[str] | None,
        ground_truth_files: list[Path],
    ) -> ExperimentResult:
        """Run the complete experiment pipeline."""

        capture_id = (
            capture_id.strip()
        )

        if not capture_id:
            raise ValueError(
                "capture_id cannot be empty."
            )

        if (
            scenario
            not in self.SUPPORTED_SCENARIOS
        ):
            raise ValueError(
                f"Unsupported scenario: {scenario}"
            )

        if (
            not math.isfinite(duration)
            or duration <= 0
        ):
            raise ValueError(
                "duration must be finite "
                "and greater than zero."
            )

        if not interface.strip():
            raise ValueError(
                "interface cannot be empty."
            )

        raw_file = (
            self.raw_directory
            / f"{capture_id}.csv"
        )

        processed_file = (
            self.processed_directory
            / f"{capture_id}_features.csv"
        )

        dataset_file = (
            self.dataset_directory
            / f"{capture_id}_dataset.csv"
        )

        self._validate_output_paths(
            [
                raw_file,
                processed_file,
                dataset_file,
                *ground_truth_files,
            ]
        )

        collector_command = [
            self.command,
            "collect",
            "--interface",
            interface,
            "--capture-id",
            capture_id,
            "--scenario",
            scenario,
            "--output-directory",
            str(
                self.raw_directory
            ),
        ]

        collector = subprocess.Popen(
            collector_command
        )

        experiment_start = (
            time.monotonic()
        )

        experiment_error = None

        try:
            if attack_command is not None:
                if attack_start is None:
                    raise RuntimeError(
                        "attack_start is required "
                        "when an attack is configured."
                    )

                self._wait_while_collector_runs(
                    collector=collector,
                    duration=attack_start,
                )

                self._run_command(
                    [
                        self.command,
                        *attack_command,
                    ]
                )

            elapsed = (
                time.monotonic()
                - experiment_start
            )

            remaining = max(
                0.0,
                duration - elapsed,
            )

            self._wait_while_collector_runs(
                collector=collector,
                duration=remaining,
            )

        except Exception as error:
            experiment_error = error

        finally:
            stop_error = (
                self._stop_collector(
                    collector
                )
            )

        if experiment_error is not None:
            raise experiment_error

        if stop_error is not None:
            raise stop_error

        if not raw_file.exists():
            raise RuntimeError(
                "Collector completed but the raw "
                f"capture was not created: {raw_file}"
            )

        self._run_command(
            [
                self.command,
                "features",
                "--source-file",
                str(raw_file),
                "--output-directory",
                str(
                    self.processed_directory
                ),
            ]
        )

        if not processed_file.exists():
            raise RuntimeError(
                "Feature processing completed but "
                "the expected file was not created: "
                f"{processed_file}"
            )

        dataset_command = [
            self.command,
            "dataset",
            "--processed-file",
            str(processed_file),
            "--output-directory",
            str(
                self.dataset_directory
            ),
            "--timestamp-tolerance",
            str(
                self.timestamp_tolerance
            ),
        ]

        for ground_truth_file in (
            ground_truth_files
        ):
            if not ground_truth_file.exists():
                raise RuntimeError(
                    "Attack completed but the expected "
                    "Ground Truth file was not created: "
                    f"{ground_truth_file}"
                )

            dataset_command.extend(
                [
                    "--ground-truth",
                    str(
                        ground_truth_file
                    ),
                ]
            )

        self._run_command(
            dataset_command
        )

        if not dataset_file.exists():
            raise RuntimeError(
                "Dataset generation completed but "
                "the expected file was not created: "
                f"{dataset_file}"
            )

        return ExperimentResult(
            capture_id=capture_id,
            scenario=scenario,
            raw_file=raw_file,
            processed_file=processed_file,
            dataset_file=dataset_file,
            ground_truth_files=tuple(
                ground_truth_files
            ),
        )

    def _wait_while_collector_runs(
        self,
        collector: subprocess.Popen,
        duration: float,
    ) -> None:
        """Wait while ensuring the collector does not exit early."""

        if duration <= 0:
            return

        try:
            return_code = collector.wait(
                timeout=duration
            )

        except subprocess.TimeoutExpired:
            return

        raise RuntimeError(
            "CAN collector terminated unexpectedly "
            f"with exit code {return_code}."
        )

    def _stop_collector(
        self,
        collector: subprocess.Popen,
    ) -> RuntimeError | None:
        """Stop the collector gracefully."""

        if collector.poll() is not None:
            return None

        collector.send_signal(
            signal.SIGINT
        )

        try:
            return_code = collector.wait(
                timeout=(
                    self.collector_stop_timeout
                )
            )

        except subprocess.TimeoutExpired:
            collector.terminate()

            try:
                collector.wait(
                    timeout=2.0
                )

            except subprocess.TimeoutExpired:
                collector.kill()
                collector.wait()

            return RuntimeError(
                "CAN collector did not stop "
                "gracefully after SIGINT."
            )

        expected_codes = {
            0,
            130,
            -signal.SIGINT,
        }

        if (
            return_code
            not in expected_codes
        ):
            return RuntimeError(
                "CAN collector stopped with "
                f"unexpected exit code {return_code}."
            )

        return None

    @staticmethod
    def _run_command(
        command: list[str],
    ) -> None:
        """Run one CAN Scrutiny command."""

        completed = subprocess.run(
            command,
            check=False,
        )

        if completed.returncode != 0:
            raise RuntimeError(
                "Command failed with exit code "
                f"{completed.returncode}: "
                + " ".join(command)
            )

    @staticmethod
    def _validate_attack_window(
        duration: float,
        attack_start: float,
        attack_duration: float,
    ) -> None:
        """Validate attack timing inside an experiment."""

        values = (
            duration,
            attack_start,
            attack_duration,
        )

        if not all(
            math.isfinite(value)
            for value in values
        ):
            raise ValueError(
                "Experiment timing values "
                "must be finite."
            )

        if duration <= 0:
            raise ValueError(
                "duration must be greater than zero."
            )

        if attack_start < 0:
            raise ValueError(
                "attack_start cannot be negative."
            )

        if attack_duration <= 0:
            raise ValueError(
                "attack_duration must be "
                "greater than zero."
            )

        if (
            attack_start
            + attack_duration
            > duration
        ):
            raise ValueError(
                "Attack must fit completely inside "
                "the experiment duration."
            )

    @staticmethod
    def _validate_output_paths(
        paths: list[Path],
    ) -> None:
        """Prevent accidental experiment output overwrites."""

        for path in paths:
            if path.exists():
                raise RuntimeError(
                    "Experiment output already exists: "
                    f"{path}"
                )

    @staticmethod
    def _estimate_replay_duration(
        source_file: Path,
    ) -> float:
        """Estimate replay duration from raw capture relative times."""

        relative_times: list[
            float
        ] = []

        with source_file.open(
            newline="",
        ) as csv_file:
            reader = csv.DictReader(
                csv_file
            )

            if (
                reader.fieldnames is None
                or "relative_time"
                not in reader.fieldnames
            ):
                raise RuntimeError(
                    "Replay source file must contain "
                    "a relative_time column."
                )

            for row_number, row in enumerate(
                reader,
                start=2,
            ):
                try:
                    relative_time = float(
                        row["relative_time"]
                    )
                except (
                    TypeError,
                    ValueError,
                ) as error:
                    raise RuntimeError(
                        "Invalid relative_time in "
                        f"replay source at row {row_number}."
                    ) from error

                if not math.isfinite(
                    relative_time
                ):
                    raise RuntimeError(
                        "Replay relative_time "
                        "must be finite."
                    )

                relative_times.append(
                    relative_time
                )

        if not relative_times:
            raise RuntimeError(
                "Replay source file does not "
                "contain any CAN frames."
            )

        return max(
            0.0,
            relative_times[-1]
            - relative_times[0],
        )