import csv
import math
import signal
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from can_scrutiny.experiments.runner import ExperimentRunner


class FakeCollector:
    """Fake subprocess used instead of the real CAN collector."""

    def __init__(self, command):
        self.command = command
        self.returncode = None

        capture_id = command[
            command.index("--capture-id") + 1
        ]

        output_directory = Path(
            command[
                command.index("--output-directory") + 1
            ]
        )

        output_directory.mkdir(
            parents=True,
            exist_ok=True,
        )

        raw_file = (
            output_directory
            / f"{capture_id}.csv"
        )

        raw_file.write_text(
            "fake raw capture\n"
        )

    def wait(self, timeout=None):
        if self.returncode is None:
            raise subprocess.TimeoutExpired(
                cmd=self.command,
                timeout=timeout,
            )

        return self.returncode

    def poll(self):
        return self.returncode

    def send_signal(self, sig):
        self.returncode = -sig

    def terminate(self):
        self.returncode = (
            -signal.SIGTERM
        )

    def kill(self):
        self.returncode = (
            -signal.SIGKILL
        )


class EarlyExitCollector:
    """Collector that terminates unexpectedly."""

    def __init__(self, command):
        self.command = command
        self.returncode = 2

    def wait(self, timeout=None):
        return self.returncode

    def poll(self):
        return self.returncode

    def send_signal(self, sig):
        pass

    def terminate(self):
        pass

    def kill(self):
        pass


def create_runner(tmp_path):
    return ExperimentRunner(
        raw_directory=(
            tmp_path / "raw"
        ),
        processed_directory=(
            tmp_path / "processed"
        ),
        ground_truth_directory=(
            tmp_path / "ground_truth"
        ),
        dataset_directory=(
            tmp_path / "datasets"
        ),
    )


def install_fake_pipeline(
    monkeypatch,
    runner,
):
    """Replace real subprocess execution with deterministic fake output."""

    commands = []

    monkeypatch.setattr(
        subprocess,
        "Popen",
        lambda command: FakeCollector(
            command
        ),
    )

    def fake_run_command(command):
        commands.append(
            command
        )

        if (
            len(command) >= 3
            and command[1] == "attack"
        ):
            attack_run_id = command[
                command.index(
                    "--attack-run-id"
                )
                + 1
            ]

            runner.ground_truth_directory.mkdir(
                parents=True,
                exist_ok=True,
            )

            (
                runner.ground_truth_directory
                / f"{attack_run_id}.csv"
            ).write_text(
                "fake ground truth\n"
            )

        elif (
            len(command) >= 2
            and command[1] == "features"
        ):
            source_file = Path(
                command[
                    command.index(
                        "--source-file"
                    )
                    + 1
                ]
            )

            output_directory = Path(
                command[
                    command.index(
                        "--output-directory"
                    )
                    + 1
                ]
            )

            output_directory.mkdir(
                parents=True,
                exist_ok=True,
            )

            output_file = (
                output_directory
                / (
                    f"{source_file.stem}"
                    "_features.csv"
                )
            )

            output_file.write_text(
                "fake features\n"
            )

        elif (
            len(command) >= 2
            and command[1] == "dataset"
        ):
            processed_file = Path(
                command[
                    command.index(
                        "--processed-file"
                    )
                    + 1
                ]
            )

            output_directory = Path(
                command[
                    command.index(
                        "--output-directory"
                    )
                    + 1
                ]
            )

            output_directory.mkdir(
                parents=True,
                exist_ok=True,
            )

            capture_stem = (
                processed_file.stem
            )

            if capture_stem.endswith(
                "_features"
            ):
                capture_stem = (
                    capture_stem[
                        :-len("_features")
                    ]
                )

            output_file = (
                output_directory
                / (
                    f"{capture_stem}"
                    "_dataset.csv"
                )
            )

            output_file.write_text(
                "fake dataset\n"
            )

    monkeypatch.setattr(
        runner,
        "_run_command",
        fake_run_command,
    )

    return commands


def create_replay_source(
    tmp_path,
    relative_times,
):
    path = (
        tmp_path
        / "replay_source.csv"
    )

    with path.open(
        "w",
        newline="",
    ) as csv_file:
        writer = csv.DictWriter(
            csv_file,
            fieldnames=[
                "relative_time",
            ],
        )

        writer.writeheader()

        for relative_time in (
            relative_times
        ):
            writer.writerow(
                {
                    "relative_time":
                        relative_time,
                }
            )

    return path


def test_run_normal_creates_complete_pipeline(
    tmp_path,
    monkeypatch,
):
    runner = create_runner(
        tmp_path
    )

    commands = install_fake_pipeline(
        monkeypatch,
        runner,
    )

    result = runner.run_normal(
        capture_id="normal_001",
        duration=0.1,
    )

    assert (
        result.capture_id
        == "normal_001"
    )

    assert (
        result.scenario
        == "normal"
    )

    assert result.raw_file.exists()
    assert result.processed_file.exists()
    assert result.dataset_file.exists()

    assert (
        result.ground_truth_files
        == ()
    )

    assert len(commands) == 2

    assert commands[0][1] == "features"
    assert commands[1][1] == "dataset"

    assert "--ground-truth" not in (
        commands[1]
    )


def test_run_fuzzing_creates_attack_and_ground_truth(
    tmp_path,
    monkeypatch,
):
    runner = create_runner(
        tmp_path
    )

    commands = install_fake_pipeline(
        monkeypatch,
        runner,
    )

    result = runner.run_fuzzing(
        capture_id="fuzzing_001",
        attack_run_id="fuzz_run_001",
        duration=5.0,
        attack_start=1.0,
        attack_duration=2.0,
        interval=0.5,
        seed=42,
    )

    assert (
        result.scenario
        == "fuzzing"
    )

    assert len(
        result.ground_truth_files
    ) == 1

    assert (
        result.ground_truth_files[0]
        == (
            runner.ground_truth_directory
            / "fuzz_run_001.csv"
        )
    )

    assert (
        result.ground_truth_files[0]
        .exists()
    )

    attack_command = commands[0]

    assert attack_command[1:3] == [
        "attack",
        "fuzzing",
    ]

    assert attack_command[
        attack_command.index(
            "--frame-count"
        )
        + 1
    ] == "4"

    assert attack_command[
        attack_command.index(
            "--seed"
        )
        + 1
    ] == "42"

    dataset_command = commands[-1]

    assert (
        "--ground-truth"
        in dataset_command
    )


def test_run_spoofing_builds_expected_attack_command(
    tmp_path,
    monkeypatch,
):
    runner = create_runner(
        tmp_path
    )

    commands = install_fake_pipeline(
        monkeypatch,
        runner,
    )

    runner.run_spoofing(
        capture_id="spoofing_001",
        attack_run_id="spoof_run_001",
        arbitration_id=0x244,
        data="FFFFFFFFFFFFFFFF",
        duration=5.0,
        attack_start=1.0,
        attack_duration=2.0,
        interval=0.5,
    )

    attack_command = commands[0]

    assert attack_command[1:3] == [
        "attack",
        "spoofing",
    ]

    assert attack_command[
        attack_command.index(
            "--arbitration-id"
        )
        + 1
    ] == "0x244"

    assert attack_command[
        attack_command.index(
            "--data"
        )
        + 1
    ] == "FFFFFFFFFFFFFFFF"

    assert attack_command[
        attack_command.index(
            "--frame-count"
        )
        + 1
    ] == "4"


def test_run_replay_builds_expected_attack_command(
    tmp_path,
    monkeypatch,
):
    source_file = (
        create_replay_source(
            tmp_path,
            [
                0.0,
                1.0,
                2.0,
            ],
        )
    )

    runner = create_runner(
        tmp_path
    )

    commands = install_fake_pipeline(
        monkeypatch,
        runner,
    )

    result = runner.run_replay(
        capture_id="replay_001",
        attack_run_id="replay_run_001",
        source_file=str(
            source_file
        ),
        duration=5.0,
        attack_start=1.0,
        speed=2.0,
    )

    attack_command = commands[0]

    assert attack_command[1:3] == [
        "attack",
        "replay",
    ]

    assert attack_command[
        attack_command.index(
            "--source-file"
        )
        + 1
    ] == str(
        source_file
    )

    assert attack_command[
        attack_command.index(
            "--speed"
        )
        + 1
    ] == "2.0"

    assert (
        result.ground_truth_files[0]
        .exists()
    )


def test_existing_output_file_is_rejected(
    tmp_path,
):
    runner = create_runner(
        tmp_path
    )

    runner.raw_directory.mkdir(
        parents=True
    )

    existing_file = (
        runner.raw_directory
        / "normal_001.csv"
    )

    existing_file.write_text(
        "existing"
    )

    with pytest.raises(
        RuntimeError
    ) as error:
        runner.run_normal(
            capture_id="normal_001",
            duration=1.0,
        )

    assert (
        "Experiment output already exists"
        in str(error.value)
    )


def test_existing_ground_truth_is_rejected(
    tmp_path,
):
    runner = create_runner(
        tmp_path
    )

    runner.ground_truth_directory.mkdir(
        parents=True
    )

    (
        runner.ground_truth_directory
        / "fuzz_run_001.csv"
    ).write_text(
        "existing"
    )

    with pytest.raises(
        RuntimeError
    ) as error:
        runner.run_fuzzing(
            capture_id="fuzzing_001",
            attack_run_id="fuzz_run_001",
            duration=5.0,
            attack_start=1.0,
            attack_duration=2.0,
        )

    assert (
        "Experiment output already exists"
        in str(error.value)
    )


def test_empty_capture_id_is_rejected(
    tmp_path,
):
    runner = create_runner(
        tmp_path
    )

    with pytest.raises(
        ValueError
    ) as error:
        runner.run_normal(
            capture_id="   ",
            duration=1.0,
        )

    assert (
        "capture_id cannot be empty"
        in str(error.value)
    )


@pytest.mark.parametrize(
    "invalid_duration",
    [
        0.0,
        -1.0,
        math.nan,
        math.inf,
    ],
)
def test_invalid_experiment_duration_is_rejected(
    tmp_path,
    invalid_duration,
):
    runner = create_runner(
        tmp_path
    )

    with pytest.raises(
        ValueError
    ):
        runner.run_normal(
            capture_id="normal_001",
            duration=invalid_duration,
        )


@pytest.mark.parametrize(
    "invalid_timeout",
    [
        0.0,
        -1.0,
        math.nan,
        math.inf,
    ],
)
def test_invalid_collector_stop_timeout_is_rejected(
    invalid_timeout,
):
    with pytest.raises(
        ValueError
    ):
        ExperimentRunner(
            collector_stop_timeout=(
                invalid_timeout
            )
        )


@pytest.mark.parametrize(
    "invalid_tolerance",
    [
        -0.001,
        math.nan,
        math.inf,
    ],
)
def test_invalid_timestamp_tolerance_is_rejected(
    invalid_tolerance,
):
    with pytest.raises(
        ValueError
    ):
        ExperimentRunner(
            timestamp_tolerance=(
                invalid_tolerance
            )
        )


def test_attack_must_fit_inside_experiment(
    tmp_path,
):
    runner = create_runner(
        tmp_path
    )

    with pytest.raises(
        ValueError
    ) as error:
        runner.run_fuzzing(
            capture_id="fuzzing_001",
            attack_run_id="fuzz_run_001",
            duration=10.0,
            attack_start=5.0,
            attack_duration=6.0,
        )

    assert (
        "Attack must fit completely"
        in str(error.value)
    )


def test_missing_replay_source_is_rejected(
    tmp_path,
):
    runner = create_runner(
        tmp_path
    )

    missing_file = (
        tmp_path
        / "missing.csv"
    )

    with pytest.raises(
        RuntimeError
    ) as error:
        runner.run_replay(
            capture_id="replay_001",
            attack_run_id="replay_run_001",
            source_file=str(
                missing_file
            ),
        )

    assert (
        "Replay source file does not exist"
        in str(error.value)
    )


@pytest.mark.parametrize(
    "invalid_speed",
    [
        0.0,
        -1.0,
        math.nan,
        math.inf,
    ],
)
def test_invalid_replay_speed_is_rejected(
    tmp_path,
    invalid_speed,
):
    source_file = (
        create_replay_source(
            tmp_path,
            [
                0.0,
                1.0,
            ],
        )
    )

    runner = create_runner(
        tmp_path
    )

    with pytest.raises(
        ValueError
    ):
        runner.run_replay(
            capture_id="replay_001",
            attack_run_id="replay_run_001",
            source_file=str(
                source_file
            ),
            speed=invalid_speed,
        )


def test_estimate_replay_duration(
    tmp_path,
):
    source_file = (
        create_replay_source(
            tmp_path,
            [
                1.0,
                1.5,
                3.5,
            ],
        )
    )

    duration = (
        ExperimentRunner
        ._estimate_replay_duration(
            source_file
        )
    )

    assert duration == pytest.approx(
        2.5
    )


def test_replay_source_without_relative_time_is_rejected(
    tmp_path,
):
    source_file = (
        tmp_path
        / "invalid.csv"
    )

    source_file.write_text(
        "timestamp,data\n"
        "1.0,AABB\n"
    )

    with pytest.raises(
        RuntimeError
    ) as error:
        (
            ExperimentRunner
            ._estimate_replay_duration(
                source_file
            )
        )

    assert (
        "relative_time column"
        in str(error.value)
    )


def test_empty_replay_source_is_rejected(
    tmp_path,
):
    source_file = (
        create_replay_source(
            tmp_path,
            []
        )
    )

    with pytest.raises(
        RuntimeError
    ) as error:
        (
            ExperimentRunner
            ._estimate_replay_duration(
                source_file
            )
        )

    assert (
        "does not contain any CAN frames"
        in str(error.value)
    )


def test_invalid_replay_relative_time_is_rejected(
    tmp_path,
):
    source_file = (
        create_replay_source(
            tmp_path,
            [
                0.0,
                "not-a-number",
            ],
        )
    )

    with pytest.raises(
        RuntimeError
    ) as error:
        (
            ExperimentRunner
            ._estimate_replay_duration(
                source_file
            )
        )

    assert (
        "Invalid relative_time"
        in str(error.value)
    )


def test_collector_early_exit_is_rejected(
    tmp_path,
    monkeypatch,
):
    runner = create_runner(
        tmp_path
    )

    monkeypatch.setattr(
        subprocess,
        "Popen",
        lambda command: (
            EarlyExitCollector(
                command
            )
        ),
    )

    with pytest.raises(
        RuntimeError
    ) as error:
        runner.run_normal(
            capture_id="normal_001",
            duration=1.0,
        )

    assert (
        "collector terminated unexpectedly"
        in str(error.value).lower()
    )


def test_failed_command_is_rejected(
    monkeypatch,
):
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda command, check: (
            SimpleNamespace(
                returncode=3
            )
        ),
    )

    with pytest.raises(
        RuntimeError
    ) as error:
        ExperimentRunner._run_command(
            [
                "can-scrutiny",
                "features",
            ]
        )

    assert (
        "exit code 3"
        in str(error.value)
    )


def test_collector_is_stopped_with_sigint():
    collector = FakeCollector(
        [
            "can-scrutiny",
            "collect",
            "--capture-id",
            "test",
            "--output-directory",
            "/tmp",
        ]
    )

    runner = ExperimentRunner()

    error = (
        runner._stop_collector(
            collector
        )
    )

    assert error is None

    assert (
        collector.returncode
        == -signal.SIGINT
    )