import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

import can_scrutiny.cli as cli


from can_scrutiny.experiments.training_data import (
    CaptureSeriesPlan,
    TrainingDataCollectionResult,
    TrainingDataPlan,
)

from can_scrutiny.experiments.runner import (
    ExperimentResult,
)

# See if test can have a base class to prevent code repeate


def test_collect_parser_arguments():
    parser = cli.create_parser()

    args = parser.parse_args(
        [
            "collect",
            "--interface",
            "vcan1",
            "--capture-id",
            "normal_001",
            "--scenario",
            "normal",
            "--output-directory",
            "test-data",
        ]
    )

    assert args.command == "collect"
    assert args.interface == "vcan1"
    assert args.capture_id == "normal_001"
    assert args.scenario == "normal"
    assert args.output_directory == "test-data"


def test_collect_parser_defaults():
    parser = cli.create_parser()

    args = parser.parse_args(
        [
            "collect",
            "--capture-id",
            "normal_001",
            "--scenario",
            "normal",
        ]
    )

    assert args.interface == "vcan0"
    assert args.output_directory == "data/raw"


def test_invalid_scenario():
    parser = cli.create_parser()

    with pytest.raises(SystemExit):
        parser.parse_args(
            [
                "collect",
                "--capture-id",
                "test_001",
                "--scenario",
                "invalid",
            ]
        )


def test_main_starts_collector(monkeypatch):
    created = {}

    class FakeCollector:
        def __init__(
            self,
            interface,
            capture_id,
            scenario,
            output_directory,
        ):
            created["interface"] = interface
            created["capture_id"] = capture_id
            created["scenario"] = scenario
            created["output_directory"] = output_directory
            created["started"] = False

        def start(self):
            created["started"] = True

    monkeypatch.setattr(
        cli,
        "CANCollector",
        FakeCollector,
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "can-scrutiny",
            "collect",
            "--capture-id",
            "normal_001",
            "--scenario",
            "normal",
        ],
    )

    cli.main()

    assert created["interface"] == "vcan0"
    assert created["capture_id"] == "normal_001"
    assert created["scenario"] == "normal"
    assert created["output_directory"] == "data/raw"
    assert created["started"] is True


def test_runtime_error_is_user_friendly(
    monkeypatch,
    capsys,
):
    class FakeCollector:
        def __init__(
            self,
            interface,
            capture_id,
            scenario,
            output_directory,
        ):
            pass

        def start(self):
            raise RuntimeError("CAN interface 'vcan0' was not found.")

    monkeypatch.setattr(
        cli,
        "CANCollector",
        FakeCollector,
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "can-scrutiny",
            "collect",
            "--capture-id",
            "test_001",
            "--scenario",
            "normal",
        ],
    )

    with pytest.raises(SystemExit) as error:
        cli.main()

    assert error.value.code == 1

    captured = capsys.readouterr()

    assert "ERROR: CAN interface 'vcan0' was not found." in captured.err


def test_fuzzing_parser_arguments():
    parser = cli.create_parser()

    args = parser.parse_args(
        [
            "attack",
            "fuzzing",
            "--interface",
            "vcan1",
            "--capture-id",
            "fuzzing_001",
            "--attack-run-id",
            "fuzz_001",
            "--frame-count",
            "50",
            "--interval",
            "0.05",
            "--id-min",
            "0x123",
            "--id-max",
            "0x456",
            "--payload-length",
            "4",
            "--seed",
            "42",
        ]
    )

    assert args.command == "attack"
    assert args.attack_command == "fuzzing"

    assert args.interface == "vcan1"
    assert args.capture_id == "fuzzing_001"
    assert args.attack_run_id == "fuzz_001"

    assert args.frame_count == 50
    assert args.interval == 0.05
    assert args.id_min == 0x123
    assert args.id_max == 0x456
    assert args.payload_length == 4
    assert args.seed == 42


def test_fuzzing_parser_defaults():
    parser = cli.create_parser()

    args = parser.parse_args(
        [
            "attack",
            "fuzzing",
            "--capture-id",
            "fuzzing_001",
            "--attack-run-id",
            "fuzz_001",
        ]
    )

    assert args.interface == "vcan0"
    assert args.frame_count == 100
    assert args.interval == 0.01
    assert args.id_min == 0x000
    assert args.id_max == 0x7FF
    assert args.payload_length == 8
    assert args.seed is None


def test_main_executes_fuzzing_attack(
    monkeypatch,
):
    created = {}

    class FakeFuzzingAttack:
        def __init__(
            self,
            **kwargs,
        ):
            created["parameters"] = kwargs
            created["executed"] = False

        def execute(self):
            created["executed"] = True

    monkeypatch.setattr(
        cli,
        "FuzzingAttack",
        FakeFuzzingAttack,
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "can-scrutiny",
            "attack",
            "fuzzing",
            "--capture-id",
            "fuzzing_001",
            "--attack-run-id",
            "fuzz_001",
            "--frame-count",
            "25",
            "--seed",
            "42",
        ],
    )

    cli.main()

    assert created["executed"] is True

    assert created["parameters"] == {
        "interface": "vcan0",
        "capture_id": "fuzzing_001",
        "attack_run_id": "fuzz_001",
        "frame_count": 25,
        "interval": 0.01,
        "id_min": 0x000,
        "id_max": 0x7FF,
        "payload_length": 8,
        "seed": 42,
    }


def test_fuzzing_error_is_user_friendly(
    monkeypatch,
    capsys,
):
    class FakeFuzzingAttack:
        def __init__(
            self,
            **kwargs,
        ):
            pass

        def execute(self):
            raise RuntimeError("Fuzzing attack failed")

    monkeypatch.setattr(
        cli,
        "FuzzingAttack",
        FakeFuzzingAttack,
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "can-scrutiny",
            "attack",
            "fuzzing",
            "--capture-id",
            "fuzzing_001",
            "--attack-run-id",
            "fuzz_001",
        ],
    )

    with pytest.raises(SystemExit) as error:
        cli.main()

    captured = capsys.readouterr()

    assert error.value.code == 1

    assert "ERROR: Fuzzing attack failed" in captured.err


def test_replay_parser_arguments():
    parser = cli.create_parser()

    args = parser.parse_args(
        [
            "attack",
            "replay",
            "--interface",
            "vcan1",
            "--capture-id",
            "replay_test_001",
            "--attack-run-id",
            "replay_001",
            "--source-file",
            "data/raw/normal_001.csv",
            "--speed",
            "2.0",
        ]
    )

    assert args.command == "attack"
    assert args.attack_command == "replay"

    assert args.interface == "vcan1"
    assert args.capture_id == "replay_test_001"
    assert args.attack_run_id == "replay_001"
    assert args.source_file == "data/raw/normal_001.csv"
    assert args.speed == 2.0


def test_replay_parser_defaults():
    parser = cli.create_parser()

    args = parser.parse_args(
        [
            "attack",
            "replay",
            "--capture-id",
            "replay_test_001",
            "--attack-run-id",
            "replay_001",
            "--source-file",
            "data/raw/normal_001.csv",
        ]
    )

    assert args.interface == "vcan0"
    assert args.speed == 1.0


def test_main_executes_replay_attack(
    monkeypatch,
):
    created = {}

    class FakeReplayAttack:
        def __init__(
            self,
            **kwargs,
        ):
            created["parameters"] = kwargs
            created["executed"] = False

        def execute(self):
            created["executed"] = True

    monkeypatch.setattr(
        cli,
        "ReplayAttack",
        FakeReplayAttack,
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "can-scrutiny",
            "attack",
            "replay",
            "--capture-id",
            "replay_test_001",
            "--attack-run-id",
            "replay_001",
            "--source-file",
            "data/raw/normal_001.csv",
            "--speed",
            "2.0",
        ],
    )

    cli.main()

    assert created["executed"] is True

    assert created["parameters"] == {
        "interface": "vcan0",
        "capture_id": "replay_test_001",
        "attack_run_id": "replay_001",
        "source_file": ("data/raw/normal_001.csv"),
        "speed": 2.0,
    }


def test_replay_error_is_user_friendly(
    monkeypatch,
    capsys,
):
    class FakeReplayAttack:
        def __init__(
            self,
            **kwargs,
        ):
            pass

        def execute(self):
            raise RuntimeError("Replay attack failed")

    monkeypatch.setattr(
        cli,
        "ReplayAttack",
        FakeReplayAttack,
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "can-scrutiny",
            "attack",
            "replay",
            "--capture-id",
            "replay_test_001",
            "--attack-run-id",
            "replay_001",
            "--source-file",
            "data/raw/normal_001.csv",
        ],
    )

    with pytest.raises(SystemExit) as error:
        cli.main()

    captured = capsys.readouterr()

    assert error.value.code == 1

    assert "ERROR: Replay attack failed" in captured.err


def test_spoofing_parser_arguments():
    parser = cli.create_parser()

    args = parser.parse_args(
        [
            "attack",
            "spoofing",
            "--interface",
            "vcan1",
            "--capture-id",
            "spoofing_test_001",
            "--attack-run-id",
            "spoof_001",
            "--arbitration-id",
            "0x244",
            "--data",
            "AABBCCDD",
            "--frame-count",
            "25",
            "--interval",
            "0.05",
            "--extended-id",
        ]
    )

    assert args.command == "attack"
    assert args.attack_command == "spoofing"

    assert args.interface == "vcan1"
    assert args.capture_id == "spoofing_test_001"
    assert args.attack_run_id == "spoof_001"

    assert args.arbitration_id == 0x244
    assert args.data == bytes.fromhex("AABBCCDD")
    assert args.frame_count == 25
    assert args.interval == 0.05
    assert args.extended_id is True


def test_spoofing_parser_defaults():
    parser = cli.create_parser()

    args = parser.parse_args(
        [
            "attack",
            "spoofing",
            "--capture-id",
            "spoofing_test_001",
            "--attack-run-id",
            "spoof_001",
            "--arbitration-id",
            "0x244",
            "--data",
            "11223344",
        ]
    )

    assert args.interface == "vcan0"
    assert args.frame_count == 100
    assert args.interval == 0.01
    assert args.extended_id is False

    assert args.arbitration_id == 0x244
    assert args.data == bytes.fromhex("11223344")


def test_main_executes_spoofing_attack(
    monkeypatch,
):
    created = {}

    class FakeSpoofingAttack:
        def __init__(
            self,
            **kwargs,
        ):
            created["parameters"] = kwargs
            created["executed"] = False

        def execute(self):
            created["executed"] = True

    monkeypatch.setattr(
        cli,
        "SpoofingAttack",
        FakeSpoofingAttack,
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "can-scrutiny",
            "attack",
            "spoofing",
            "--capture-id",
            "spoofing_test_001",
            "--attack-run-id",
            "spoof_001",
            "--arbitration-id",
            "0x244",
            "--data",
            "AABBCCDD",
            "--frame-count",
            "10",
            "--interval",
            "0.1",
        ],
    )

    cli.main()

    assert created["executed"] is True

    assert created["parameters"] == {
        "interface": "vcan0",
        "capture_id": "spoofing_test_001",
        "attack_run_id": "spoof_001",
        "arbitration_id": 0x244,
        "payload": bytes.fromhex("AABBCCDD"),
        "frame_count": 10,
        "interval": 0.1,
        "is_extended_id": False,
    }


def test_spoofing_error_is_user_friendly(
    monkeypatch,
    capsys,
):
    class FakeSpoofingAttack:
        def __init__(
            self,
            **kwargs,
        ):
            pass

        def execute(self):
            raise RuntimeError("Spoofing attack failed")

    monkeypatch.setattr(
        cli,
        "SpoofingAttack",
        FakeSpoofingAttack,
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "can-scrutiny",
            "attack",
            "spoofing",
            "--capture-id",
            "spoofing_test_001",
            "--attack-run-id",
            "spoof_001",
            "--arbitration-id",
            "0x244",
            "--data",
            "AABBCCDD",
        ],
    )

    with pytest.raises(SystemExit) as error:
        cli.main()

    captured = capsys.readouterr()

    assert error.value.code == 1

    assert "ERROR: Spoofing attack failed" in captured.err


def test_spoofing_parser_rejects_invalid_hex_data():
    parser = cli.create_parser()

    with pytest.raises(SystemExit) as error:
        parser.parse_args(
            [
                "attack",
                "spoofing",
                "--capture-id",
                "spoofing_test_001",
                "--attack-run-id",
                "spoof_001",
                "--arbitration-id",
                "0x244",
                "--data",
                "GGHH",
            ]
        )

    assert error.value.code == 2


def test_main_runs_setup_vcan(
    monkeypatch,
):
    called = {}

    def fake_setup_vcan(
        interface,
    ):
        called["interface"] = interface

    monkeypatch.setattr(
        cli,
        "setup_vcan",
        fake_setup_vcan,
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "can-scrutiny",
            "setup-vcan",
        ],
    )

    cli.main()

    assert called["interface"] == "vcan0"


def test_features_parser_arguments():
    parser = cli.create_parser()

    args = parser.parse_args(
        [
            "features",
            "--source-file",
            "data/raw/manual_test_002.csv",
            "--output-directory",
            "results/features",
            "--output-file",
            "results/features/custom.csv",
        ]
    )

    assert args.command == "features"
    assert args.source_file == "data/raw/manual_test_002.csv"
    assert args.output_directory == "results/features"
    assert args.output_file == "results/features/custom.csv"


def test_features_parser_defaults():
    parser = cli.create_parser()

    args = parser.parse_args(
        [
            "features",
            "--source-file",
            "data/raw/manual_test_002.csv",
        ]
    )

    assert args.source_file == "data/raw/manual_test_002.csv"
    assert args.output_directory == "data/processed"
    assert args.output_file is None


def test_main_executes_feature_processor(
    monkeypatch,
):
    created = {}

    class FakeFeatureProcessor:
        def __init__(
            self,
            **kwargs,
        ):
            created["parameters"] = kwargs
            created["processed"] = False

        def process_file(
            self,
            source_file,
            output_file=None,
        ):
            created["processed"] = True
            created["source_file"] = source_file
            created["output_file"] = output_file

            return "data/processed/" "manual_test_002_features.csv"

    monkeypatch.setattr(
        cli,
        "FeatureProcessor",
        FakeFeatureProcessor,
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "can-scrutiny",
            "features",
            "--source-file",
            "data/raw/manual_test_002.csv",
        ],
    )

    cli.main()

    assert created["parameters"] == {
        "output_directory": "data/processed",
    }

    assert created["processed"] is True

    assert created["source_file"] == "data/raw/manual_test_002.csv"

    assert created["output_file"] is None


def test_main_passes_custom_feature_output_options(
    monkeypatch,
):
    created = {}

    class FakeFeatureProcessor:
        def __init__(
            self,
            **kwargs,
        ):
            created["parameters"] = kwargs

        def process_file(
            self,
            source_file,
            output_file=None,
        ):
            created["source_file"] = source_file
            created["output_file"] = output_file

            return "results/features/custom.csv"

    monkeypatch.setattr(
        cli,
        "FeatureProcessor",
        FakeFeatureProcessor,
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "can-scrutiny",
            "features",
            "--source-file",
            "data/raw/manual_test_002.csv",
            "--output-directory",
            "results/features",
            "--output-file",
            "results/features/custom.csv",
        ],
    )

    cli.main()

    assert created["parameters"] == {
        "output_directory": "results/features",
    }

    assert created["source_file"] == ("data/raw/manual_test_002.csv")

    assert created["output_file"] == ("results/features/custom.csv")


def test_feature_processing_error_is_user_friendly(
    monkeypatch,
    capsys,
):
    class FakeFeatureProcessor:
        def __init__(
            self,
            **kwargs,
        ):
            pass

        def process_file(
            self,
            source_file,
            output_file=None,
        ):
            raise RuntimeError("Feature extraction failed")

    monkeypatch.setattr(
        cli,
        "FeatureProcessor",
        FakeFeatureProcessor,
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "can-scrutiny",
            "features",
            "--source-file",
            "data/raw/manual_test_002.csv",
        ],
    )

    with pytest.raises(SystemExit) as error:
        cli.main()

    captured = capsys.readouterr()

    assert error.value.code == 1

    assert "ERROR: Feature extraction failed" in captured.err


def test_dataset_parser_arguments():
    parser = cli.create_parser()

    args = parser.parse_args(
        [
            "dataset",
            "--processed-file",
            "data/processed/capture_001_features.csv",
            "--ground-truth",
            "data/ground_truth/fuzz_001.csv",
            "--ground-truth",
            "data/ground_truth/spoof_001.csv",
            "--output-directory",
            "results/datasets",
            "--output-file",
            "results/datasets/custom.csv",
            "--timestamp-tolerance",
            "0.01",
        ]
    )

    assert args.command == "dataset"

    assert args.processed_file == ("data/processed/" "capture_001_features.csv")

    assert args.ground_truth == [
        "data/ground_truth/fuzz_001.csv",
        "data/ground_truth/spoof_001.csv",
    ]

    assert args.output_directory == ("results/datasets")

    assert args.output_file == ("results/datasets/custom.csv")

    assert args.timestamp_tolerance == pytest.approx(0.01)


def test_dataset_parser_defaults():
    parser = cli.create_parser()

    args = parser.parse_args(
        [
            "dataset",
            "--processed-file",
            "data/processed/normal_001_features.csv",
        ]
    )

    assert args.processed_file == ("data/processed/" "normal_001_features.csv")

    assert args.ground_truth is None

    assert args.output_directory == ("data/datasets")

    assert args.output_file is None

    assert args.timestamp_tolerance == pytest.approx(0.005)


def test_main_executes_dataset_builder(
    monkeypatch,
):
    created = {}

    class FakeDatasetBuilder:
        def __init__(
            self,
            **kwargs,
        ):
            created["parameters"] = kwargs
            created["built"] = False

        def build(
            self,
            processed_file,
            ground_truth_files=None,
            output_file=None,
        ):
            created["built"] = True

            created["processed_file"] = processed_file

            created["ground_truth_files"] = ground_truth_files

            created["output_file"] = output_file

            return "data/datasets/" "capture_001_dataset.csv"

    monkeypatch.setattr(
        cli,
        "DatasetBuilder",
        FakeDatasetBuilder,
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "can-scrutiny",
            "dataset",
            "--processed-file",
            "data/processed/capture_001_features.csv",
        ],
    )

    cli.main()

    assert created["parameters"] == {
        "output_directory": "data/datasets",
        "timestamp_tolerance": 0.005,
    }

    assert created["built"] is True

    assert created["processed_file"] == ("data/processed/" "capture_001_features.csv")

    assert created["ground_truth_files"] is None

    assert created["output_file"] is None


def test_main_passes_ground_truth_files_to_dataset_builder(
    monkeypatch,
):
    created = {}

    class FakeDatasetBuilder:
        def __init__(
            self,
            **kwargs,
        ):
            created["parameters"] = kwargs

        def build(
            self,
            processed_file,
            ground_truth_files=None,
            output_file=None,
        ):
            created["processed_file"] = processed_file

            created["ground_truth_files"] = ground_truth_files

            created["output_file"] = output_file

            return "data/datasets/" "capture_001_dataset.csv"

    monkeypatch.setattr(
        cli,
        "DatasetBuilder",
        FakeDatasetBuilder,
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "can-scrutiny",
            "dataset",
            "--processed-file",
            "data/processed/capture_001_features.csv",
            "--ground-truth",
            "data/ground_truth/fuzz_001.csv",
            "--ground-truth",
            "data/ground_truth/spoof_001.csv",
        ],
    )

    cli.main()

    assert created["ground_truth_files"] == [
        "data/ground_truth/fuzz_001.csv",
        "data/ground_truth/spoof_001.csv",
    ]


def test_main_passes_custom_dataset_options(
    monkeypatch,
):
    created = {}

    class FakeDatasetBuilder:
        def __init__(
            self,
            **kwargs,
        ):
            created["parameters"] = kwargs

        def build(
            self,
            processed_file,
            ground_truth_files=None,
            output_file=None,
        ):
            created["processed_file"] = processed_file

            created["ground_truth_files"] = ground_truth_files

            created["output_file"] = output_file

            return "results/datasets/custom.csv"

    monkeypatch.setattr(
        cli,
        "DatasetBuilder",
        FakeDatasetBuilder,
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "can-scrutiny",
            "dataset",
            "--processed-file",
            "data/processed/capture_001_features.csv",
            "--output-directory",
            "results/datasets",
            "--output-file",
            "results/datasets/custom.csv",
            "--timestamp-tolerance",
            "0.01",
        ],
    )

    cli.main()

    assert created["parameters"] == {
        "output_directory": "results/datasets",
        "timestamp_tolerance": 0.01,
    }

    assert created["output_file"] == ("results/datasets/custom.csv")


def test_dataset_generation_error_is_user_friendly(
    monkeypatch,
    capsys,
):
    class FakeDatasetBuilder:
        def __init__(
            self,
            **kwargs,
        ):
            pass

        def build(
            self,
            processed_file,
            ground_truth_files=None,
            output_file=None,
        ):
            raise RuntimeError("Dataset generation failed")

    monkeypatch.setattr(
        cli,
        "DatasetBuilder",
        FakeDatasetBuilder,
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "can-scrutiny",
            "dataset",
            "--processed-file",
            "data/processed/capture_001_features.csv",
        ],
    )

    with pytest.raises(SystemExit) as error:
        cli.main()

    captured = capsys.readouterr()

    assert error.value.code == 1

    assert "ERROR: Dataset generation failed" in captured.err


def test_invalid_dataset_timestamp_tolerance_is_user_friendly(
    monkeypatch,
    capsys,
):
    class FakeDatasetBuilder:
        def __init__(
            self,
            **kwargs,
        ):
            raise ValueError("timestamp_tolerance cannot be negative.")

    monkeypatch.setattr(
        cli,
        "DatasetBuilder",
        FakeDatasetBuilder,
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "can-scrutiny",
            "dataset",
            "--processed-file",
            "data/processed/capture_001_features.csv",
            "--timestamp-tolerance",
            "-0.01",
        ],
    )

    with pytest.raises(SystemExit) as error:
        cli.main()

    captured = capsys.readouterr()

    assert error.value.code == 1

    assert "ERROR: timestamp_tolerance " "cannot be negative." in captured.err


def create_experiment_result(
    capture_id,
    scenario,
    ground_truth_files=(),
):
    return SimpleNamespace(
        capture_id=capture_id,
        scenario=scenario,
        raw_file=Path(f"data/raw/{capture_id}.csv"),
        processed_file=Path("data/processed/" f"{capture_id}_features.csv"),
        dataset_file=Path("data/datasets/" f"{capture_id}_dataset.csv"),
        ground_truth_files=tuple(ground_truth_files),
    )


class FakeExperimentRunner:
    def __init__(self):
        self.calls = []

    def run_normal(
        self,
        **kwargs,
    ):
        self.calls.append(
            (
                "normal",
                kwargs,
            )
        )

        return create_experiment_result(
            capture_id=kwargs["capture_id"],
            scenario="normal",
        )

    def run_fuzzing(
        self,
        **kwargs,
    ):
        self.calls.append(
            (
                "fuzzing",
                kwargs,
            )
        )

        return create_experiment_result(
            capture_id=kwargs["capture_id"],
            scenario="fuzzing",
            ground_truth_files=[
                Path("data/ground_truth/" f"{kwargs['attack_run_id']}.csv")
            ],
        )

    def run_replay(
        self,
        **kwargs,
    ):
        self.calls.append(
            (
                "replay",
                kwargs,
            )
        )

        return create_experiment_result(
            capture_id=kwargs["capture_id"],
            scenario="replay",
            ground_truth_files=[
                Path("data/ground_truth/" f"{kwargs['attack_run_id']}.csv")
            ],
        )

    def run_spoofing(
        self,
        **kwargs,
    ):
        self.calls.append(
            (
                "spoofing",
                kwargs,
            )
        )

        return create_experiment_result(
            capture_id=kwargs["capture_id"],
            scenario="spoofing",
            ground_truth_files=[
                Path("data/ground_truth/" f"{kwargs['attack_run_id']}.csv")
            ],
        )


def install_fake_experiment_runner(
    monkeypatch,
):
    runner = FakeExperimentRunner()

    constructor_arguments = []

    def fake_constructor(
        **kwargs,
    ):
        constructor_arguments.append(kwargs)

        return runner

    monkeypatch.setattr(
        cli,
        "ExperimentRunner",
        fake_constructor,
    )

    return (
        runner,
        constructor_arguments,
    )


def test_experiment_normal_cli(
    monkeypatch,
    capsys,
):
    (
        runner,
        constructor_arguments,
    ) = install_fake_experiment_runner(monkeypatch)

    monkeypatch.setattr(
        "sys.argv",
        [
            "can-scrutiny",
            "experiment",
            "normal",
            "--capture-id",
            "normal_001",
        ],
    )

    cli.main()

    assert len(constructor_arguments) == 1

    assert constructor_arguments[0] == {
        "raw_directory": "data/raw",
        "processed_directory": "data/processed",
        "ground_truth_directory": "data/ground_truth",
        "dataset_directory": "data/datasets",
        "timestamp_tolerance": 0.005,
    }

    assert runner.calls == [
        (
            "normal",
            {
                "capture_id": "normal_001",
                "duration": 60.0,
                "interface": "vcan0",
            },
        )
    ]

    output = capsys.readouterr().out

    assert "Experiment completed successfully." in output

    assert "normal_001_dataset.csv" in output


def test_experiment_fuzzing_cli(
    monkeypatch,
):
    (
        runner,
        _,
    ) = install_fake_experiment_runner(monkeypatch)

    monkeypatch.setattr(
        "sys.argv",
        [
            "can-scrutiny",
            "experiment",
            "fuzzing",
            "--capture-id",
            "fuzzing_001",
            "--attack-run-id",
            "fuzz_run_001",
            "--interface",
            "vcan1",
            "--duration",
            "90",
            "--attack-start",
            "20",
            "--attack-duration",
            "40",
            "--interval",
            "0.02",
            "--id-min",
            "0x100",
            "--id-max",
            "0x200",
            "--payload-length",
            "6",
            "--seed",
            "123",
        ],
    )

    cli.main()

    assert runner.calls == [
        (
            "fuzzing",
            {
                "capture_id": "fuzzing_001",
                "attack_run_id": "fuzz_run_001",
                "duration": 90.0,
                "attack_start": 20.0,
                "attack_duration": 40.0,
                "interval": 0.02,
                "interface": "vcan1",
                "id_min": 0x100,
                "id_max": 0x200,
                "payload_length": 6,
                "seed": 123,
            },
        )
    ]


def test_experiment_replay_cli(
    monkeypatch,
):
    (
        runner,
        _,
    ) = install_fake_experiment_runner(monkeypatch)

    monkeypatch.setattr(
        "sys.argv",
        [
            "can-scrutiny",
            "experiment",
            "replay",
            "--capture-id",
            "replay_001",
            "--attack-run-id",
            "replay_run_001",
            "--source-file",
            "data/raw/normal_001.csv",
            "--duration",
            "80",
            "--attack-start",
            "10",
            "--speed",
            "2.0",
        ],
    )

    cli.main()

    assert runner.calls == [
        (
            "replay",
            {
                "capture_id": "replay_001",
                "attack_run_id": "replay_run_001",
                "source_file": "data/raw/normal_001.csv",
                "duration": 80.0,
                "attack_start": 10.0,
                "speed": 2.0,
                "interface": "vcan0",
            },
        )
    ]


def test_experiment_spoofing_cli(
    monkeypatch,
):
    (
        runner,
        _,
    ) = install_fake_experiment_runner(monkeypatch)

    monkeypatch.setattr(
        "sys.argv",
        [
            "can-scrutiny",
            "experiment",
            "spoofing",
            "--capture-id",
            "spoofing_001",
            "--attack-run-id",
            "spoof_run_001",
            "--arbitration-id",
            "0x244",
            "--data",
            "FFFFFFFFFFFFFFFF",
            "--duration",
            "60",
            "--attack-start",
            "15",
            "--attack-duration",
            "30",
            "--interval",
            "0.1",
        ],
    )

    cli.main()

    assert runner.calls == [
        (
            "spoofing",
            {
                "capture_id": "spoofing_001",
                "attack_run_id": "spoof_run_001",
                "arbitration_id": 0x244,
                "data": "FFFFFFFFFFFFFFFF",
                "duration": 60.0,
                "attack_start": 15.0,
                "attack_duration": 30.0,
                "interval": 0.1,
                "interface": "vcan0",
            },
        )
    ]


@pytest.mark.parametrize(
    "exception",
    [
        RuntimeError("experiment failed"),
        ValueError("invalid experiment"),
    ],
)
def test_experiment_cli_errors_are_user_friendly(
    monkeypatch,
    capsys,
    exception,
):
    class FailingRunner:
        def run_normal(
            self,
            **kwargs,
        ):
            raise exception

    monkeypatch.setattr(
        cli,
        "ExperimentRunner",
        lambda **kwargs: (FailingRunner()),
    )

    monkeypatch.setattr(
        "sys.argv",
        [
            "can-scrutiny",
            "experiment",
            "normal",
            "--capture-id",
            "normal_001",
        ],
    )

    with pytest.raises(SystemExit) as error:
        cli.main()

    assert error.value.code == 1

    captured = capsys.readouterr()

    assert "ERROR:" in (captured.err)

    assert str(exception) in captured.err


def test_experiment_requires_subcommand(
    monkeypatch,
):
    monkeypatch.setattr(
        "sys.argv",
        [
            "can-scrutiny",
            "experiment",
        ],
    )

    with pytest.raises(SystemExit) as error:
        cli.main()

    assert error.value.code == 2


class FakeLoadedTrainingDataConfig:
    def __init__(self) -> None:
        self.interface = "vcan0"

        self.plan = TrainingDataPlan(
            normal=CaptureSeriesPlan(
                prefix="normal",
                capture_count=2,
                duration=60.0,
            ),
            replay_sources=CaptureSeriesPlan(
                prefix="replay_source",
                capture_count=2,
                duration=20.0,
            ),
        )


class FakeTrainingDataConfigLoader:
    loaded_paths: list[Path] = []

    def load(
        self,
        config_path: Path,
    ) -> FakeLoadedTrainingDataConfig:
        self.loaded_paths.append(config_path)

        return FakeLoadedTrainingDataConfig()


class FakeTrainingDataRunner:
    created_interfaces: list[str] = []

    received_plans: list[TrainingDataPlan] = []

    received_callbacks: list = []

    received_resume_values: list[bool] = []

    def __init__(
        self,
        experiment_runner,
        interface: str = "vcan0",
        before_capture=None,
    ) -> None:
        self.created_interfaces.append(interface)

        self.received_callbacks.append(before_capture)

    def run_initial_collection(
        self,
        plan: TrainingDataPlan,
        *,
        resume: bool = False,
    ) -> TrainingDataCollectionResult:
        self.received_plans.append(plan)

        self.received_resume_values.append(resume)

        return TrainingDataCollectionResult(
            normal=(),
            replay_sources=(),
        )


def test_training_data_parser_non_interactive():
    parser = cli.create_parser()

    args = parser.parse_args(
        [
            "training-data",
            "--config",
            "config/training-data.yaml",
            "--non-interactive",
        ]
    )

    assert args.command == "training-data"

    assert args.non_interactive is True


def test_training_data_parser_is_interactive_by_default():
    parser = cli.create_parser()

    args = parser.parse_args(
        [
            "training-data",
            "--config",
            "config/training-data.yaml",
        ]
    )

    assert args.command == "training-data"

    assert args.non_interactive is False


def test_cli_training_data_runs_collection(
    monkeypatch,
    capsys,
):
    FakeTrainingDataConfigLoader.loaded_paths.clear()

    FakeTrainingDataRunner.created_interfaces.clear()

    FakeTrainingDataRunner.received_plans.clear()

    FakeTrainingDataRunner.received_callbacks.clear()

    monkeypatch.setattr(
        cli,
        "TrainingDataConfigLoader",
        FakeTrainingDataConfigLoader,
    )

    monkeypatch.setattr(
        cli,
        "TrainingDataRunner",
        FakeTrainingDataRunner,
    )

    monkeypatch.setattr(
        cli,
        "ExperimentRunner",
        lambda: object(),
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "can-scrutiny",
            "training-data",
            "--config",
            "config/training-data.yaml",
        ],
    )

    cli.main()

    assert FakeTrainingDataConfigLoader.loaded_paths == [
        Path("config/training-data.yaml")
    ]

    assert FakeTrainingDataRunner.created_interfaces == ["vcan0"]

    assert len(FakeTrainingDataRunner.received_plans) == 1

    assert FakeTrainingDataRunner.received_callbacks == [
        cli.prompt_for_activity_profile
    ]

    captured = capsys.readouterr()

    assert "Training-data collection " "completed successfully." in captured.out

    assert "Normal captures: 0" in captured.out

    assert "Replay-source captures: 0" in captured.out

    assert "Fuzzing captures: 0" in captured.out

    assert "Spoofing captures: 0" in captured.out

    assert "Replay captures: 0" in captured.out


def test_cli_training_data_non_interactive_disables_prompt(
    monkeypatch,
):
    FakeTrainingDataRunner.received_callbacks.clear()

    monkeypatch.setattr(
        cli,
        "TrainingDataConfigLoader",
        FakeTrainingDataConfigLoader,
    )

    monkeypatch.setattr(
        cli,
        "TrainingDataRunner",
        FakeTrainingDataRunner,
    )

    monkeypatch.setattr(
        cli,
        "ExperimentRunner",
        lambda: object(),
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "can-scrutiny",
            "training-data",
            "--config",
            "config/training-data.yaml",
            "--non-interactive",
        ],
    )

    cli.main()

    assert FakeTrainingDataRunner.received_callbacks == [None]


def test_cli_training_data_requires_config(
    monkeypatch,
):
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "can-scrutiny",
            "training-data",
        ],
    )

    with pytest.raises(SystemExit) as error:
        cli.main()

    assert error.value.code == 2


def make_fake_experiment_result(
    capture_id: str,
    scenario: str,
) -> ExperimentResult:
    return ExperimentResult(
        capture_id=capture_id,
        scenario=scenario,
        raw_file=Path(f"data/raw/{capture_id}.csv"),
        processed_file=Path("data/processed/" f"{capture_id}_features.csv"),
        dataset_file=Path("data/datasets/" f"{capture_id}_dataset.csv"),
        ground_truth_files=(),
    )


class FailingTrainingDataConfigLoader:
    def load(
        self,
        config_path: Path,
    ):
        raise ValueError("Invalid training-data configuration.")


def test_cli_training_data_reports_config_error(
    monkeypatch,
    capsys,
):
    monkeypatch.setattr(
        cli,
        "TrainingDataConfigLoader",
        FailingTrainingDataConfigLoader,
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "can-scrutiny",
            "training-data",
            "--config",
            "invalid.yaml",
        ],
    )

    with pytest.raises(SystemExit) as error:
        cli.main()

    assert error.value.code == 1

    captured = capsys.readouterr()

    assert "ERROR: Invalid training-data " "configuration." in captured.err


class MissingTrainingDataConfigLoader:
    def load(
        self,
        config_path: Path,
    ):
        raise FileNotFoundError(
            "Training-data config does not exist: " f"{config_path}"
        )


def test_cli_training_data_reports_missing_config(
    monkeypatch,
    capsys,
):
    monkeypatch.setattr(
        cli,
        "TrainingDataConfigLoader",
        MissingTrainingDataConfigLoader,
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "can-scrutiny",
            "training-data",
            "--config",
            "missing.yaml",
        ],
    )

    with pytest.raises(SystemExit) as error:
        cli.main()

    assert error.value.code == 1

    captured = capsys.readouterr()

    assert "ERROR: Training-data config " "does not exist: missing.yaml" in captured.err


class PopulatedFakeTrainingDataRunner:
    def __init__(
        self,
        experiment_runner,
        interface: str = "vcan0",
        before_capture=None,
    ) -> None:
        pass

    def run_initial_collection(
        self,
        plan: TrainingDataPlan,
        *,
        resume: bool = False,
    ) -> TrainingDataCollectionResult:
        return TrainingDataCollectionResult(
            normal=(
                make_fake_experiment_result(
                    "normal_001",
                    "normal",
                ),
            ),
            replay_sources=(
                make_fake_experiment_result(
                    "replay_source_001",
                    "normal",
                ),
            ),
            fuzzing=(
                make_fake_experiment_result(
                    "fuzzing_001",
                    "fuzzing",
                ),
                make_fake_experiment_result(
                    "fuzzing_002",
                    "fuzzing",
                ),
            ),
            spoofing=(
                make_fake_experiment_result(
                    "spoofing_001",
                    "spoofing",
                ),
            ),
            replay=(
                make_fake_experiment_result(
                    "replay_001",
                    "replay",
                ),
            ),
        )


def test_cli_training_data_prints_collection_counts(
    monkeypatch,
    capsys,
):
    monkeypatch.setattr(
        cli,
        "TrainingDataConfigLoader",
        FakeTrainingDataConfigLoader,
    )

    monkeypatch.setattr(
        cli,
        "TrainingDataRunner",
        PopulatedFakeTrainingDataRunner,
    )

    monkeypatch.setattr(
        cli,
        "ExperimentRunner",
        lambda: object(),
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "can-scrutiny",
            "training-data",
            "--config",
            "config/training-data.yaml",
            "--non-interactive",
        ],
    )

    cli.main()

    captured = capsys.readouterr()

    assert "Normal captures: 1" in captured.out

    assert "Replay-source captures: 1" in captured.out

    assert "Fuzzing captures: 2" in captured.out

    assert "Spoofing captures: 1" in captured.out

    assert "Replay captures: 1" in captured.out


def test_training_data_parser_validate():
    parser = cli.create_parser()

    args = parser.parse_args(
        [
            "training-data",
            "validate",
            "--config",
            "config/training-data.yaml",
        ]
    )

    assert args.command == "training-data"

    assert args.training_data_action == "validate"

    assert args.config == Path("config/training-data.yaml")


class FakeTrainingDataValidator:
    received_plans: list[TrainingDataPlan] = []

    def validate(
        self,
        plan: TrainingDataPlan,
    ):
        self.received_plans.append(plan)

        return SimpleNamespace(
            captures=(
                object(),
                object(),
                object(),
                object(),
                object(),
            ),
            ml_capture_count=4,
            replay_source_count=1,
            total_frame_count=1000,
            total_attack_frame_count=250,
        )


def test_cli_training_data_validate(
    monkeypatch,
    capsys,
):
    FakeTrainingDataConfigLoader.loaded_paths.clear()
    FakeTrainingDataValidator.received_plans.clear()

    monkeypatch.setattr(
        cli,
        "TrainingDataConfigLoader",
        FakeTrainingDataConfigLoader,
    )

    monkeypatch.setattr(
        cli,
        "TrainingDataValidator",
        FakeTrainingDataValidator,
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "can-scrutiny",
            "training-data",
            "validate",
            "--config",
            "config/training-data.yaml",
        ],
    )

    cli.main()

    assert FakeTrainingDataConfigLoader.loaded_paths == [
        Path("config/training-data.yaml")
    ]

    assert len(FakeTrainingDataValidator.received_plans) == 1

    captured = capsys.readouterr()

    assert "Training-data validation " "completed successfully." in captured.out

    assert "Validated captures: 5" in captured.out

    assert "ML captures: 4" in captured.out

    assert "Replay-source captures: 1" in captured.out

    assert "Total frames: 1000" in captured.out

    assert "Attack frames: 250" in captured.out


def test_cli_training_data_validation_error_is_user_friendly(
    monkeypatch,
    capsys,
):
    monkeypatch.setattr(
        cli,
        "TrainingDataConfigLoader",
        FakeTrainingDataConfigLoader,
    )

    monkeypatch.setattr(
        cli,
        "TrainingDataValidator",
        FailingTrainingDataValidator,
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "can-scrutiny",
            "training-data",
            "validate",
            "--config",
            "config/training-data.yaml",
        ],
    )

    with pytest.raises(SystemExit) as error:
        cli.main()

    assert error.value.code == 1

    captured = capsys.readouterr()

    assert "ERROR: Attack frame count does not " "match ground truth." in captured.err


class FailingTrainingDataValidator:
    def validate(
        self,
        plan: TrainingDataPlan,
    ):
        raise ValueError("Attack frame count does not " "match ground truth.")


def test_cli_training_data_resume_is_forwarded(
    monkeypatch,
):
    FakeTrainingDataRunner.received_resume_values.clear()

    monkeypatch.setattr(
        cli,
        "TrainingDataConfigLoader",
        FakeTrainingDataConfigLoader,
    )

    monkeypatch.setattr(
        cli,
        "TrainingDataRunner",
        FakeTrainingDataRunner,
    )

    monkeypatch.setattr(
        cli,
        "ExperimentRunner",
        lambda: object(),
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "can-scrutiny",
            "training-data",
            "--config",
            "config/training-data.yaml",
            "--resume",
            "--non-interactive",
        ],
    )

    cli.main()

    assert FakeTrainingDataRunner.received_resume_values == [True]


def test_ml_train_parser_arguments():
    parser = cli.create_parser()

    args = parser.parse_args(
        [
            "ml",
            "train",
            "--model",
            "random-forest",
            "--manifest-file",
            "custom/manifest.json",
            "--models-directory",
            "custom-models",
            "--results-directory",
            "custom-results",
        ]
    )

    assert args.command == "ml"
    assert args.ml_command == "train"
    assert args.model == "random-forest"
    assert args.manifest_file == "custom/manifest.json"
    assert args.models_directory == "custom-models"
    assert args.results_directory == "custom-results"


def test_ml_train_parser_defaults():
    parser = cli.create_parser()

    args = parser.parse_args(
        [
            "ml",
            "train",
            "--model",
            "logistic-regression",
        ]
    )

    assert args.manifest_file == "results/ml/split_manifest.json"

    assert args.models_directory == "models"

    assert args.results_directory == "results/ml"


def test_main_executes_ml_training(
    monkeypatch,
    capsys,
):
    created = {}

    model_name = cli.SUPPORTED_MODELS[0]

    class FakeMLTrainingRunner:
        def __init__(
            self,
            manifest_file,
            models_directory,
            results_directory,
        ):
            created["manifest_file"] = manifest_file

            created["models_directory"] = models_directory

            created["results_directory"] = results_directory

        def run(
            self,
            received_model_name,
        ):
            created["model_name"] = received_model_name

            return SimpleNamespace(
                model_name=(received_model_name),
                validation=SimpleNamespace(macro_f1=0.912345),
            )

    monkeypatch.setattr(
        cli,
        "MLTrainingRunner",
        FakeMLTrainingRunner,
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "can-scrutiny",
            "ml",
            "train",
            "--model",
            model_name,
        ],
    )

    cli.main()

    assert created["model_name"] == model_name

    assert created["manifest_file"] == Path("results/ml/split_manifest.json")

    assert created["models_directory"] == Path("models")

    assert created["results_directory"] == Path("results/ml")

    captured = capsys.readouterr()

    assert "ML training completed successfully." in captured.out

    assert f"Model: {model_name}" in captured.out

    assert "Validation Macro-F1: 0.912345" in captured.out


def test_ml_evaluate_parser_arguments():
    parser = cli.create_parser()

    args = parser.parse_args(
        [
            "ml",
            "evaluate",
            "--model",
            "random-forest",
            "--partition",
            "test",
            "--manifest-file",
            "custom/manifest.json",
            "--models-directory",
            "custom-models",
            "--results-directory",
            "custom-results",
        ]
    )

    assert args.command == "ml"
    assert args.ml_command == "evaluate"
    assert args.model == "random-forest"
    assert args.partition == "test"

    assert args.manifest_file == "custom/manifest.json"

    assert args.models_directory == "custom-models"

    assert args.results_directory == "custom-results"


def test_ml_evaluate_parser_defaults():
    parser = cli.create_parser()

    args = parser.parse_args(
        [
            "ml",
            "evaluate",
            "--model",
            "logistic-regression",
            "--partition",
            "validation",
        ]
    )

    assert args.manifest_file == "results/ml/split_manifest.json"

    assert args.models_directory == "models"

    assert args.results_directory == "results/ml"


def test_main_executes_ml_evaluation(
    monkeypatch,
    capsys,
):
    created = {}

    model_name = cli.SUPPORTED_MODELS[0]

    partition = cli.SUPPORTED_PARTITIONS[0]

    class FakeMLEvaluationRunner:
        def __init__(
            self,
            manifest_file,
            models_directory,
            results_directory,
        ):
            created["manifest_file"] = manifest_file

            created["models_directory"] = models_directory

            created["results_directory"] = results_directory

        def run(
            self,
            received_model_name,
            partition,
        ):
            created["model_name"] = received_model_name

            created["partition"] = partition

            return SimpleNamespace(
                model_name=(received_model_name),
                partition=partition,
                evaluation=SimpleNamespace(macro_f1=0.876543),
            )

    monkeypatch.setattr(
        cli,
        "MLEvaluationRunner",
        FakeMLEvaluationRunner,
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "can-scrutiny",
            "ml",
            "evaluate",
            "--model",
            model_name,
            "--partition",
            partition,
        ],
    )

    cli.main()

    assert created["model_name"] == model_name

    assert created["partition"] == partition

    assert created["manifest_file"] == Path("results/ml/split_manifest.json")

    captured = capsys.readouterr()

    assert "ML evaluation completed successfully." in captured.out

    assert f"Model: {model_name}" in captured.out

    assert f"Partition: {partition}" in captured.out

    assert "Macro-F1: 0.876543" in captured.out


def test_hybrid_training_parser_defaults():
    parser = cli.create_parser()

    args = parser.parse_args(
        [
            "ml",
            "train-hybrid",
        ]
    )

    assert args.command == "ml"

    assert args.ml_command == "train-hybrid"

    assert args.manifest == Path("results/ml/split_manifest_v2.json")

    assert args.dataset_directory == Path("data/datasets_v2")

    assert args.output_directory == Path("models/production/" "hybrid-random-forest-v2")

    assert args.overwrite is False


def test_main_executes_hybrid_training(
    monkeypatch,
    capsys,
):
    created = {}

    class FakeHybridTrainingRunner:
        def __init__(
            self,
            dataset_directory,
        ):
            created["dataset_directory"] = dataset_directory

        def run(
            self,
            manifest_file,
            output_directory,
            overwrite=False,
        ):
            created["manifest_file"] = manifest_file

            created["output_directory"] = output_directory

            created["overwrite"] = overwrite

            return object()

    monkeypatch.setattr(
        cli,
        "HybridTrainingRunner",
        FakeHybridTrainingRunner,
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "can-scrutiny",
            "ml",
            "train-hybrid",
        ],
    )

    cli.main()

    assert created["dataset_directory"] == Path("data/datasets_v2")

    assert created["manifest_file"] == Path("results/ml/" "split_manifest_v2.json")

    assert created["output_directory"] == Path(
        "models/production/" "hybrid-random-forest-v2"
    )

    assert created["overwrite"] is False

    captured = capsys.readouterr()

    assert "Hybrid model training " "completed successfully." in captured.out

    assert "models/production/" "hybrid-random-forest-v2" in captured.out


def test_hybrid_evaluation_parser_defaults():
    parser = cli.create_parser()

    args = parser.parse_args(
        [
            "ml",
            "evaluate-hybrid",
            "--partition",
            "validation",
        ]
    )

    assert args.command == "ml"

    assert args.ml_command == "evaluate-hybrid"

    assert args.partition == "validation"

    assert args.manifest == Path("results/ml/split_manifest_v2.json")

    assert args.dataset_directory == Path("data/datasets_v2")

    assert args.models_directory == Path("models/production/" "hybrid-random-forest-v2")

    assert args.results_directory == Path("results/ml")

    assert args.attack_threshold == pytest.approx(0.50)


def test_hybrid_evaluation_parser_arguments():
    parser = cli.create_parser()

    args = parser.parse_args(
        [
            "ml",
            "evaluate-hybrid",
            "--partition",
            "challenge_v1",
            "--manifest",
            "results/custom_manifest.json",
            "--dataset-directory",
            "data/custom_datasets",
            "--models-directory",
            "models/custom_hybrid",
            "--results-directory",
            "results/custom",
            "--attack-threshold",
            "0.65",
        ]
    )

    assert args.partition == "challenge_v1"

    assert args.manifest == Path("results/custom_manifest.json")

    assert args.dataset_directory == Path("data/custom_datasets")

    assert args.models_directory == Path("models/custom_hybrid")

    assert args.results_directory == Path("results/custom")

    assert args.attack_threshold == pytest.approx(0.65)


def test_main_executes_hybrid_evaluation(
    monkeypatch,
    capsys,
):
    created = {}

    class FakeHybridEvaluationRunner:
        def __init__(
            self,
            *,
            manifest_file,
            dataset_directory,
            models_directory,
            results_directory,
            attack_threshold,
        ):
            created["manifest_file"] = manifest_file

            created["dataset_directory"] = dataset_directory

            created["models_directory"] = models_directory

            created["results_directory"] = results_directory

            created["attack_threshold"] = attack_threshold

        def run(
            self,
            *,
            partition,
        ):
            created["partition"] = partition

            return SimpleNamespace(
                partition=partition,
                capture_ids=(
                    "capture_001",
                    "capture_002",
                ),
                evaluation=SimpleNamespace(
                    sample_count=1234,
                    macro_f1=0.923645,
                ),
                metrics_file=Path(
                    "results/ml/" "hybrid-random-forest-v2/" "validation_metrics.json"
                ),
            )

    monkeypatch.setattr(
        cli,
        "HybridEvaluationRunner",
        FakeHybridEvaluationRunner,
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "can-scrutiny",
            "ml",
            "evaluate-hybrid",
            "--partition",
            "validation",
        ],
    )

    cli.main()

    assert created["manifest_file"] == Path("results/ml/" "split_manifest_v2.json")

    assert created["dataset_directory"] == Path("data/datasets_v2")

    assert created["models_directory"] == Path(
        "models/production/" "hybrid-random-forest-v2"
    )

    assert created["results_directory"] == Path("results/ml")

    assert created["attack_threshold"] == pytest.approx(0.50)

    assert created["partition"] == "validation"

    captured = capsys.readouterr()

    assert "Hybrid model evaluation " "completed successfully." in captured.out

    assert "Partition: validation" in captured.out

    assert "Captures: 2" in captured.out

    assert "Frames: 1234" in captured.out

    assert "Macro-F1: 0.923645" in captured.out


def test_detect_parser_defaults():
    parser = cli.create_parser()

    args = parser.parse_args(
        [
            "detect",
        ]
    )

    assert args.command == "detect"

    assert args.interface == "vcan0"

    assert args.models_directory == Path("models/production/" "hybrid-random-forest-v2")

    assert args.attack_threshold == pytest.approx(0.50)

    assert args.receive_timeout == pytest.approx(1.0)

    assert args.show_normal is False

    assert args.max_messages is None

    assert args.batch_size == 256

    assert args.window_duration == pytest.approx(10.0)

    assert args.show_frame_predictions is False

    assert args.fuzzing_alert_count == 50

    assert args.spoofing_alert_count == 50

    assert args.replay_alert_rate == pytest.approx(0.10)


def test_main_runs_live_detection(
    monkeypatch,
    capsys,
):
    created = {}

    detector = object()

    class FakeLiveDetector:
        @classmethod
        def from_model_directory(
            cls,
            models_directory,
            *,
            attack_threshold,
        ):
            created["models_directory"] = models_directory
            created["attack_threshold"] = attack_threshold

            return detector

    class FakeRunner:
        def __init__(
            self,
            *,
            detector,
            interface,
            receive_timeout,
            batch_size,
        ):
            created["detector"] = detector
            created["interface"] = interface
            created["receive_timeout"] = receive_timeout
            created["batch_size"] = batch_size

        def run(
            self,
            *,
            on_result,
            max_messages,
        ):
            created["max_messages"] = max_messages

            on_result(
                SimpleNamespace(
                    timestamp=1.0,
                    arbitration_id=0x244,
                    label="spoofing",
                    is_attack=True,
                    attack_probability=0.97,
                )
            )

            return 1

    monkeypatch.setattr(
        cli,
        "LiveDetector",
        FakeLiveDetector,
    )

    monkeypatch.setattr(
        cli,
        "SocketCANLiveRunner",
        FakeRunner,
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "can-scrutiny",
            "detect",
            "--interface",
            "vcan7",
            "--attack-threshold",
            "0.6",
            "--max-messages",
            "1",
        ],
    )

    cli.main()

    assert created["detector"] is detector
    assert created["interface"] == "vcan7"

    assert created["models_directory"] == Path(
        "models/production/hybrid-random-forest-v2"
    )

    assert created["attack_threshold"] == pytest.approx(0.6)
    assert created["receive_timeout"] == pytest.approx(1.0)
    assert created["batch_size"] == 256
    assert created["max_messages"] == 1

    captured = capsys.readouterr()

    assert "[LIVE WINDOW]" in captured.out

    assert "frames=1" in captured.out

    assert "normal=0" in captured.out

    assert "attack=1" in captured.out

    assert "attack_rate=100.00%" in captured.out

    assert "spoofing=1" in captured.out

    assert "top_attack_ids=0x244:1" in captured.out

    assert "Processed frames: 1" in captured.out


def test_detect_reports_missing_model(
    monkeypatch,
    capsys,
):
    class FakeLiveDetector:
        @classmethod
        def from_model_directory(
            cls,
            models_directory,
            *,
            attack_threshold,
        ):
            raise FileNotFoundError("Stage 1 model file does not exist.")

    monkeypatch.setattr(
        cli,
        "LiveDetector",
        FakeLiveDetector,
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "can-scrutiny",
            "detect",
        ],
    )

    with pytest.raises(SystemExit) as error:
        cli.main()

    assert error.value.code == 1

    captured = capsys.readouterr()

    assert "ERROR: Stage 1 model file " "does not exist." in captured.err


def test_detect_can_show_frame_predictions(
    monkeypatch,
    capsys,
):
    detector = object()

    class FakeLiveDetector:
        @classmethod
        def from_model_directory(
            cls,
            models_directory,
            *,
            attack_threshold,
        ):
            return detector

    class FakeRunner:
        def __init__(
            self,
            *,
            detector,
            interface,
            receive_timeout,
            batch_size,
        ):
            pass

        def run(
            self,
            *,
            on_result,
            max_messages,
        ):
            on_result(
                SimpleNamespace(
                    timestamp=1.0,
                    arbitration_id=0x244,
                    label="replay",
                    is_attack=True,
                    attack_probability=0.75,
                )
            )

            return 1

    monkeypatch.setattr(
        cli,
        "LiveDetector",
        FakeLiveDetector,
    )

    monkeypatch.setattr(
        cli,
        "SocketCANLiveRunner",
        FakeRunner,
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "can-scrutiny",
            "detect",
            "--show-frame-predictions",
            "--max-messages",
            "1",
        ],
    )

    cli.main()

    captured = capsys.readouterr()

    assert "[ATTACK]" in captured.out
    assert "label=replay" in captured.out

    assert "[LIVE WINDOW]" in captured.out


def test_detect_prints_event_level_alert(
    monkeypatch,
    capsys,
):
    detector = object()

    class FakeLiveDetector:
        @classmethod
        def from_model_directory(
            cls,
            models_directory,
            *,
            attack_threshold,
        ):
            return detector

    class FakeRunner:
        def __init__(
            self,
            *,
            detector,
            interface,
            receive_timeout,
            batch_size,
        ):
            pass

        def run(
            self,
            *,
            on_result,
            max_messages,
        ):
            for index in range(60):
                on_result(
                    SimpleNamespace(
                        timestamp=(index * 0.1),
                        arbitration_id=0x244,
                        label="fuzzing",
                        is_attack=True,
                        attack_probability=0.9,
                    )
                )

            on_result(
                SimpleNamespace(
                    timestamp=10.0,
                    arbitration_id=0x244,
                    label="normal",
                    is_attack=False,
                    attack_probability=0.1,
                )
            )

            return 61

    monkeypatch.setattr(
        cli,
        "LiveDetector",
        FakeLiveDetector,
    )

    monkeypatch.setattr(
        cli,
        "SocketCANLiveRunner",
        FakeRunner,
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "can-scrutiny",
            "detect",
        ],
    )

    cli.main()

    captured = capsys.readouterr()

    assert "[ALERT] FUZZING ATTACK" in captured.out

    assert "evidence=60 frames" in captured.out
