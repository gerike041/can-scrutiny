import sys

import pytest

import can_scrutiny.cli as cli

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

    monkeypatch.setattr(cli, "CANCollector", FakeCollector)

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


def test_runtime_error_is_user_friendly(monkeypatch, capsys):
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

    monkeypatch.setattr(cli, "CANCollector", FakeCollector)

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


def test_main_executes_fuzzing_attack(monkeypatch):
    created = {}

    class FakeFuzzingAttack:
        def __init__(self, **kwargs):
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
        def __init__(self, **kwargs):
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


def test_main_executes_replay_attack(monkeypatch):
    created = {}

    class FakeReplayAttack:
        def __init__(self, **kwargs):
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
        "source_file": "data/raw/normal_001.csv",
        "speed": 2.0,
    }


def test_replay_error_is_user_friendly(
    monkeypatch,
    capsys,
):
    class FakeReplayAttack:
        def __init__(self, **kwargs):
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


def test_main_executes_spoofing_attack(monkeypatch):
    created = {}

    class FakeSpoofingAttack:
        def __init__(self, **kwargs):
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
        def __init__(self, **kwargs):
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

def test_main_runs_setup_vcan(monkeypatch):
    called = {}

    def fake_setup_vcan(interface):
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


def test_main_executes_feature_processor(monkeypatch):
    created = {}

    class FakeFeatureProcessor:
        def __init__(self, **kwargs):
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

            return "data/processed/manual_test_002_features.csv"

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


def test_main_passes_custom_feature_output_options(monkeypatch):
    created = {}

    class FakeFeatureProcessor:
        def __init__(self, **kwargs):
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

    assert created["source_file"] == (
        "data/raw/manual_test_002.csv"
    )

    assert created["output_file"] == (
        "results/features/custom.csv"
    )


def test_feature_processing_error_is_user_friendly(
    monkeypatch,
    capsys,
):
    class FakeFeatureProcessor:
        def __init__(self, **kwargs):
            pass

        def process_file(
            self,
            source_file,
            output_file=None,
        ):
            raise RuntimeError(
                "Feature extraction failed"
            )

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

    assert (
        "ERROR: Feature extraction failed"
        in captured.err
    )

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

    assert args.processed_file == (
        "data/processed/capture_001_features.csv"
    )

    assert args.ground_truth == [
        "data/ground_truth/fuzz_001.csv",
        "data/ground_truth/spoof_001.csv",
    ]

    assert args.output_directory == (
        "results/datasets"
    )

    assert args.output_file == (
        "results/datasets/custom.csv"
    )

    assert args.timestamp_tolerance == pytest.approx(
        0.01
    )


def test_dataset_parser_defaults():
    parser = cli.create_parser()

    args = parser.parse_args(
        [
            "dataset",
            "--processed-file",
            "data/processed/normal_001_features.csv",
        ]
    )

    assert args.processed_file == (
        "data/processed/normal_001_features.csv"
    )

    assert args.ground_truth is None

    assert args.output_directory == (
        "data/datasets"
    )

    assert args.output_file is None

    assert args.timestamp_tolerance == pytest.approx(
        0.005
    )


def test_main_executes_dataset_builder(
    monkeypatch,
):
    created = {}

    class FakeDatasetBuilder:
        def __init__(self, **kwargs):
            created["parameters"] = kwargs
            created["built"] = False

        def build(
            self,
            processed_file,
            ground_truth_files=None,
            output_file=None,
        ):
            created["built"] = True

            created[
                "processed_file"
            ] = processed_file

            created[
                "ground_truth_files"
            ] = ground_truth_files

            created[
                "output_file"
            ] = output_file

            return (
                "data/datasets/"
                "capture_001_dataset.csv"
            )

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

    assert created["processed_file"] == (
        "data/processed/capture_001_features.csv"
    )

    assert created["ground_truth_files"] is None

    assert created["output_file"] is None


def test_main_passes_ground_truth_files_to_dataset_builder(
    monkeypatch,
):
    created = {}

    class FakeDatasetBuilder:
        def __init__(self, **kwargs):
            created["parameters"] = kwargs

        def build(
            self,
            processed_file,
            ground_truth_files=None,
            output_file=None,
        ):
            created[
                "processed_file"
            ] = processed_file

            created[
                "ground_truth_files"
            ] = ground_truth_files

            created[
                "output_file"
            ] = output_file

            return (
                "data/datasets/"
                "capture_001_dataset.csv"
            )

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

    assert created[
        "ground_truth_files"
    ] == [
        "data/ground_truth/fuzz_001.csv",
        "data/ground_truth/spoof_001.csv",
    ]


def test_main_passes_custom_dataset_options(
    monkeypatch,
):
    created = {}

    class FakeDatasetBuilder:
        def __init__(self, **kwargs):
            created["parameters"] = kwargs

        def build(
            self,
            processed_file,
            ground_truth_files=None,
            output_file=None,
        ):
            created[
                "processed_file"
            ] = processed_file

            created[
                "ground_truth_files"
            ] = ground_truth_files

            created[
                "output_file"
            ] = output_file

            return (
                "results/datasets/custom.csv"
            )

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

    assert created["output_file"] == (
        "results/datasets/custom.csv"
    )


def test_dataset_generation_error_is_user_friendly(
    monkeypatch,
    capsys,
):
    class FakeDatasetBuilder:
        def __init__(self, **kwargs):
            pass

        def build(
            self,
            processed_file,
            ground_truth_files=None,
            output_file=None,
        ):
            raise RuntimeError(
                "Dataset generation failed"
            )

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

    with pytest.raises(
        SystemExit
    ) as error:
        cli.main()

    captured = capsys.readouterr()

    assert error.value.code == 1

    assert (
        "ERROR: Dataset generation failed"
        in captured.err
    )


def test_invalid_dataset_timestamp_tolerance_is_user_friendly(
    monkeypatch,
    capsys,
):
    class FakeDatasetBuilder:
        def __init__(self, **kwargs):
            raise ValueError(
                "timestamp_tolerance cannot be negative."
            )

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

    with pytest.raises(
        SystemExit
    ) as error:
        cli.main()

    captured = capsys.readouterr()

    assert error.value.code == 1

    assert (
        "ERROR: timestamp_tolerance cannot be negative."
        in captured.err
    )