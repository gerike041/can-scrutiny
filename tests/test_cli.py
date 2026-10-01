import sys

import pytest

import can_scrutiny.cli as cli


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