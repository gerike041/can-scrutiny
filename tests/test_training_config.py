from pathlib import Path

import pytest

from can_scrutiny.experiments.training_config import (
    TrainingDataConfigLoader,
)

def test_training_config_loader_reads_valid_config(
    tmp_path: Path,
):
    config_path = (
        tmp_path / "training-data.yaml"
    )

    config_path.write_text(
        """
interface: vcan0

normal:
  prefix: normal
  capture_count: 10
  duration: 60.0
  start_index: 1

replay_sources:
  prefix: replay_source
  capture_count: 10
  duration: 20.0
  start_index: 3
""",
        encoding="utf-8",
    )

    loader = TrainingDataConfigLoader()

    config = loader.load(
        config_path
    )

    assert config.interface == "vcan0"

    assert config.plan.normal.prefix == "normal"
    assert (
        config.plan.normal.capture_count
        == 10
    )
    assert config.plan.normal.duration == 60.0
    assert config.plan.normal.start_index == 1

    assert (
        config.plan.replay_sources.prefix
        == "replay_source"
    )
    assert (
        config.plan.replay_sources.capture_count
        == 10
    )
    assert (
        config.plan.replay_sources.duration
        == 20.0
    )
    assert (
        config.plan.replay_sources.start_index
        == 3
    )

def test_training_config_loader_defaults_start_index_to_one(
    tmp_path: Path,
):
    config_path = (
        tmp_path / "training-data.yaml"
    )

    config_path.write_text(
        """
interface: vcan0

normal:
  prefix: normal
  capture_count: 1
  duration: 60

replay_sources:
  prefix: replay_source
  capture_count: 1
  duration: 20
""",
        encoding="utf-8",
    )

    config = TrainingDataConfigLoader().load(
        config_path
    )

    assert (
        config.plan.normal.start_index
        == 1
    )
    assert (
        config.plan.replay_sources.start_index
        == 1
    )

def test_training_config_loader_rejects_missing_file(
    tmp_path: Path,
):
    config_path = (
        tmp_path / "missing.yaml"
    )

    loader = TrainingDataConfigLoader()

    with pytest.raises(
        FileNotFoundError,
        match="does not exist",
    ):
        loader.load(config_path)

def test_training_config_loader_rejects_invalid_yaml(
    tmp_path: Path,
):
    config_path = (
        tmp_path / "training-data.yaml"
    )

    config_path.write_text(
        """
normal:
  prefix: normal
    capture_count: 10
""",
        encoding="utf-8",
    )

    loader = TrainingDataConfigLoader()

    with pytest.raises(
        ValueError,
        match="Invalid training-data YAML",
    ):
        loader.load(config_path)

def test_training_config_loader_rejects_missing_interface(
    tmp_path: Path,
):
    config_path = (
        tmp_path / "training-data.yaml"
    )

    config_path.write_text(
        """
normal:
  prefix: normal
  capture_count: 10
  duration: 60

replay_sources:
  prefix: replay_source
  capture_count: 10
  duration: 20
""",
        encoding="utf-8",
    )

    loader = TrainingDataConfigLoader()

    with pytest.raises(
        ValueError,
        match="'interface'",
    ):
        loader.load(config_path)

def test_training_config_loader_rejects_invalid_series_section(
    tmp_path: Path,
):
    config_path = (
        tmp_path / "training-data.yaml"
    )

    config_path.write_text(
        """
interface: vcan0

normal: invalid

replay_sources:
  prefix: replay_source
  capture_count: 10
  duration: 20
""",
        encoding="utf-8",
    )

    loader = TrainingDataConfigLoader()

    with pytest.raises(
        ValueError,
        match="'normal'",
    ):
        loader.load(config_path)

@pytest.mark.parametrize(
    "field,value",
    [
        ("capture_count", '"ten"'),
        ("duration", '"sixty"'),
        ("start_index", '"one"'),
    ],
)
def test_training_config_loader_rejects_invalid_series_value_types(
    tmp_path: Path,
    field: str,
    value: str,
):
    config_path = (
        tmp_path / "training-data.yaml"
    )

    config_path.write_text(
        f"""
interface: vcan0

normal:
  prefix: normal
  capture_count: 10
  duration: 60
  start_index: 1
  {field}: {value}

replay_sources:
  prefix: replay_source
  capture_count: 10
  duration: 20
""",
        encoding="utf-8",
    )

    loader = TrainingDataConfigLoader()

    with pytest.raises(ValueError):
        loader.load(config_path)

def test_training_config_loader_reads_attack_sections(
    tmp_path: Path,
):
    config_path = (
        tmp_path / "training-data.yaml"
    )

    config_path.write_text(
        """
interface: vcan0

normal:
  prefix: normal
  capture_count: 10
  duration: 60

replay_sources:
  prefix: replay_source
  capture_count: 10
  duration: 20

fuzzing:
  - capture_id: fuzzing_001
    attack_run_id: fuzzing_run_001
    duration: 60
    attack_start: 10
    attack_duration: 30
    interval: 0.02
    id_min: 0x100
    id_max: 0x300
    payload_length: 8
    seed: 101

spoofing:
  - capture_id: spoofing_001
    attack_run_id: spoofing_run_001
    duration: 60
    attack_start: 15
    attack_duration: 25
    arbitration_id: 0x244
    data: FFFFFFFFFFFFFFFF
    interval: 0.05

replay:
  - capture_id: replay_001
    attack_run_id: replay_run_001
    source_capture_id: replay_source_001
    duration: 60
    attack_start: 15
    speed: 0.75
""",
        encoding="utf-8",
    )

    config = (
        TrainingDataConfigLoader()
        .load(config_path)
    )

    assert len(
        config.plan.fuzzing
    ) == 1

    fuzzing = config.plan.fuzzing[0]

    assert fuzzing.capture_id == "fuzzing_001"
    assert (
        fuzzing.attack_run_id
        == "fuzzing_run_001"
    )
    assert fuzzing.id_min == 0x100
    assert fuzzing.id_max == 0x300
    assert fuzzing.seed == 101

    assert len(
        config.plan.spoofing
    ) == 1

    spoofing = config.plan.spoofing[0]

    assert (
        spoofing.arbitration_id
        == 0x244
    )
    assert (
        spoofing.data
        == "FFFFFFFFFFFFFFFF"
    )

    assert len(
        config.plan.replay
    ) == 1

    replay = config.plan.replay[0]

    assert (
        replay.source_capture_id
        == "replay_source_001"
    )
    assert replay.speed == 0.75

def test_training_config_loader_allows_missing_attack_sections(
    tmp_path: Path,
):
    config_path = (
        tmp_path / "training-data.yaml"
    )

    config_path.write_text(
        """
interface: vcan0

normal:
  prefix: normal
  capture_count: 1
  duration: 5

replay_sources:
  prefix: replay_source
  capture_count: 1
  duration: 5
""",
        encoding="utf-8",
    )

    config = (
        TrainingDataConfigLoader()
        .load(config_path)
    )

    assert config.plan.fuzzing == ()
    assert config.plan.spoofing == ()
    assert config.plan.replay == ()

@pytest.mark.parametrize(
    "section",
    [
        "fuzzing",
        "spoofing",
        "replay",
    ],
)
def test_training_config_loader_rejects_non_list_attack_section(
    tmp_path: Path,
    section: str,
):
    config_path = (
        tmp_path / "training-data.yaml"
    )

    config_path.write_text(
        f"""
interface: vcan0

normal:
  prefix: normal
  capture_count: 1
  duration: 5

replay_sources:
  prefix: replay_source
  capture_count: 1
  duration: 5

{section}:
  invalid: value
""",
        encoding="utf-8",
    )

    with pytest.raises(
        ValueError,
        match="must be a list",
    ):
        TrainingDataConfigLoader().load(
            config_path
        )


def test_training_config_loader_accepts_hexadecimal_string_ids(
    tmp_path: Path,
):
    config_path = (
        tmp_path / "training-data.yaml"
    )

    config_path.write_text(
        """
interface: vcan0

normal:
  prefix: normal
  capture_count: 1
  duration: 5

replay_sources:
  prefix: replay_source
  capture_count: 1
  duration: 5

spoofing:
  - capture_id: spoofing_001
    attack_run_id: spoofing_run_001
    duration: 10
    attack_start: 2
    attack_duration: 5
    arbitration_id: "0x244"
    data: FFFFFFFFFFFFFFFF
    interval: 0.1
""",
        encoding="utf-8",
    )

    config = (
        TrainingDataConfigLoader()
        .load(config_path)
    )

    assert (
        config.plan.spoofing[
            0
        ].arbitration_id
        == 0x244
    )