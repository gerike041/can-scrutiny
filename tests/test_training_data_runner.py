from pathlib import Path

import pytest

from can_scrutiny.experiments.runner import (
    ExperimentResult,
)
from can_scrutiny.experiments.training_data import (
    CaptureSeriesPlan,
    FuzzingCapturePlan,
    ReplayCapturePlan,
    SpoofingCapturePlan,
    TrainingDataPlan,
    TrainingDataRunner,
)


class FakeExperimentRunner:
    def __init__(self) -> None:
        self.calls: list[dict] = []
        self.fuzzing_calls: list[dict] = []
        self.spoofing_calls: list[dict] = []
        self.replay_calls: list[dict] = []

    @staticmethod
    def _result(
        capture_id: str,
        scenario: str,
        attack_run_id: str | None = None,
    ) -> ExperimentResult:
        ground_truth_files = ()

        if attack_run_id is not None:
            ground_truth_files = (Path("data/ground_truth") / f"{attack_run_id}.csv",)

        return ExperimentResult(
            capture_id=capture_id,
            scenario=scenario,
            raw_file=Path(f"data/raw/{capture_id}.csv"),
            processed_file=Path("data/processed") / f"{capture_id}_features.csv",
            dataset_file=Path("data/datasets") / f"{capture_id}_dataset.csv",
            ground_truth_files=(ground_truth_files),
        )

    def run_normal(
        self,
        *,
        capture_id: str,
        interface: str,
        duration: float,
    ) -> ExperimentResult:
        self.calls.append(
            {
                "capture_id": capture_id,
                "interface": interface,
                "duration": duration,
            }
        )

        return self._result(
            capture_id=capture_id,
            scenario="normal",
        )

    def run_fuzzing(
        self,
        **kwargs,
    ) -> ExperimentResult:
        self.fuzzing_calls.append(kwargs)

        return self._result(
            capture_id=kwargs["capture_id"],
            scenario="fuzzing",
            attack_run_id=kwargs["attack_run_id"],
        )

    def run_spoofing(
        self,
        **kwargs,
    ) -> ExperimentResult:
        self.spoofing_calls.append(kwargs)

        return self._result(
            capture_id=kwargs["capture_id"],
            scenario="spoofing",
            attack_run_id=kwargs["attack_run_id"],
        )

    def run_replay(
        self,
        **kwargs,
    ) -> ExperimentResult:
        self.replay_calls.append(kwargs)

        return self._result(
            capture_id=kwargs["capture_id"],
            scenario="replay",
            attack_run_id=kwargs["attack_run_id"],
        )


def test_training_data_runner_runs_normal_and_replay_source_series():
    experiment_runner = FakeExperimentRunner()

    runner = TrainingDataRunner(
        experiment_runner=experiment_runner,
    )

    plan = TrainingDataPlan(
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

    result = runner.run_initial_collection(plan)

    assert [item.capture_id for item in result.normal] == [
        "normal_001",
        "normal_002",
    ]

    assert [item.capture_id for item in result.replay_sources] == [
        "replay_source_001",
        "replay_source_002",
    ]

    assert [call["capture_id"] for call in experiment_runner.calls] == [
        "normal_001",
        "normal_002",
        "replay_source_001",
        "replay_source_002",
    ]


def test_training_data_runner_supports_resume_index():
    experiment_runner = FakeExperimentRunner()

    runner = TrainingDataRunner(
        experiment_runner=experiment_runner,
    )

    plan = TrainingDataPlan(
        normal=CaptureSeriesPlan(
            prefix="normal",
            capture_count=2,
            duration=60.0,
            start_index=4,
        ),
        replay_sources=CaptureSeriesPlan(
            prefix="replay_source",
            capture_count=1,
            duration=20.0,
            start_index=7,
        ),
    )

    runner.run_initial_collection(plan)

    assert [call["capture_id"] for call in experiment_runner.calls] == [
        "normal_004",
        "normal_005",
        "replay_source_007",
    ]


@pytest.mark.parametrize(
    "series",
    [
        CaptureSeriesPlan(
            prefix="",
            capture_count=1,
            duration=10.0,
        ),
        CaptureSeriesPlan(
            prefix="normal",
            capture_count=0,
            duration=10.0,
        ),
        CaptureSeriesPlan(
            prefix="normal",
            capture_count=1,
            duration=0.0,
        ),
        CaptureSeriesPlan(
            prefix="normal",
            capture_count=1,
            duration=10.0,
            start_index=0,
        ),
    ],
)
def test_training_data_runner_rejects_invalid_series(
    series,
):
    runner = TrainingDataRunner(experiment_runner=FakeExperimentRunner())

    plan = TrainingDataPlan(
        normal=series,
        replay_sources=CaptureSeriesPlan(
            prefix="replay_source",
            capture_count=1,
            duration=20.0,
        ),
    )

    with pytest.raises(ValueError):
        runner.run_initial_collection(plan)


def test_training_data_runner_rejects_duplicate_capture_ids():
    runner = TrainingDataRunner(experiment_runner=FakeExperimentRunner())

    plan = TrainingDataPlan(
        normal=CaptureSeriesPlan(
            prefix="capture",
            capture_count=3,
            duration=60.0,
        ),
        replay_sources=CaptureSeriesPlan(
            prefix="capture",
            capture_count=3,
            duration=20.0,
        ),
    )

    with pytest.raises(
        ValueError,
        match="duplicate capture IDs",
    ):
        runner.run_initial_collection(plan)


def test_training_data_runner_runs_fuzzing_series():
    experiment_runner = FakeExperimentRunner()

    runner = TrainingDataRunner(
        experiment_runner=experiment_runner,
    )

    plan = TrainingDataPlan(
        normal=CaptureSeriesPlan(
            prefix="normal",
            capture_count=1,
            duration=5.0,
        ),
        replay_sources=CaptureSeriesPlan(
            prefix="replay_source",
            capture_count=1,
            duration=5.0,
        ),
        fuzzing=(
            FuzzingCapturePlan(
                capture_id="fuzzing_001",
                attack_run_id="fuzzing_run_001",
                duration=60.0,
                attack_start=10.0,
                attack_duration=30.0,
                interval=0.02,
                id_min=0x100,
                id_max=0x300,
                payload_length=8,
                seed=101,
            ),
        ),
    )

    result = runner.run_initial_collection(plan)

    assert len(result.fuzzing) == 1

    assert result.fuzzing[0].capture_id == "fuzzing_001"

    assert experiment_runner.fuzzing_calls == [
        {
            "capture_id": "fuzzing_001",
            "attack_run_id": "fuzzing_run_001",
            "duration": 60.0,
            "attack_start": 10.0,
            "attack_duration": 30.0,
            "interval": 0.02,
            "interface": "vcan0",
            "id_min": 0x100,
            "id_max": 0x300,
            "payload_length": 8,
            "seed": 101,
        }
    ]


def test_training_data_runner_runs_spoofing_series():
    experiment_runner = FakeExperimentRunner()

    runner = TrainingDataRunner(
        experiment_runner=experiment_runner,
    )

    plan = TrainingDataPlan(
        normal=CaptureSeriesPlan(
            prefix="normal",
            capture_count=1,
            duration=5.0,
        ),
        replay_sources=CaptureSeriesPlan(
            prefix="replay_source",
            capture_count=1,
            duration=5.0,
        ),
        spoofing=(
            SpoofingCapturePlan(
                capture_id="spoofing_001",
                attack_run_id="spoofing_run_001",
                duration=60.0,
                attack_start=15.0,
                attack_duration=25.0,
                arbitration_id=0x244,
                data="FFFFFFFFFFFFFFFF",
                interval=0.05,
            ),
        ),
    )

    result = runner.run_initial_collection(plan)

    assert len(result.spoofing) == 1

    assert result.spoofing[0].capture_id == "spoofing_001"

    assert experiment_runner.spoofing_calls == [
        {
            "capture_id": "spoofing_001",
            "attack_run_id": "spoofing_run_001",
            "arbitration_id": 0x244,
            "data": "FFFFFFFFFFFFFFFF",
            "duration": 60.0,
            "attack_start": 15.0,
            "attack_duration": 25.0,
            "interval": 0.05,
            "interface": "vcan0",
        }
    ]


def test_training_data_runner_runs_replay_series():
    experiment_runner = FakeExperimentRunner()

    runner = TrainingDataRunner(
        experiment_runner=experiment_runner,
        raw_directory=Path("custom/raw"),
    )

    plan = TrainingDataPlan(
        normal=CaptureSeriesPlan(
            prefix="normal",
            capture_count=1,
            duration=5.0,
        ),
        replay_sources=CaptureSeriesPlan(
            prefix="replay_source",
            capture_count=1,
            duration=5.0,
        ),
        replay=(
            ReplayCapturePlan(
                capture_id="replay_001",
                attack_run_id="replay_run_001",
                source_capture_id=("replay_source_001"),
                duration=60.0,
                attack_start=15.0,
                speed=0.75,
            ),
        ),
    )

    result = runner.run_initial_collection(plan)

    assert len(result.replay) == 1

    assert result.replay[0].capture_id == "replay_001"

    assert experiment_runner.replay_calls == [
        {
            "capture_id": "replay_001",
            "attack_run_id": "replay_run_001",
            "source_file": Path("custom/raw/replay_source_001.csv"),
            "duration": 60.0,
            "attack_start": 15.0,
            "speed": 0.75,
            "interface": "vcan0",
        }
    ]


def test_training_data_runner_rejects_duplicate_attack_capture_id():
    runner = TrainingDataRunner(experiment_runner=FakeExperimentRunner())

    plan = TrainingDataPlan(
        normal=CaptureSeriesPlan(
            prefix="normal",
            capture_count=1,
            duration=5.0,
        ),
        replay_sources=CaptureSeriesPlan(
            prefix="replay_source",
            capture_count=1,
            duration=5.0,
        ),
        fuzzing=(
            FuzzingCapturePlan(
                capture_id="normal_001",
                attack_run_id="fuzzing_run_001",
                duration=10.0,
                attack_start=2.0,
                attack_duration=5.0,
                interval=0.01,
                id_min=0,
                id_max=0x7FF,
                payload_length=8,
                seed=42,
            ),
        ),
    )

    with pytest.raises(
        ValueError,
        match="duplicate capture IDs",
    ):
        runner.run_initial_collection(plan)


def test_training_data_runner_rejects_duplicate_attack_run_id():
    runner = TrainingDataRunner(experiment_runner=FakeExperimentRunner())

    plan = TrainingDataPlan(
        normal=CaptureSeriesPlan(
            prefix="normal",
            capture_count=1,
            duration=5.0,
        ),
        replay_sources=CaptureSeriesPlan(
            prefix="replay_source",
            capture_count=1,
            duration=5.0,
        ),
        fuzzing=(
            FuzzingCapturePlan(
                capture_id="fuzzing_001",
                attack_run_id="attack_001",
                duration=10.0,
                attack_start=2.0,
                attack_duration=5.0,
                interval=0.01,
                id_min=0,
                id_max=0x7FF,
                payload_length=8,
            ),
        ),
        spoofing=(
            SpoofingCapturePlan(
                capture_id="spoofing_001",
                attack_run_id="attack_001",
                duration=10.0,
                attack_start=2.0,
                attack_duration=5.0,
                arbitration_id=0x244,
                data="FFFFFFFFFFFFFFFF",
                interval=0.1,
            ),
        ),
    )

    with pytest.raises(
        ValueError,
        match="duplicate attack run IDs",
    ):
        runner.run_initial_collection(plan)


def test_training_data_runner_rejects_unknown_replay_source():
    runner = TrainingDataRunner(experiment_runner=FakeExperimentRunner())

    plan = TrainingDataPlan(
        normal=CaptureSeriesPlan(
            prefix="normal",
            capture_count=1,
            duration=5.0,
        ),
        replay_sources=CaptureSeriesPlan(
            prefix="replay_source",
            capture_count=1,
            duration=5.0,
        ),
        replay=(
            ReplayCapturePlan(
                capture_id="replay_001",
                attack_run_id="replay_run_001",
                source_capture_id=("replay_source_999"),
                duration=20.0,
                attack_start=2.0,
                speed=1.0,
            ),
        ),
    )

    with pytest.raises(
        ValueError,
        match="unknown replay source",
    ):
        runner.run_initial_collection(plan)


def test_training_data_runner_rejects_attack_outside_experiment():
    runner = TrainingDataRunner(experiment_runner=FakeExperimentRunner())

    plan = TrainingDataPlan(
        normal=CaptureSeriesPlan(
            prefix="normal",
            capture_count=1,
            duration=5.0,
        ),
        replay_sources=CaptureSeriesPlan(
            prefix="replay_source",
            capture_count=1,
            duration=5.0,
        ),
        fuzzing=(
            FuzzingCapturePlan(
                capture_id="fuzzing_001",
                attack_run_id="fuzzing_run_001",
                duration=10.0,
                attack_start=5.0,
                attack_duration=6.0,
                interval=0.01,
                id_min=0,
                id_max=0x7FF,
                payload_length=8,
            ),
        ),
    )

    with pytest.raises(
        ValueError,
        match="fit inside",
    ):
        runner.run_initial_collection(plan)


def test_training_data_runner_rejects_invalid_spoofing_payload():
    runner = TrainingDataRunner(experiment_runner=FakeExperimentRunner())

    plan = TrainingDataPlan(
        normal=CaptureSeriesPlan(
            prefix="normal",
            capture_count=1,
            duration=5.0,
        ),
        replay_sources=CaptureSeriesPlan(
            prefix="replay_source",
            capture_count=1,
            duration=5.0,
        ),
        spoofing=(
            SpoofingCapturePlan(
                capture_id="spoofing_001",
                attack_run_id="spoofing_run_001",
                duration=10.0,
                attack_start=2.0,
                attack_duration=5.0,
                arbitration_id=0x244,
                data="THIS_IS_NOT_HEX",
                interval=0.1,
            ),
        ),
    )

    with pytest.raises(
        ValueError,
        match="valid hexadecimal",
    ):
        runner.run_initial_collection(plan)


def test_training_data_runner_resume_skips_completed_normal_capture(
    tmp_path: Path,
):
    experiment_runner = FakeExperimentRunner()

    dataset_directory = tmp_path / "datasets"

    dataset_directory.mkdir()

    (dataset_directory / "normal_001_dataset.csv").write_text(
        "completed",
        encoding="utf-8",
    )

    runner = TrainingDataRunner(
        experiment_runner=experiment_runner,
        dataset_directory=dataset_directory,
    )

    plan = TrainingDataPlan(
        normal=CaptureSeriesPlan(
            prefix="normal",
            capture_count=1,
            duration=5.0,
        ),
        replay_sources=CaptureSeriesPlan(
            prefix="replay_source",
            capture_count=1,
            duration=5.0,
        ),
    )

    result = runner.run_initial_collection(
        plan,
        resume=True,
    )

    assert "normal_001" in result.skipped_capture_ids

    normal_calls = [
        call for call in experiment_runner.calls if call["capture_id"] == "normal_001"
    ]

    assert normal_calls == []


def test_training_data_runner_resume_does_not_skip_replay_source_without_raw(
    tmp_path: Path,
):
    experiment_runner = FakeExperimentRunner()

    dataset_directory = tmp_path / "datasets"

    raw_directory = tmp_path / "raw"

    dataset_directory.mkdir()
    raw_directory.mkdir()

    (dataset_directory / "replay_source_001_dataset.csv").write_text(
        "completed",
        encoding="utf-8",
    )

    runner = TrainingDataRunner(
        experiment_runner=experiment_runner,
        dataset_directory=dataset_directory,
        raw_directory=raw_directory,
    )

    assert (
        runner._should_skip_capture(
            "replay_source_001",
            resume=True,
            require_raw=True,
        )
        is False
    )


def test_training_data_runner_resume_does_not_skip_incomplete_capture(
    tmp_path: Path,
):
    runner = TrainingDataRunner(
        experiment_runner=FakeExperimentRunner(),
        dataset_directory=(tmp_path / "datasets"),
    )

    assert (
        runner._should_skip_capture(
            "fuzzing_001",
            resume=True,
        )
        is False
    )
