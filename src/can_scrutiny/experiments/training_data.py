from dataclasses import dataclass
from pathlib import Path

from can_scrutiny.experiments.runner import (
    ExperimentResult,
    ExperimentRunner,
)


@dataclass(frozen=True)
class CaptureSeriesPlan:
    """Configuration for a series of normal CAN captures."""

    prefix: str
    capture_count: int
    duration: float
    start_index: int = 1


@dataclass(frozen=True)
class FuzzingCapturePlan:
    """Configuration for one fuzzing experiment."""

    capture_id: str
    attack_run_id: str
    duration: float
    attack_start: float
    attack_duration: float
    interval: float
    id_min: int
    id_max: int
    payload_length: int
    seed: int | None = None


@dataclass(frozen=True)
class SpoofingCapturePlan:
    """Configuration for one spoofing experiment."""

    capture_id: str
    attack_run_id: str
    duration: float
    attack_start: float
    attack_duration: float
    arbitration_id: int
    data: str
    interval: float


@dataclass(frozen=True)
class ReplayCapturePlan:
    """Configuration for one replay experiment."""

    capture_id: str
    attack_run_id: str
    source_capture_id: str
    duration: float
    attack_start: float
    speed: float


@dataclass(frozen=True)
class TrainingDataPlan:
    """Complete training-data collection plan."""

    normal: CaptureSeriesPlan
    replay_sources: CaptureSeriesPlan

    fuzzing: tuple[
        FuzzingCapturePlan,
        ...
    ] = ()

    spoofing: tuple[
        SpoofingCapturePlan,
        ...
    ] = ()

    replay: tuple[
        ReplayCapturePlan,
        ...
    ] = ()


@dataclass(frozen=True)
class TrainingDataCollectionResult:
    """Results produced by the training-data collection."""

    normal: tuple[
        ExperimentResult,
        ...
    ]

    replay_sources: tuple[
        ExperimentResult,
        ...
    ]

    fuzzing: tuple[
        ExperimentResult,
        ...
    ] = ()

    spoofing: tuple[
        ExperimentResult,
        ...
    ] = ()

    replay: tuple[
        ExperimentResult,
        ...
    ] = ()


class TrainingDataRunner:
    """
    Coordinate repeated CAN experiments used for ML dataset creation.
    """

    def __init__(
        self,
        experiment_runner: ExperimentRunner,
        interface: str = "vcan0",
        raw_directory: Path = Path("data/raw"),
    ) -> None:
        if not interface:
            raise ValueError(
                "CAN interface must not be empty."
            )

        self.experiment_runner = (
            experiment_runner
        )

        self.interface = interface
        self.raw_directory = Path(
            raw_directory
        )

    def run_initial_collection(
        self,
        plan: TrainingDataPlan,
    ) -> TrainingDataCollectionResult:
        """
        Run the complete configured training-data collection.
        """

        self._validate_plan(plan)

        normal_results = (
            self._run_normal_series(
                plan.normal
            )
        )

        replay_source_results = (
            self._run_normal_series(
                plan.replay_sources
            )
        )

        fuzzing_results = (
            self._run_fuzzing_series(
                plan.fuzzing
            )
        )

        spoofing_results = (
            self._run_spoofing_series(
                plan.spoofing
            )
        )

        replay_results = (
            self._run_replay_series(
                plan.replay
            )
        )

        return TrainingDataCollectionResult(
            normal=tuple(
                normal_results
            ),
            replay_sources=tuple(
                replay_source_results
            ),
            fuzzing=tuple(
                fuzzing_results
            ),
            spoofing=tuple(
                spoofing_results
            ),
            replay=tuple(
                replay_results
            ),
        )

    def _run_normal_series(
        self,
        series: CaptureSeriesPlan,
    ) -> list[ExperimentResult]:
        results: list[
            ExperimentResult
        ] = []

        for capture_id in (
            self._capture_ids(series)
        ):
            result = (
                self.experiment_runner.run_normal(
                    capture_id=capture_id,
                    interface=self.interface,
                    duration=series.duration,
                )
            )

            results.append(result)

        return results

    def _run_fuzzing_series(
        self,
        captures: tuple[
            FuzzingCapturePlan,
            ...
        ],
    ) -> list[ExperimentResult]:
        results: list[
            ExperimentResult
        ] = []

        for capture in captures:
            result = (
                self.experiment_runner.run_fuzzing(
                    capture_id=(
                        capture.capture_id
                    ),
                    attack_run_id=(
                        capture.attack_run_id
                    ),
                    duration=(
                        capture.duration
                    ),
                    attack_start=(
                        capture.attack_start
                    ),
                    attack_duration=(
                        capture.attack_duration
                    ),
                    interval=(
                        capture.interval
                    ),
                    interface=(
                        self.interface
                    ),
                    id_min=(
                        capture.id_min
                    ),
                    id_max=(
                        capture.id_max
                    ),
                    payload_length=(
                        capture.payload_length
                    ),
                    seed=(
                        capture.seed
                    ),
                )
            )

            results.append(result)

        return results

    def _run_spoofing_series(
        self,
        captures: tuple[
            SpoofingCapturePlan,
            ...
        ],
    ) -> list[ExperimentResult]:
        results: list[
            ExperimentResult
        ] = []

        for capture in captures:
            result = (
                self.experiment_runner.run_spoofing(
                    capture_id=(
                        capture.capture_id
                    ),
                    attack_run_id=(
                        capture.attack_run_id
                    ),
                    arbitration_id=(
                        capture.arbitration_id
                    ),
                    data=(
                        capture.data
                    ),
                    duration=(
                        capture.duration
                    ),
                    attack_start=(
                        capture.attack_start
                    ),
                    attack_duration=(
                        capture.attack_duration
                    ),
                    interval=(
                        capture.interval
                    ),
                    interface=(
                        self.interface
                    ),
                )
            )

            results.append(result)

        return results

    def _run_replay_series(
        self,
        captures: tuple[
            ReplayCapturePlan,
            ...
        ],
    ) -> list[ExperimentResult]:
        results: list[
            ExperimentResult
        ] = []

        for capture in captures:
            source_file = (
                self.raw_directory
                / (
                    f"{capture.source_capture_id}"
                    ".csv"
                )
            )

            result = (
                self.experiment_runner.run_replay(
                    capture_id=(
                        capture.capture_id
                    ),
                    attack_run_id=(
                        capture.attack_run_id
                    ),
                    source_file=(
                        source_file
                    ),
                    duration=(
                        capture.duration
                    ),
                    attack_start=(
                        capture.attack_start
                    ),
                    speed=(
                        capture.speed
                    ),
                    interface=(
                        self.interface
                    ),
                )
            )

            results.append(result)

        return results

    @classmethod
    def _validate_plan(
        cls,
        plan: TrainingDataPlan,
    ) -> None:
        cls._validate_series_plan(
            plan.normal
        )

        cls._validate_series_plan(
            plan.replay_sources
        )

        for capture in plan.fuzzing:
            cls._validate_fuzzing_capture(
                capture
            )

        for capture in plan.spoofing:
            cls._validate_spoofing_capture(
                capture
            )

        for capture in plan.replay:
            cls._validate_replay_capture(
                capture
            )

        cls._validate_unique_capture_ids(
            plan
        )

        cls._validate_unique_attack_run_ids(
            plan
        )

        cls._validate_replay_sources(
            plan
        )

    @staticmethod
    def _capture_ids(
        series: CaptureSeriesPlan,
    ) -> list[str]:
        return [
            f"{series.prefix}_{index:03d}"
            for index in range(
                series.start_index,
                (
                    series.start_index
                    + series.capture_count
                ),
            )
        ]

    @staticmethod
    def _validate_series_plan(
        series: CaptureSeriesPlan,
    ) -> None:
        if not series.prefix.strip():
            raise ValueError(
                "Capture prefix must not be empty."
            )

        if series.capture_count <= 0:
            raise ValueError(
                "Capture count must be greater than zero."
            )

        if series.duration <= 0:
            raise ValueError(
                "Capture duration must be greater than zero."
            )

        if series.start_index <= 0:
            raise ValueError(
                "Capture start index must be greater than zero."
            )

    @staticmethod
    def _validate_attack_window(
        *,
        duration: float,
        attack_start: float,
        attack_duration: float,
    ) -> None:
        if duration <= 0:
            raise ValueError(
                "Experiment duration must be greater than zero."
            )

        if attack_start < 0:
            raise ValueError(
                "Attack start must not be negative."
            )

        if attack_duration <= 0:
            raise ValueError(
                "Attack duration must be greater than zero."
            )

        if (
            attack_start
            + attack_duration
            > duration
        ):
            raise ValueError(
                "Attack must fit inside the experiment duration."
            )

    @classmethod
    def _validate_fuzzing_capture(
        cls,
        capture: FuzzingCapturePlan,
    ) -> None:
        cls._validate_capture_identifiers(
            capture.capture_id,
            capture.attack_run_id,
        )

        cls._validate_attack_window(
            duration=capture.duration,
            attack_start=(
                capture.attack_start
            ),
            attack_duration=(
                capture.attack_duration
            ),
        )

        if capture.interval <= 0:
            raise ValueError(
                "Fuzzing interval must be greater than zero."
            )

        if not (
            0
            <= capture.id_min
            <= capture.id_max
            <= 0x7FF
        ):
            raise ValueError(
                "Invalid fuzzing CAN ID range."
            )

        if not (
            0
            <= capture.payload_length
            <= 8
        ):
            raise ValueError(
                "Fuzzing payload length must be between 0 and 8."
            )

    @classmethod
    def _validate_spoofing_capture(
        cls,
        capture: SpoofingCapturePlan,
    ) -> None:
        cls._validate_capture_identifiers(
            capture.capture_id,
            capture.attack_run_id,
        )

        cls._validate_attack_window(
            duration=capture.duration,
            attack_start=(
                capture.attack_start
            ),
            attack_duration=(
                capture.attack_duration
            ),
        )

        if capture.interval <= 0:
            raise ValueError(
                "Spoofing interval must be greater than zero."
            )

        if not (
            0
            <= capture.arbitration_id
            <= 0x7FF
        ):
            raise ValueError(
                "Invalid spoofing CAN ID."
            )

        try:
            payload = bytes.fromhex(
                capture.data
            )
        except ValueError as error:
            raise ValueError(
                "Spoofing payload must contain "
                "valid hexadecimal bytes."
            ) from error

        if len(payload) > 8:
            raise ValueError(
                "Spoofing payload must not exceed 8 bytes."
            )

    @classmethod
    def _validate_replay_capture(
        cls,
        capture: ReplayCapturePlan,
    ) -> None:
        cls._validate_capture_identifiers(
            capture.capture_id,
            capture.attack_run_id,
        )

        if not (
            capture.source_capture_id.strip()
        ):
            raise ValueError(
                "Replay source capture ID must not be empty."
            )

        if capture.duration <= 0:
            raise ValueError(
                "Replay experiment duration must be greater than zero."
            )

        if capture.attack_start < 0:
            raise ValueError(
                "Replay attack start must not be negative."
            )

        if (
            capture.attack_start
            >= capture.duration
        ):
            raise ValueError(
                "Replay attack must start before "
                "the experiment ends."
            )

        if capture.speed <= 0:
            raise ValueError(
                "Replay speed must be greater than zero."
            )

    @staticmethod
    def _validate_capture_identifiers(
        capture_id: str,
        attack_run_id: str,
    ) -> None:
        if not capture_id.strip():
            raise ValueError(
                "Capture ID must not be empty."
            )

        if not attack_run_id.strip():
            raise ValueError(
                "Attack run ID must not be empty."
            )

    @classmethod
    def _validate_unique_capture_ids(
        cls,
        plan: TrainingDataPlan,
    ) -> None:
        capture_ids: list[str] = []

        capture_ids.extend(
            cls._capture_ids(
                plan.normal
            )
        )

        capture_ids.extend(
            cls._capture_ids(
                plan.replay_sources
            )
        )

        capture_ids.extend(
            capture.capture_id
            for capture
            in plan.fuzzing
        )

        capture_ids.extend(
            capture.capture_id
            for capture
            in plan.spoofing
        )

        capture_ids.extend(
            capture.capture_id
            for capture
            in plan.replay
        )

        duplicates = cls._find_duplicates(
            capture_ids
        )

        if duplicates:
            raise ValueError(
                "Training-data plan contains duplicate "
                "capture IDs: "
                f"{duplicates}"
            )

    @classmethod
    def _validate_unique_attack_run_ids(
        cls,
        plan: TrainingDataPlan,
    ) -> None:
        attack_run_ids = [
            capture.attack_run_id
            for capture
            in (
                *plan.fuzzing,
                *plan.spoofing,
                *plan.replay,
            )
        ]

        duplicates = cls._find_duplicates(
            attack_run_ids
        )

        if duplicates:
            raise ValueError(
                "Training-data plan contains duplicate "
                "attack run IDs: "
                f"{duplicates}"
            )

    @classmethod
    def _validate_replay_sources(
        cls,
        plan: TrainingDataPlan,
    ) -> None:
        configured_sources = set(
            cls._capture_ids(
                plan.replay_sources
            )
        )

        for replay_capture in plan.replay:
            if (
                replay_capture.source_capture_id
                not in configured_sources
            ):
                raise ValueError(
                    "Replay capture references an "
                    "unknown replay source: "
                    f"{replay_capture.source_capture_id}"
                )

    @staticmethod
    def _find_duplicates(
        values: list[str],
    ) -> list[str]:
        seen: set[str] = set()
        duplicates: set[str] = set()

        for value in values:
            if value in seen:
                duplicates.add(value)

            seen.add(value)

        return sorted(
            duplicates
        )