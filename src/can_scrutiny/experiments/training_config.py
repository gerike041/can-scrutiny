from dataclasses import dataclass
from pathlib import Path

import yaml

from can_scrutiny.experiments.training_data import (
    CaptureSeriesPlan,
    FuzzingCapturePlan,
    ReplayCapturePlan,
    SpoofingCapturePlan,
    TrainingDataPlan,
)


@dataclass(frozen=True)
class LoadedTrainingDataConfig:
    """Parsed training-data collection configuration."""

    interface: str
    plan: TrainingDataPlan


class TrainingDataConfigLoader:
    """Load training-data collection configuration from YAML."""

    def load(
        self,
        config_path: Path,
    ) -> LoadedTrainingDataConfig:
        if not config_path.exists():
            raise FileNotFoundError(
                "Training-data config does not exist: "
                f"{config_path}"
            )

        if not config_path.is_file():
            raise ValueError(
                "Training-data config is not a file: "
                f"{config_path}"
            )

        try:
            with config_path.open(
                "r",
                encoding="utf-8",
            ) as config_file:
                raw_config = yaml.safe_load(
                    config_file
                )
        except yaml.YAMLError as error:
            raise ValueError(
                "Invalid training-data YAML configuration."
            ) from error

        if not isinstance(
            raw_config,
            dict,
        ):
            raise ValueError(
                "Training-data configuration must "
                "contain a YAML mapping."
            )

        interface = self._require_string(
            raw_config,
            "interface",
        )

        normal = self._parse_series(
            raw_config,
            "normal",
        )

        replay_sources = self._parse_series(
            raw_config,
            "replay_sources",
        )

        fuzzing = self._parse_fuzzing(
            raw_config
        )

        spoofing = self._parse_spoofing(
            raw_config
        )

        replay = self._parse_replay(
            raw_config
        )

        return LoadedTrainingDataConfig(
            interface=interface,
            plan=TrainingDataPlan(
                normal=normal,
                replay_sources=replay_sources,
                fuzzing=fuzzing,
                spoofing=spoofing,
                replay=replay,
            ),
        )

    @classmethod
    def _parse_series(
        cls,
        config: dict,
        key: str,
    ) -> CaptureSeriesPlan:
        value = config.get(key)

        if not isinstance(
            value,
            dict,
        ):
            raise ValueError(
                f"Configuration section '{key}' "
                "must be a mapping."
            )

        prefix = cls._require_string(
            value,
            "prefix",
        )

        capture_count = cls._require_int(
            value,
            "capture_count",
        )

        duration = cls._require_number(
            value,
            "duration",
        )

        start_index = value.get(
            "start_index",
            1,
        )

        if (
            isinstance(start_index, bool)
            or not isinstance(
                start_index,
                int,
            )
        ):
            raise ValueError(
                f"'{key}.start_index' must "
                "be an integer."
            )

        return CaptureSeriesPlan(
            prefix=prefix,
            capture_count=capture_count,
            duration=duration,
            start_index=start_index,
        )

    @classmethod
    def _parse_fuzzing(
        cls,
        config: dict,
    ) -> tuple[FuzzingCapturePlan, ...]:
        entries = cls._optional_list(
            config,
            "fuzzing",
        )

        results = []

        for index, entry in enumerate(
            entries,
            start=1,
        ):
            cls._require_mapping(
                entry,
                "fuzzing",
                index,
            )

            seed = entry.get("seed")

            if seed is not None:
                if (
                    isinstance(seed, bool)
                    or not isinstance(seed, int)
                ):
                    raise ValueError(
                        "'fuzzing.seed' must "
                        "be an integer or null."
                    )

            results.append(
                FuzzingCapturePlan(
                    capture_id=cls._require_string(
                        entry,
                        "capture_id",
                    ),
                    attack_run_id=cls._require_string(
                        entry,
                        "attack_run_id",
                    ),
                    duration=cls._require_number(
                        entry,
                        "duration",
                    ),
                    attack_start=cls._require_number(
                        entry,
                        "attack_start",
                    ),
                    attack_duration=cls._require_number(
                        entry,
                        "attack_duration",
                    ),
                    interval=cls._require_number(
                        entry,
                        "interval",
                    ),
                    id_min=cls._require_integer_value(
                        entry,
                        "id_min",
                    ),
                    id_max=cls._require_integer_value(
                        entry,
                        "id_max",
                    ),
                    payload_length=cls._require_int(
                        entry,
                        "payload_length",
                    ),
                    seed=seed,
                )
            )

        return tuple(results)

    @classmethod
    def _parse_spoofing(
        cls,
        config: dict,
    ) -> tuple[SpoofingCapturePlan, ...]:
        entries = cls._optional_list(
            config,
            "spoofing",
        )

        results = []

        for index, entry in enumerate(
            entries,
            start=1,
        ):
            cls._require_mapping(
                entry,
                "spoofing",
                index,
            )

            results.append(
                SpoofingCapturePlan(
                    capture_id=cls._require_string(
                        entry,
                        "capture_id",
                    ),
                    attack_run_id=cls._require_string(
                        entry,
                        "attack_run_id",
                    ),
                    duration=cls._require_number(
                        entry,
                        "duration",
                    ),
                    attack_start=cls._require_number(
                        entry,
                        "attack_start",
                    ),
                    attack_duration=cls._require_number(
                        entry,
                        "attack_duration",
                    ),
                    arbitration_id=(
                        cls._require_integer_value(
                            entry,
                            "arbitration_id",
                        )
                    ),
                    data=cls._require_string(
                        entry,
                        "data",
                    ),
                    interval=cls._require_number(
                        entry,
                        "interval",
                    ),
                )
            )

        return tuple(results)

    @classmethod
    def _parse_replay(
        cls,
        config: dict,
    ) -> tuple[ReplayCapturePlan, ...]:
        entries = cls._optional_list(
            config,
            "replay",
        )

        results = []

        for index, entry in enumerate(
            entries,
            start=1,
        ):
            cls._require_mapping(
                entry,
                "replay",
                index,
            )

            results.append(
                ReplayCapturePlan(
                    capture_id=cls._require_string(
                        entry,
                        "capture_id",
                    ),
                    attack_run_id=cls._require_string(
                        entry,
                        "attack_run_id",
                    ),
                    source_capture_id=(
                        cls._require_string(
                            entry,
                            "source_capture_id",
                        )
                    ),
                    duration=cls._require_number(
                        entry,
                        "duration",
                    ),
                    attack_start=cls._require_number(
                        entry,
                        "attack_start",
                    ),
                    speed=cls._require_number(
                        entry,
                        "speed",
                    ),
                )
            )

        return tuple(results)

    @staticmethod
    def _optional_list(
        config: dict,
        key: str,
    ) -> list:
        value = config.get(
            key,
            [],
        )

        if not isinstance(
            value,
            list,
        ):
            raise ValueError(
                f"Configuration section '{key}' "
                "must be a list."
            )

        return value

    @staticmethod
    def _require_mapping(
        value,
        section: str,
        index: int,
    ) -> None:
        if not isinstance(
            value,
            dict,
        ):
            raise ValueError(
                f"Entry {index} in section "
                f"'{section}' must be a mapping."
            )

    @staticmethod
    def _require_string(
        mapping: dict,
        key: str,
    ) -> str:
        value = mapping.get(key)

        if (
            not isinstance(value, str)
            or not value.strip()
        ):
            raise ValueError(
                f"'{key}' must be a non-empty string."
            )

        return value

    @staticmethod
    def _require_int(
        mapping: dict,
        key: str,
    ) -> int:
        value = mapping.get(key)

        if (
            isinstance(value, bool)
            or not isinstance(
                value,
                int,
            )
        ):
            raise ValueError(
                f"'{key}' must be an integer."
            )

        return value

    @staticmethod
    def _require_integer_value(
        mapping: dict,
        key: str,
    ) -> int:
        value = mapping.get(key)

        if isinstance(value, bool):
            raise ValueError(
                f"'{key}' must be an integer."
            )

        if isinstance(value, int):
            return value

        if isinstance(value, str):
            try:
                return int(
                    value,
                    0,
                )
            except ValueError as error:
                raise ValueError(
                    f"'{key}' must contain "
                    "a valid integer value."
                ) from error

        raise ValueError(
            f"'{key}' must be an integer."
        )

    @staticmethod
    def _require_number(
        mapping: dict,
        key: str,
    ) -> float:
        value = mapping.get(key)

        if (
            isinstance(value, bool)
            or not isinstance(
                value,
                (int, float),
            )
        ):
            raise ValueError(
                f"'{key}' must be numeric."
            )

        return float(value)