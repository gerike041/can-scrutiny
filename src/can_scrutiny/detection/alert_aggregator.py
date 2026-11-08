from __future__ import annotations

import math
from collections import Counter
from dataclasses import dataclass

from can_scrutiny.detection.live_detector import (
    LiveDetectionResult,
)

SUPPORTED_LABELS = (
    "normal",
    "fuzzing",
    "replay",
    "spoofing",
)


@dataclass(frozen=True)
class LiveWindowSummary:
    """
    Aggregated statistics for one live detection time window.
    """

    window_start: float
    window_end: float

    frame_count: int

    normal_count: int
    fuzzing_count: int
    replay_count: int
    spoofing_count: int

    attack_count: int
    attack_rate: float

    mean_attack_probability: float
    max_attack_probability: float

    attack_id_counts: tuple[
        tuple[int, int],
        ...,
    ]

    def top_attack_ids(
        self,
        limit: int = 5,
    ) -> tuple[
        tuple[int, int],
        ...,
    ]:
        """
        Return the CAN IDs that produced the most
        attack-labelled frames.
        """

        if limit <= 0:
            raise ValueError("limit must be greater than 0.")

        return self.attack_id_counts[:limit]


class LiveAlertAggregator:
    """
    Aggregate frame-level ML predictions into fixed-duration
    live monitoring windows.

    This class does not decide whether an intrusion event
    should be raised. It only measures the frame-level model
    behaviour.

    The current production model therefore remains unchanged.
    """

    def __init__(
        self,
        *,
        window_duration: float = 10.0,
    ) -> None:
        if not math.isfinite(window_duration) or window_duration <= 0.0:
            raise ValueError(
                "window_duration must be a " "finite value greater than 0."
            )

        self._window_duration = float(window_duration)

        self.reset()

    @property
    def window_duration(
        self,
    ) -> float:
        return self._window_duration

    def reset(
        self,
    ) -> None:
        self._window_start: float | None = None

        self._last_timestamp: float | None = None

        self._frame_count = 0

        self._label_counts: Counter[str] = Counter()

        self._attack_id_counts: Counter[int] = Counter()

        self._attack_probability_sum = 0.0

        self._max_attack_probability = 0.0

    def add(
        self,
        result: LiveDetectionResult,
    ) -> LiveWindowSummary | None:
        """
        Add one frame-level prediction.

        Returns a completed summary when the current result
        starts a new time window. Otherwise returns None.
        """

        timestamp = float(result.timestamp)

        self._validate_result(result)

        if self._last_timestamp is not None and timestamp < self._last_timestamp:
            raise ValueError(
                "Live detection timestamps must be " "monotonically increasing."
            )

        completed_summary = None

        if self._window_start is None:
            self._window_start = timestamp

        elif timestamp - self._window_start >= self._window_duration:
            completed_summary = self._build_summary(
                window_end=(self._window_start + self._window_duration)
            )

            self._reset_window(timestamp)

        self._record(result)

        self._last_timestamp = timestamp

        return completed_summary

    def flush(
        self,
    ) -> LiveWindowSummary | None:
        """
        Return the currently open partial window.

        Used when live detection stops before the current
        window reaches its full duration.
        """

        if self._window_start is None or self._frame_count == 0:
            return None

        window_end = (
            self._last_timestamp
            if self._last_timestamp is not None
            else self._window_start
        )

        summary = self._build_summary(window_end=window_end)

        self.reset()

        return summary

    def _reset_window(
        self,
        start_timestamp: float,
    ) -> None:
        self._window_start = float(start_timestamp)

        self._frame_count = 0

        self._label_counts.clear()

        self._attack_id_counts.clear()

        self._attack_probability_sum = 0.0

        self._max_attack_probability = 0.0

    def _record(
        self,
        result: LiveDetectionResult,
    ) -> None:
        self._frame_count += 1

        self._label_counts[result.label] += 1

        attack_probability = float(result.attack_probability)

        self._attack_probability_sum += attack_probability

        self._max_attack_probability = max(
            self._max_attack_probability,
            attack_probability,
        )

        if result.is_attack:
            self._attack_id_counts[int(result.arbitration_id)] += 1

    def _build_summary(
        self,
        *,
        window_end: float,
    ) -> LiveWindowSummary:
        if self._window_start is None or self._frame_count == 0:
            raise RuntimeError("Cannot build an empty live window.")

        normal_count = self._label_counts["normal"]

        fuzzing_count = self._label_counts["fuzzing"]

        replay_count = self._label_counts["replay"]

        spoofing_count = self._label_counts["spoofing"]

        attack_count = fuzzing_count + replay_count + spoofing_count

        attack_rate = attack_count / self._frame_count

        mean_attack_probability = self._attack_probability_sum / self._frame_count

        sorted_attack_ids = tuple(
            sorted(
                self._attack_id_counts.items(),
                key=lambda item: (
                    -item[1],
                    item[0],
                ),
            )
        )

        return LiveWindowSummary(
            window_start=(self._window_start),
            window_end=float(window_end),
            frame_count=(self._frame_count),
            normal_count=normal_count,
            fuzzing_count=fuzzing_count,
            replay_count=replay_count,
            spoofing_count=spoofing_count,
            attack_count=attack_count,
            attack_rate=attack_rate,
            mean_attack_probability=(mean_attack_probability),
            max_attack_probability=(self._max_attack_probability),
            attack_id_counts=(sorted_attack_ids),
        )

    @staticmethod
    def _validate_result(
        result: LiveDetectionResult,
    ) -> None:
        timestamp = float(result.timestamp)

        probability = float(result.attack_probability)

        if not math.isfinite(timestamp):
            raise ValueError("result timestamp must be finite.")

        if result.label not in SUPPORTED_LABELS:
            raise ValueError("Unsupported live detection label: " f"{result.label}")

        expected_attack = result.label != "normal"

        if bool(result.is_attack) != expected_attack:
            raise ValueError(
                "Live detection label and " "is_attack flag are inconsistent."
            )

        if not math.isfinite(probability) or not (0.0 <= probability <= 1.0):
            raise ValueError("attack_probability must be " "between 0.0 and 1.0.")
