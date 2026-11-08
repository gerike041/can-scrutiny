from __future__ import annotations

import math
from dataclasses import dataclass

from can_scrutiny.detection.alert_aggregator import (
    LiveWindowSummary,
)


@dataclass(frozen=True)
class LiveAlert:
    """
    Event-level intrusion alert created from one aggregated
    live detection window.
    """

    label: str

    window_start: float
    window_end: float

    frame_count: int

    evidence_count: int
    evidence_rate: float


class LiveAlertDetector:
    """
    Convert aggregated frame-level ML predictions into
    event-level intrusion alerts.

    The thresholds are applied to LiveWindowSummary objects.
    The underlying machine-learning model is not modified.
    """

    def __init__(
        self,
        *,
        fuzzing_count_threshold: int = 50,
        spoofing_count_threshold: int = 50,
        replay_rate_threshold: float = 0.10,
    ) -> None:
        if fuzzing_count_threshold <= 0:
            raise ValueError("fuzzing_count_threshold must be " "greater than 0.")

        if spoofing_count_threshold <= 0:
            raise ValueError("spoofing_count_threshold must be " "greater than 0.")

        if not math.isfinite(replay_rate_threshold) or not (
            0.0 < replay_rate_threshold <= 1.0
        ):
            raise ValueError("replay_rate_threshold must be " "between 0.0 and 1.0.")

        self._fuzzing_count_threshold = int(fuzzing_count_threshold)

        self._spoofing_count_threshold = int(spoofing_count_threshold)

        self._replay_rate_threshold = float(replay_rate_threshold)

    @property
    def fuzzing_count_threshold(
        self,
    ) -> int:
        return self._fuzzing_count_threshold

    @property
    def spoofing_count_threshold(
        self,
    ) -> int:
        return self._spoofing_count_threshold

    @property
    def replay_rate_threshold(
        self,
    ) -> float:
        return self._replay_rate_threshold

    def evaluate(
        self,
        summary: LiveWindowSummary,
    ) -> tuple[LiveAlert, ...]:
        """
        Evaluate one completed live statistics window.

        More than one alert may be returned if multiple
        attack-specific thresholds are exceeded.
        """

        self._validate_summary(summary)

        alerts: list[LiveAlert] = []

        fuzzing_rate = summary.fuzzing_count / summary.frame_count

        replay_rate = summary.replay_count / summary.frame_count

        spoofing_rate = summary.spoofing_count / summary.frame_count

        if summary.fuzzing_count >= self._fuzzing_count_threshold:
            alerts.append(
                LiveAlert(
                    label="fuzzing",
                    window_start=(summary.window_start),
                    window_end=(summary.window_end),
                    frame_count=(summary.frame_count),
                    evidence_count=(summary.fuzzing_count),
                    evidence_rate=(fuzzing_rate),
                )
            )

        if replay_rate >= self._replay_rate_threshold:
            alerts.append(
                LiveAlert(
                    label="replay",
                    window_start=(summary.window_start),
                    window_end=(summary.window_end),
                    frame_count=(summary.frame_count),
                    evidence_count=(summary.replay_count),
                    evidence_rate=(replay_rate),
                )
            )

        if summary.spoofing_count >= self._spoofing_count_threshold:
            alerts.append(
                LiveAlert(
                    label="spoofing",
                    window_start=(summary.window_start),
                    window_end=(summary.window_end),
                    frame_count=(summary.frame_count),
                    evidence_count=(summary.spoofing_count),
                    evidence_rate=(spoofing_rate),
                )
            )

        return tuple(alerts)

    @staticmethod
    def _validate_summary(
        summary: LiveWindowSummary,
    ) -> None:
        if summary.frame_count <= 0:
            raise ValueError("summary frame_count must be " "greater than 0.")

        counts = (
            summary.normal_count,
            summary.fuzzing_count,
            summary.replay_count,
            summary.spoofing_count,
        )

        if any(count < 0 for count in counts):
            raise ValueError("summary class counts cannot " "be negative.")

        if sum(counts) != summary.frame_count:
            raise ValueError("summary class counts must add up " "to frame_count.")
