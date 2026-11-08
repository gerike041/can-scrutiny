import pytest

from can_scrutiny.detection.alert_aggregator import (
    LiveAlertAggregator,
)
from can_scrutiny.detection.live_detector import (
    LiveDetectionResult,
)


def make_result(
    *,
    timestamp: float,
    arbitration_id: int = 0x244,
    label: str = "normal",
    attack_probability: float = 0.10,
) -> LiveDetectionResult:
    label_ids = {
        "normal": 0,
        "fuzzing": 1,
        "replay": 2,
        "spoofing": 3,
    }

    return LiveDetectionResult(
        timestamp=timestamp,
        arbitration_id=arbitration_id,
        is_extended_id=False,
        dlc=8,
        label_id=label_ids[label],
        label=label,
        is_attack=(label != "normal"),
        attack_probability=(attack_probability),
    )


def test_aggregator_builds_window_summary():
    aggregator = LiveAlertAggregator(window_duration=10.0)

    assert (
        aggregator.add(
            make_result(
                timestamp=0.0,
                label="normal",
                attack_probability=0.10,
            )
        )
        is None
    )

    assert (
        aggregator.add(
            make_result(
                timestamp=1.0,
                arbitration_id=0x244,
                label="replay",
                attack_probability=0.80,
            )
        )
        is None
    )

    assert (
        aggregator.add(
            make_result(
                timestamp=2.0,
                arbitration_id=0x188,
                label="fuzzing",
                attack_probability=0.70,
            )
        )
        is None
    )

    summary = aggregator.add(
        make_result(
            timestamp=10.0,
            label="normal",
            attack_probability=0.20,
        )
    )

    assert summary is not None

    assert summary.window_start == pytest.approx(0.0)

    assert summary.window_end == pytest.approx(10.0)

    assert summary.frame_count == 3

    assert summary.normal_count == 1
    assert summary.fuzzing_count == 1
    assert summary.replay_count == 1
    assert summary.spoofing_count == 0

    assert summary.attack_count == 2

    assert summary.attack_rate == pytest.approx(2 / 3)

    assert summary.mean_attack_probability == pytest.approx((0.10 + 0.80 + 0.70) / 3)

    assert summary.max_attack_probability == pytest.approx(0.80)


def test_aggregator_tracks_attack_ids():
    aggregator = LiveAlertAggregator(window_duration=10.0)

    aggregator.add(
        make_result(
            timestamp=0.0,
            arbitration_id=0x244,
            label="replay",
            attack_probability=0.7,
        )
    )

    aggregator.add(
        make_result(
            timestamp=1.0,
            arbitration_id=0x244,
            label="replay",
            attack_probability=0.8,
        )
    )

    aggregator.add(
        make_result(
            timestamp=2.0,
            arbitration_id=0x188,
            label="fuzzing",
            attack_probability=0.9,
        )
    )

    summary = aggregator.flush()

    assert summary is not None

    assert summary.attack_id_counts == (
        (
            0x244,
            2,
        ),
        (
            0x188,
            1,
        ),
    )

    assert summary.top_attack_ids(1) == (
        (
            0x244,
            2,
        ),
    )


def test_flush_returns_partial_window():
    aggregator = LiveAlertAggregator(window_duration=10.0)

    aggregator.add(
        make_result(
            timestamp=100.0,
            label="normal",
        )
    )

    aggregator.add(
        make_result(
            timestamp=102.0,
            label="normal",
        )
    )

    summary = aggregator.flush()

    assert summary is not None

    assert summary.window_start == pytest.approx(100.0)

    assert summary.window_end == pytest.approx(102.0)

    assert summary.frame_count == 2

    assert summary.attack_count == 0

    assert summary.attack_rate == pytest.approx(0.0)

    assert aggregator.flush() is None


def test_aggregator_rejects_decreasing_timestamp():
    aggregator = LiveAlertAggregator(window_duration=10.0)

    aggregator.add(make_result(timestamp=10.0))

    with pytest.raises(
        ValueError,
        match="monotonically increasing",
    ):
        aggregator.add(make_result(timestamp=9.0))


@pytest.mark.parametrize(
    "window_duration",
    [
        0.0,
        -1.0,
        float("inf"),
    ],
)
def test_aggregator_rejects_invalid_window_duration(
    window_duration,
):
    with pytest.raises(ValueError):
        LiveAlertAggregator(window_duration=(window_duration))
