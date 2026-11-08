import pytest

from can_scrutiny.detection.alert_aggregator import (
    LiveWindowSummary,
)
from can_scrutiny.detection.alert_detector import (
    LiveAlertDetector,
)


def make_summary(
    *,
    frame_count: int = 20000,
    normal_count: int = 19700,
    fuzzing_count: int = 0,
    replay_count: int = 300,
    spoofing_count: int = 0,
) -> LiveWindowSummary:
    attack_count = fuzzing_count + replay_count + spoofing_count

    return LiveWindowSummary(
        window_start=0.0,
        window_end=10.0,
        frame_count=frame_count,
        normal_count=normal_count,
        fuzzing_count=fuzzing_count,
        replay_count=replay_count,
        spoofing_count=spoofing_count,
        attack_count=attack_count,
        attack_rate=(attack_count / frame_count),
        mean_attack_probability=0.05,
        max_attack_probability=0.99,
        attack_id_counts=(),
    )


def test_normal_baseline_does_not_raise_alert():
    detector = LiveAlertDetector()

    summary = make_summary()

    alerts = detector.evaluate(summary)

    assert alerts == ()


def test_fuzzing_threshold_raises_alert():
    detector = LiveAlertDetector()

    summary = make_summary(
        frame_count=20000,
        normal_count=19250,
        fuzzing_count=500,
        replay_count=250,
        spoofing_count=0,
    )

    alerts = detector.evaluate(summary)

    assert len(alerts) == 1

    alert = alerts[0]

    assert alert.label == "fuzzing"

    assert alert.evidence_count == 500

    assert alert.evidence_rate == pytest.approx(500 / 20000)


def test_spoofing_threshold_raises_alert():
    detector = LiveAlertDetector()

    summary = make_summary(
        frame_count=20000,
        normal_count=19250,
        fuzzing_count=0,
        replay_count=250,
        spoofing_count=500,
    )

    alerts = detector.evaluate(summary)

    assert len(alerts) == 1

    alert = alerts[0]

    assert alert.label == "spoofing"

    assert alert.evidence_count == 500

    assert alert.evidence_rate == pytest.approx(500 / 20000)


def test_replay_rate_threshold_raises_alert():
    detector = LiveAlertDetector()

    summary = make_summary(
        frame_count=30000,
        normal_count=17000,
        fuzzing_count=0,
        replay_count=13000,
        spoofing_count=0,
    )

    alerts = detector.evaluate(summary)

    assert len(alerts) == 1

    alert = alerts[0]

    assert alert.label == "replay"

    assert alert.evidence_count == 13000

    assert alert.evidence_rate == pytest.approx(13000 / 30000)


def test_values_below_thresholds_do_not_raise_alert():
    detector = LiveAlertDetector(
        fuzzing_count_threshold=50,
        spoofing_count_threshold=50,
        replay_rate_threshold=0.10,
    )

    summary = make_summary(
        frame_count=20000,
        normal_count=18003,
        fuzzing_count=49,
        replay_count=1899,
        spoofing_count=49,
    )

    alerts = detector.evaluate(summary)

    assert alerts == ()


def test_multiple_attack_types_can_raise_multiple_alerts():
    detector = LiveAlertDetector()

    summary = make_summary(
        frame_count=20000,
        normal_count=16900,
        fuzzing_count=500,
        replay_count=2500,
        spoofing_count=100,
    )

    alerts = detector.evaluate(summary)

    assert [alert.label for alert in alerts] == [
        "fuzzing",
        "replay",
        "spoofing",
    ]


@pytest.mark.parametrize(
    (
        "kwargs",
        "expected_message",
    ),
    [
        (
            {
                "fuzzing_count_threshold": 0,
            },
            "fuzzing_count_threshold",
        ),
        (
            {
                "spoofing_count_threshold": 0,
            },
            "spoofing_count_threshold",
        ),
        (
            {
                "replay_rate_threshold": 0.0,
            },
            "replay_rate_threshold",
        ),
        (
            {
                "replay_rate_threshold": 1.1,
            },
            "replay_rate_threshold",
        ),
    ],
)
def test_detector_rejects_invalid_thresholds(
    kwargs,
    expected_message,
):
    with pytest.raises(
        ValueError,
        match=expected_message,
    ):
        LiveAlertDetector(**kwargs)
