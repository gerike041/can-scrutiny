from types import SimpleNamespace

import can
import pytest

from can_scrutiny.detection.live_detector import (
    LiveDetector,
)
from can_scrutiny.ml.hybrid_predictor import (
    HYBRID_FEATURE_COLUMNS,
)


def make_message() -> can.Message:
    return can.Message(
        arbitration_id=0x244,
        is_extended_id=False,
        data=[
            0x10,
            0x20,
            0x30,
            0x40,
            0x50,
            0x60,
            0x70,
            0x80,
        ],
    )


def test_process_message_passes_only_hybrid_features():
    received = {}

    class FakePredictor:
        def predict(
            self,
            features,
        ):
            received["features"] = dict(features)

            return SimpleNamespace(
                label_id=0,
                label="normal",
                is_attack=False,
                attack_probability=0.10,
            )

    detector = LiveDetector(
        predictor=FakePredictor(),
    )

    result = detector.process_message(
        make_message(),
        timestamp=10.0,
    )

    assert tuple(received["features"].keys()) == HYBRID_FEATURE_COLUMNS

    assert "byte_0" not in (received["features"])

    assert "byte_7" not in (received["features"])

    assert result.timestamp == pytest.approx(10.0)

    assert result.arbitration_id == 0x244

    assert result.label_id == 0

    assert result.label == "normal"

    assert result.is_attack is False

    assert result.attack_probability == pytest.approx(0.10)


def test_live_detector_preserves_feature_history():
    predictions = []

    class FakePredictor:
        def predict(
            self,
            features,
        ):
            predictions.append(dict(features))

            return SimpleNamespace(
                label_id=0,
                label="normal",
                is_attack=False,
                attack_probability=0.10,
            )

    detector = LiveDetector(
        predictor=FakePredictor(),
    )

    message = make_message()

    detector.process_message(
        message,
        timestamp=10.0,
    )

    detector.process_message(
        message,
        timestamp=10.1,
    )

    first = predictions[0]

    second = predictions[1]

    assert first["inter_arrival_time"] == pytest.approx(0.0)

    assert first["id_inter_arrival_time"] == pytest.approx(0.0)

    assert first["id_seen_before"] == 0

    assert first["id_count_last_100"] == 0

    assert first["payload_repeat_count_last_20"] == 0

    assert second["inter_arrival_time"] == pytest.approx(0.1)

    assert second["id_inter_arrival_time"] == pytest.approx(0.1)

    assert second["same_payload_as_previous_id"] == 1

    assert second["id_seen_before"] == 1

    assert second["id_count_last_100"] == 1

    assert second["payload_repeat_count_last_20"] == 1


def test_reset_clears_feature_history():
    predictions = []

    class FakePredictor:
        def predict(
            self,
            features,
        ):
            predictions.append(dict(features))

            return SimpleNamespace(
                label_id=0,
                label="normal",
                is_attack=False,
                attack_probability=0.10,
            )

    detector = LiveDetector(
        predictor=FakePredictor(),
    )

    message = make_message()

    detector.process_message(
        message,
        timestamp=10.0,
    )

    detector.process_message(
        message,
        timestamp=10.1,
    )

    detector.reset()

    detector.process_message(
        message,
        timestamp=1.0,
    )

    after_reset = predictions[-1]

    assert after_reset["inter_arrival_time"] == pytest.approx(0.0)

    assert after_reset["id_inter_arrival_time"] == pytest.approx(0.0)

    assert after_reset["id_seen_before"] == 0

    assert after_reset["id_count_last_100"] == 0

    assert after_reset["payload_repeat_count_last_20"] == 0


def test_process_message_uses_clock_when_timestamp_is_omitted():
    received = {}

    class FakePredictor:
        def predict(
            self,
            features,
        ):
            received["features"] = dict(features)

            return SimpleNamespace(
                label_id=3,
                label="spoofing",
                is_attack=True,
                attack_probability=0.97,
            )

    detector = LiveDetector(
        predictor=FakePredictor(),
        clock=lambda: 123.456,
    )

    result = detector.process_message(make_message())

    assert result.timestamp == pytest.approx(123.456)

    assert result.label_id == 3

    assert result.label == "spoofing"

    assert result.is_attack is True

    assert result.attack_probability == pytest.approx(0.97)


def test_from_model_directory_loads_hybrid_models(
    monkeypatch,
):
    from pathlib import Path

    import can_scrutiny.detection.live_detector as live_detector_module

    received = {}

    class FakePredictor:
        def predict(
            self,
            features,
        ):
            return SimpleNamespace(
                label_id=0,
                label="normal",
                is_attack=False,
                attack_probability=0.10,
            )

    class FakeHybridPredictor:
        @classmethod
        def from_files(
            cls,
            stage1_model_file,
            stage2_model_file,
            attack_threshold,
        ):
            received["stage1"] = stage1_model_file

            received["stage2"] = stage2_model_file

            received["threshold"] = attack_threshold

            return FakePredictor()

    monkeypatch.setattr(
        live_detector_module,
        "HybridPredictor",
        FakeHybridPredictor,
    )

    detector = live_detector_module.LiveDetector.from_model_directory(
        "models/test-hybrid",
        attack_threshold=0.60,
    )

    assert received["stage1"] == Path(
        "models/test-hybrid/" "stage1-attack-detector.joblib"
    )

    assert received["stage2"] == Path(
        "models/test-hybrid/" "stage2-attack-classifier.joblib"
    )

    assert received["threshold"] == pytest.approx(0.60)

    result = detector.process_message(
        make_message(),
        timestamp=1.0,
    )

    assert result.label == "normal"
