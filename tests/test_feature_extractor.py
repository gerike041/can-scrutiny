import math

import can
import pytest

from can_scrutiny.features.extractor import FeatureExtractor


def test_first_frame_extracts_basic_features():
    extractor = FeatureExtractor()

    message = can.Message(
        arbitration_id=0x244,
        is_extended_id=False,
        data=[0x11, 0x22, 0x33],
    )

    features = extractor.extract(
        message=message,
        timestamp=100.0,
    )

    assert features["arbitration_id"] == 0x244
    assert features["is_extended_id"] == 0
    assert features["dlc"] == 3

    assert features["byte_0"] == 0x11
    assert features["byte_1"] == 0x22
    assert features["byte_2"] == 0x33

    assert features["byte_3"] == 0
    assert features["byte_4"] == 0
    assert features["byte_5"] == 0
    assert features["byte_6"] == 0
    assert features["byte_7"] == 0

    assert features["inter_arrival_time"] == 0.0
    assert features["id_inter_arrival_time"] == 0.0
    assert features["same_payload_as_previous_id"] == 0
    assert features["changed_byte_count"] == 0


def test_inter_arrival_time_uses_previous_frame():
    extractor = FeatureExtractor()

    first_message = can.Message(
        arbitration_id=0x100,
        is_extended_id=False,
        data=[0x11],
    )

    second_message = can.Message(
        arbitration_id=0x200,
        is_extended_id=False,
        data=[0x22],
    )

    extractor.extract(
        message=first_message,
        timestamp=100.0,
    )

    features = extractor.extract(
        message=second_message,
        timestamp=100.25,
    )

    assert features["inter_arrival_time"] == pytest.approx(0.25)


def test_id_inter_arrival_time_uses_previous_same_id():
    extractor = FeatureExtractor()

    message_244_first = can.Message(
        arbitration_id=0x244,
        is_extended_id=False,
        data=[0x11],
    )

    different_id_message = can.Message(
        arbitration_id=0x123,
        is_extended_id=False,
        data=[0x22],
    )

    message_244_second = can.Message(
        arbitration_id=0x244,
        is_extended_id=False,
        data=[0x33],
    )

    extractor.extract(
        message=message_244_first,
        timestamp=100.0,
    )

    extractor.extract(
        message=different_id_message,
        timestamp=100.02,
    )

    features = extractor.extract(
        message=message_244_second,
        timestamp=100.05,
    )

    assert features["inter_arrival_time"] == pytest.approx(0.03)

    assert features["id_inter_arrival_time"] == pytest.approx(0.05)


def test_same_payload_as_previous_id_is_detected():
    extractor = FeatureExtractor()

    first_message = can.Message(
        arbitration_id=0x244,
        is_extended_id=False,
        data=[0x11, 0x22, 0x33],
    )

    second_message = can.Message(
        arbitration_id=0x244,
        is_extended_id=False,
        data=[0x11, 0x22, 0x33],
    )

    extractor.extract(
        message=first_message,
        timestamp=100.0,
    )

    features = extractor.extract(
        message=second_message,
        timestamp=100.1,
    )

    assert features["same_payload_as_previous_id"] == 1
    assert features["changed_byte_count"] == 0


def test_changed_byte_count_detects_changed_positions():
    extractor = FeatureExtractor()

    first_message = can.Message(
        arbitration_id=0x244,
        is_extended_id=False,
        data=[
            0x11,
            0x22,
            0x33,
            0x44,
        ],
    )

    second_message = can.Message(
        arbitration_id=0x244,
        is_extended_id=False,
        data=[
            0x11,
            0xFF,
            0x33,
            0xAA,
        ],
    )

    extractor.extract(
        message=first_message,
        timestamp=100.0,
    )

    features = extractor.extract(
        message=second_message,
        timestamp=100.1,
    )

    assert features["same_payload_as_previous_id"] == 0
    assert features["changed_byte_count"] == 2


def test_changed_byte_count_detects_payload_length_change():
    extractor = FeatureExtractor()

    first_message = can.Message(
        arbitration_id=0x244,
        is_extended_id=False,
        data=[0x11, 0x22],
    )

    second_message = can.Message(
        arbitration_id=0x244,
        is_extended_id=False,
        data=[0x11, 0x22, 0x00],
    )

    extractor.extract(
        message=first_message,
        timestamp=100.0,
    )

    features = extractor.extract(
        message=second_message,
        timestamp=100.1,
    )

    assert features["same_payload_as_previous_id"] == 0
    assert features["changed_byte_count"] == 1


def test_different_can_ids_have_independent_payload_history():
    extractor = FeatureExtractor()

    first_id_message = can.Message(
        arbitration_id=0x100,
        is_extended_id=False,
        data=[0x11],
    )

    second_id_message = can.Message(
        arbitration_id=0x200,
        is_extended_id=False,
        data=[0x11],
    )

    extractor.extract(
        message=first_id_message,
        timestamp=100.0,
    )

    features = extractor.extract(
        message=second_id_message,
        timestamp=100.1,
    )

    assert features["id_inter_arrival_time"] == 0.0
    assert features["same_payload_as_previous_id"] == 0
    assert features["changed_byte_count"] == 0


def test_standard_and_extended_ids_use_separate_history():
    extractor = FeatureExtractor()

    standard_message = can.Message(
        arbitration_id=0x123,
        is_extended_id=False,
        data=[0x11],
    )

    extended_message = can.Message(
        arbitration_id=0x123,
        is_extended_id=True,
        data=[0x11],
    )

    extractor.extract(
        message=standard_message,
        timestamp=100.0,
    )

    features = extractor.extract(
        message=extended_message,
        timestamp=100.1,
    )

    assert features["id_inter_arrival_time"] == 0.0
    assert features["same_payload_as_previous_id"] == 0


def test_reset_clears_previous_state():
    extractor = FeatureExtractor()

    message = can.Message(
        arbitration_id=0x244,
        is_extended_id=False,
        data=[0x11, 0x22],
    )

    extractor.extract(
        message=message,
        timestamp=100.0,
    )

    extractor.reset()

    features = extractor.extract(
        message=message,
        timestamp=200.0,
    )

    assert features["inter_arrival_time"] == 0.0
    assert features["id_inter_arrival_time"] == 0.0
    assert features["same_payload_as_previous_id"] == 0
    assert features["changed_byte_count"] == 0


def test_rejects_decreasing_timestamp():
    extractor = FeatureExtractor()

    first_message = can.Message(
        arbitration_id=0x100,
        is_extended_id=False,
        data=[0x11],
    )

    second_message = can.Message(
        arbitration_id=0x200,
        is_extended_id=False,
        data=[0x22],
    )

    extractor.extract(
        message=first_message,
        timestamp=100.0,
    )

    with pytest.raises(ValueError) as error:
        extractor.extract(
            message=second_message,
            timestamp=99.0,
        )

    assert "monotonically increasing" in str(error.value)


@pytest.mark.parametrize(
    "timestamp",
    [
        math.nan,
        math.inf,
        -math.inf,
    ],
)
def test_rejects_non_finite_timestamp(timestamp):
    extractor = FeatureExtractor()

    message = can.Message(
        arbitration_id=0x100,
        is_extended_id=False,
        data=[0x11],
    )

    with pytest.raises(ValueError):
        extractor.extract(
            message=message,
            timestamp=timestamp,
        )


def test_rejects_invalid_standard_can_id():
    extractor = FeatureExtractor()

    message = can.Message(
        arbitration_id=0x800,
        is_extended_id=False,
        data=[0x11],
        check=False,
    )

    with pytest.raises(ValueError):
        extractor.extract(
            message=message,
            timestamp=100.0,
        )


def test_rejects_invalid_extended_can_id():
    extractor = FeatureExtractor()

    message = can.Message(
        arbitration_id=0x20000000,
        is_extended_id=True,
        data=[0x11],
        check=False,
    )

    with pytest.raises(ValueError):
        extractor.extract(
            message=message,
            timestamp=100.0,
        )


def test_feature_names_match_returned_features():
    extractor = FeatureExtractor()

    message = can.Message(
        arbitration_id=0x123,
        is_extended_id=False,
        data=[0x11, 0x22],
    )

    features = extractor.extract(
        message=message,
        timestamp=100.0,
    )

    assert tuple(features.keys()) == FeatureExtractor.FEATURE_NAMES


def test_first_frame_has_empty_history_features():
    extractor = FeatureExtractor()

    message = can.Message(
        arbitration_id=0x244,
        data=[
            0x01,
            0x02,
            0x03,
            0x04,
            0x05,
            0x06,
            0x07,
            0x08,
        ],
        is_extended_id=False,
    )

    features = extractor.extract(
        message,
        timestamp=1.0,
    )

    assert features["payload_repeat_count_last_20"] == 0

    assert features["payload_unique_ratio_last_20"] == 1.0

    assert features["id_seen_before"] == 0

    assert features["id_count_last_100"] == 0


def test_payload_history_detects_non_consecutive_repeat():
    extractor = FeatureExtractor()

    first = can.Message(
        arbitration_id=0x244,
        data=[
            0xAA,
            0x55,
            0xAA,
            0x55,
            0xAA,
            0x55,
            0xAA,
            0x55,
        ],
        is_extended_id=False,
    )

    second = can.Message(
        arbitration_id=0x244,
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
        is_extended_id=False,
    )

    third = can.Message(
        arbitration_id=0x244,
        data=[
            0xAA,
            0x55,
            0xAA,
            0x55,
            0xAA,
            0x55,
            0xAA,
            0x55,
        ],
        is_extended_id=False,
    )

    extractor.extract(
        first,
        timestamp=1.0,
    )

    extractor.extract(
        second,
        timestamp=2.0,
    )

    features = extractor.extract(
        third,
        timestamp=3.0,
    )

    assert features["same_payload_as_previous_id"] == 0

    assert features["payload_repeat_count_last_20"] == 1

    assert features["payload_unique_ratio_last_20"] == 1.0


def test_id_history_tracks_previous_occurrences():
    extractor = FeatureExtractor()

    first = can.Message(
        arbitration_id=0x244,
        data=[0x01],
        is_extended_id=False,
    )

    other = can.Message(
        arbitration_id=0x188,
        data=[0x02],
        is_extended_id=False,
    )

    third = can.Message(
        arbitration_id=0x244,
        data=[0x03],
        is_extended_id=False,
    )

    first_features = extractor.extract(
        first,
        timestamp=1.0,
    )

    extractor.extract(
        other,
        timestamp=2.0,
    )

    third_features = extractor.extract(
        third,
        timestamp=3.0,
    )

    assert first_features["id_seen_before"] == 0

    assert first_features["id_count_last_100"] == 0

    assert third_features["id_seen_before"] == 1

    assert third_features["id_count_last_100"] == 1


def test_reset_clears_history_features():
    extractor = FeatureExtractor()

    message = can.Message(
        arbitration_id=0x244,
        data=[
            0xAA,
            0x55,
        ],
        is_extended_id=False,
    )

    extractor.extract(
        message,
        timestamp=1.0,
    )

    extractor.extract(
        message,
        timestamp=2.0,
    )

    extractor.reset()

    features = extractor.extract(
        message,
        timestamp=3.0,
    )

    assert features["payload_repeat_count_last_20"] == 0

    assert features["payload_unique_ratio_last_20"] == 1.0

    assert features["id_seen_before"] == 0

    assert features["id_count_last_100"] == 0
