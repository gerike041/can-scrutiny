import math

import pytest

from can_scrutiny.dataset.matcher import (
    FrameLabel,
    FrameSignature,
    GroundTruthFrame,
    GroundTruthMatcher,
    ProcessedFrame,
)


def create_signature(
    arbitration_id=0x244,
    is_extended_id=False,
    dlc=3,
    data=b"\x11\x22\x33",
    channel="vcan0",
):
    return FrameSignature(
        arbitration_id=arbitration_id,
        is_extended_id=is_extended_id,
        dlc=dlc,
        data=data,
        channel=channel,
    )


def test_exact_timestamp_match():
    signature = create_signature()

    processed_frames = [
        ProcessedFrame(
            index=0,
            timestamp=100.0,
            signature=signature,
        ),
    ]

    ground_truth_frames = [
        GroundTruthFrame(
            timestamp=100.0,
            attack_run_id="spoof_001",
            capture_id="capture_001",
            attack_type="spoofing",
            sequence_number=0,
            signature=signature,
        ),
    ]

    matcher = GroundTruthMatcher()

    matches = matcher.match(
        processed_frames,
        ground_truth_frames,
    )

    assert matches == {
        0: FrameLabel(
            label="spoofing",
            attack_run_id="spoof_001",
        )
    }


def test_match_within_timestamp_tolerance():
    signature = create_signature()

    processed_frames = [
        ProcessedFrame(
            index=5,
            timestamp=100.004,
            signature=signature,
        ),
    ]

    ground_truth_frames = [
        GroundTruthFrame(
            timestamp=100.0,
            attack_run_id="fuzz_001",
            capture_id="capture_001",
            attack_type="fuzzing",
            sequence_number=0,
            signature=signature,
        ),
    ]

    matcher = GroundTruthMatcher(
        timestamp_tolerance=0.005,
    )

    matches = matcher.match(
        processed_frames,
        ground_truth_frames,
    )

    assert matches[5].label == "fuzzing"
    assert matches[5].attack_run_id == "fuzz_001"


def test_closest_matching_frame_is_selected():
    signature = create_signature()

    processed_frames = [
        ProcessedFrame(
            index=10,
            timestamp=100.001,
            signature=signature,
        ),
        ProcessedFrame(
            index=11,
            timestamp=100.004,
            signature=signature,
        ),
    ]

    ground_truth_frames = [
        GroundTruthFrame(
            timestamp=100.0035,
            attack_run_id="spoof_001",
            capture_id="capture_001",
            attack_type="spoofing",
            sequence_number=0,
            signature=signature,
        ),
    ]

    matcher = GroundTruthMatcher(
        timestamp_tolerance=0.005,
    )

    matches = matcher.match(
        processed_frames,
        ground_truth_frames,
    )

    assert 11 in matches
    assert 10 not in matches


def test_processed_frame_can_only_be_matched_once():
    signature = create_signature()

    processed_frames = [
        ProcessedFrame(
            index=20,
            timestamp=100.001,
            signature=signature,
        ),
        ProcessedFrame(
            index=21,
            timestamp=100.002,
            signature=signature,
        ),
    ]

    ground_truth_frames = [
        GroundTruthFrame(
            timestamp=100.0011,
            attack_run_id="spoof_001",
            capture_id="capture_001",
            attack_type="spoofing",
            sequence_number=0,
            signature=signature,
        ),
        GroundTruthFrame(
            timestamp=100.0021,
            attack_run_id="spoof_001",
            capture_id="capture_001",
            attack_type="spoofing",
            sequence_number=1,
            signature=signature,
        ),
    ]

    matcher = GroundTruthMatcher()

    matches = matcher.match(
        processed_frames,
        ground_truth_frames,
    )

    assert set(matches.keys()) == {
        20,
        21,
    }

    assert matches[20].label == "spoofing"
    assert matches[21].label == "spoofing"


def test_frame_outside_timestamp_tolerance_is_rejected():
    signature = create_signature()

    processed_frames = [
        ProcessedFrame(
            index=0,
            timestamp=100.010,
            signature=signature,
        ),
    ]

    ground_truth_frames = [
        GroundTruthFrame(
            timestamp=100.0,
            attack_run_id="spoof_001",
            capture_id="capture_001",
            attack_type="spoofing",
            sequence_number=0,
            signature=signature,
        ),
    ]

    matcher = GroundTruthMatcher(
        timestamp_tolerance=0.005,
    )

    with pytest.raises(RuntimeError) as error:
        matcher.match(
            processed_frames,
            ground_truth_frames,
        )

    assert "spoof_001" in str(error.value)
    assert "sequence 0" in str(error.value)


def test_different_payload_does_not_match():
    processed_signature = create_signature(
        data=b"\x11\x22\x33",
    )

    ground_truth_signature = create_signature(
        data=b"\xAA\xBB\xCC",
    )

    processed_frames = [
        ProcessedFrame(
            index=0,
            timestamp=100.0,
            signature=processed_signature,
        ),
    ]

    ground_truth_frames = [
        GroundTruthFrame(
            timestamp=100.0,
            attack_run_id="fuzz_001",
            capture_id="capture_001",
            attack_type="fuzzing",
            sequence_number=0,
            signature=ground_truth_signature,
        ),
    ]

    matcher = GroundTruthMatcher()

    with pytest.raises(RuntimeError):
        matcher.match(
            processed_frames,
            ground_truth_frames,
        )


def test_standard_and_extended_ids_are_matched_separately():
    standard_signature = create_signature(
        arbitration_id=0x123,
        is_extended_id=False,
    )

    extended_signature = create_signature(
        arbitration_id=0x123,
        is_extended_id=True,
    )

    processed_frames = [
        ProcessedFrame(
            index=0,
            timestamp=100.0,
            signature=standard_signature,
        ),
        ProcessedFrame(
            index=1,
            timestamp=100.0,
            signature=extended_signature,
        ),
    ]

    ground_truth_frames = [
        GroundTruthFrame(
            timestamp=100.0,
            attack_run_id="spoof_001",
            capture_id="capture_001",
            attack_type="spoofing",
            sequence_number=0,
            signature=extended_signature,
        ),
    ]

    matcher = GroundTruthMatcher()

    matches = matcher.match(
        processed_frames,
        ground_truth_frames,
    )

    assert 1 in matches
    assert 0 not in matches


def test_channel_is_part_of_frame_signature():
    processed_signature = create_signature(
        channel="vcan0",
    )

    ground_truth_signature = create_signature(
        channel="vcan1",
    )

    processed_frames = [
        ProcessedFrame(
            index=0,
            timestamp=100.0,
            signature=processed_signature,
        ),
    ]

    ground_truth_frames = [
        GroundTruthFrame(
            timestamp=100.0,
            attack_run_id="spoof_001",
            capture_id="capture_001",
            attack_type="spoofing",
            sequence_number=0,
            signature=ground_truth_signature,
        ),
    ]

    matcher = GroundTruthMatcher()

    with pytest.raises(RuntimeError):
        matcher.match(
            processed_frames,
            ground_truth_frames,
        )


def test_empty_ground_truth_returns_no_matches():
    signature = create_signature()

    processed_frames = [
        ProcessedFrame(
            index=0,
            timestamp=100.0,
            signature=signature,
        ),
    ]

    matcher = GroundTruthMatcher()

    matches = matcher.match(
        processed_frames,
        [],
    )

    assert matches == {}


def test_duplicate_processed_indices_are_rejected():
    signature = create_signature()

    processed_frames = [
        ProcessedFrame(
            index=0,
            timestamp=100.0,
            signature=signature,
        ),
        ProcessedFrame(
            index=0,
            timestamp=100.1,
            signature=signature,
        ),
    ]

    matcher = GroundTruthMatcher()

    with pytest.raises(ValueError) as error:
        matcher.match(
            processed_frames,
            [],
        )

    assert "unique" in str(error.value)


def test_negative_processed_index_is_rejected():
    signature = create_signature()

    processed_frames = [
        ProcessedFrame(
            index=-1,
            timestamp=100.0,
            signature=signature,
        ),
    ]

    matcher = GroundTruthMatcher()

    with pytest.raises(ValueError):
        matcher.match(
            processed_frames,
            [],
        )


@pytest.mark.parametrize(
    "timestamp_tolerance",
    [
        -0.001,
        math.nan,
        math.inf,
        -math.inf,
    ],
)
def test_invalid_timestamp_tolerance_is_rejected(
    timestamp_tolerance,
):
    with pytest.raises(ValueError):
        GroundTruthMatcher(
            timestamp_tolerance=timestamp_tolerance,
        )


def test_non_finite_processed_timestamp_is_rejected():
    signature = create_signature()

    processed_frames = [
        ProcessedFrame(
            index=0,
            timestamp=math.nan,
            signature=signature,
        ),
    ]

    matcher = GroundTruthMatcher()

    with pytest.raises(ValueError):
        matcher.match(
            processed_frames,
            [],
        )


def test_invalid_ground_truth_sequence_number_is_rejected():
    signature = create_signature()

    ground_truth_frames = [
        GroundTruthFrame(
            timestamp=100.0,
            attack_run_id="spoof_001",
            capture_id="capture_001",
            attack_type="spoofing",
            sequence_number=-1,
            signature=signature,
        ),
    ]

    matcher = GroundTruthMatcher()

    with pytest.raises(ValueError):
        matcher.match(
            [],
            ground_truth_frames,
        )


@pytest.mark.parametrize(
    "attack_run_id, attack_type",
    [
        ("", "spoofing"),
        ("spoof_001", ""),
    ],
)
def test_empty_ground_truth_identifiers_are_rejected(
    attack_run_id,
    attack_type,
):
    signature = create_signature()

    ground_truth_frames = [
        GroundTruthFrame(
            timestamp=100.0,
            attack_run_id=attack_run_id,
            capture_id="capture_001",
            attack_type=attack_type,
            sequence_number=0,
            signature=signature,
        ),
    ]

    matcher = GroundTruthMatcher()

    with pytest.raises(ValueError):
        matcher.match(
            [],
            ground_truth_frames,
        )