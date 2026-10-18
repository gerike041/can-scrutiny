import math
from collections import defaultdict
from dataclasses import dataclass

@dataclass(frozen=True)
class FrameSignature:
    """Properties used to identify the content of a CAN frame."""

    arbitration_id: int
    is_extended_id: bool
    dlc: int
    data: bytes
    channel: str

@dataclass(frozen=True)
class ProcessedFrame:
    """Reference to one processed CAN frame."""

    index: int
    timestamp: float
    signature: FrameSignature


@dataclass(frozen=True)
class GroundTruthFrame:
    """One CAN frame recorded by the GroundTruthLogger."""

    timestamp: float
    attack_run_id: str
    capture_id: str
    attack_type: str
    sequence_number: int
    signature: FrameSignature


@dataclass(frozen=True)
class FrameLabel:
    """Attack label assigned to a processed CAN frame."""

    label: str
    attack_run_id: str

class GroundTruthMatcher:
    """Match injected ground-truth frames to processed CAN frames."""

    def __init__(
        self,
        timestamp_tolerance: float = 0.005,
    ):
        if not math.isfinite(timestamp_tolerance):
            raise ValueError(
                "timestamp_tolerance must be finite."
            )

        if timestamp_tolerance < 0:
            raise ValueError(
                "timestamp_tolerance cannot be negative."
            )

        self.timestamp_tolerance = timestamp_tolerance

    def match(
      self,
      processed_frames: list[ProcessedFrame],
      ground_truth_frames: list[GroundTruthFrame]      
    ) -> dict[int, FrameLabel]:
        """
        Match ground-truth frames to processed CAN frames.

        Each processed frame can be matched at most once.
        """
        self._validate_processed_frames(
            processed_frames
        )

        self._validate_ground_truth_frames(
            ground_truth_frames
        )

        frames_by_signature: dict[
            FrameSignature,
            list[ProcessedFrame],
        ] = defaultdict(list)

        for frame in processed_frames:
            frames_by_signature[
                frame.signature
            ].append(frame)

        used_processed_indices: set[int] = set()

        matches: dict[
            int,
            FrameLabel,
        ] = {}

        sorted_ground_truth = sorted(
            ground_truth_frames,
            key=lambda frame: (
                frame.timestamp,
                frame.attack_run_id,
                frame.sequence_number,
            ),
        )

        for ground_truth_frame in sorted_ground_truth:
            candidates = []

            for processed_frame in frames_by_signature.get(
                ground_truth_frame.signature,
                [],
            ):
                if (
                    processed_frame.index
                    in used_processed_indices
                ):
                    continue

                timestamp_difference = abs(
                    processed_frame.timestamp
                    - ground_truth_frame.timestamp
                )

                if (
                    timestamp_difference
                    <= self.timestamp_tolerance
                ):
                    candidates.append(
                        (
                            timestamp_difference,
                            processed_frame,
                        )
                    )

            if not candidates:
                raise RuntimeError(
                    "Unable to match ground-truth frame "
                    f"from attack run "
                    f"'{ground_truth_frame.attack_run_id}', "
                    f"sequence "
                    f"{ground_truth_frame.sequence_number}."
                )

            _, best_match = min(
                candidates,
                key=lambda item: (
                    item[0],
                    item[1].index,
                ),
            )

            used_processed_indices.add(
                best_match.index
            )

            matches[best_match.index] = FrameLabel(
                label=ground_truth_frame.attack_type,
                attack_run_id=(
                    ground_truth_frame.attack_run_id
                ),
            )

        return matches

    
    @staticmethod
    def _validate_processed_frames(
        processed_frames: list[ProcessedFrame],
    ) -> None:
        """Validate processed frame references."""

        seen_indices: set[int] = set()

        for frame in processed_frames:
            if frame.index < 0:
                raise ValueError(
                    "Processed frame index cannot be negative."
                )

            if frame.index in seen_indices:
                raise ValueError(
                    "Processed frame indices must be unique."
                )

            seen_indices.add(
                frame.index
            )

            if not math.isfinite(
                frame.timestamp
            ):
                raise ValueError(
                    "Processed frame timestamp must be finite."
                )
    
    @staticmethod
    def _validate_ground_truth_frames(
        ground_truth_frames: list[GroundTruthFrame],
    ) -> None:
        """Validate ground-truth frame references."""

        for frame in ground_truth_frames:
            if not math.isfinite(
                frame.timestamp
            ):
                raise ValueError(
                    "Ground-truth frame timestamp must be finite."
                )

            if frame.sequence_number < 0:
                raise ValueError(
                    "Ground-truth sequence number "
                    "cannot be negative."
                )

            if not frame.attack_run_id:
                raise ValueError(
                    "attack_run_id cannot be empty."
                )

            if not frame.attack_type:
                raise ValueError(
                    "attack_type cannot be empty."
                )