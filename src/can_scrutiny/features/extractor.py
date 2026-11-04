from __future__ import annotations

import math
from collections import Counter, deque

import can

PAYLOAD_HISTORY_SIZE = 20
ID_HISTORY_SIZE = 100


class FeatureExtractor:
    """
    Stateful feature extractor for CAN frames.

    The extractor calculates both frame-local and history-based
    machine-learning features.

    History-based features are causal:
    the current frame is added to the internal state only after
    its own features have been calculated.
    """

    FEATURE_NAMES = (
        "arbitration_id",
        "is_extended_id",
        "dlc",
        "byte_0",
        "byte_1",
        "byte_2",
        "byte_3",
        "byte_4",
        "byte_5",
        "byte_6",
        "byte_7",
        "inter_arrival_time",
        "id_inter_arrival_time",
        "same_payload_as_previous_id",
        "changed_byte_count",
        "payload_repeat_count_last_20",
        "payload_unique_ratio_last_20",
        "id_seen_before",
        "id_count_last_100",
    )

    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        """
        Reset all temporal and history state.

        This method must be called between independent captures so
        that one capture cannot influence the features of another.
        """

        # Previous globally observed frame timestamp.
        self._previous_timestamp: float | None = None

        # Previous timestamp for each CAN identifier.
        self._previous_timestamp_by_id: dict[
            tuple[int, bool],
            float,
        ] = {}

        # Previous payload for each CAN identifier.
        self._previous_payload_by_id: dict[
            tuple[int, bool],
            bytes,
        ] = {}

        # Recent payload history for each CAN identifier.
        self._payload_history_by_id: dict[
            tuple[int, bool],
            deque[bytes],
        ] = {}

        # Frequency table belonging to each payload history.
        self._payload_counter_by_id: dict[
            tuple[int, bool],
            Counter[bytes],
        ] = {}

        # Every CAN identifier already observed in the capture.
        self._seen_ids: set[tuple[int, bool]] = set()

        # CAN identifiers of the most recent global frames.
        self._recent_ids: deque[tuple[int, bool]] = deque()

        # Frequency of CAN identifiers within _recent_ids.
        self._recent_id_counts: Counter[tuple[int, bool]] = Counter()

    def extract(
        self,
        message: can.Message,
        timestamp: float,
    ) -> dict[str, int | float]:
        """
        Extract features from one CAN frame.

        Parameters
        ----------
        message:
            CAN message to process.

        timestamp:
            Monotonically non-decreasing timestamp used for temporal
            feature calculation.

        Returns
        -------
        dict[str, int | float]
            Extracted feature values.

        Raises
        ------
        ValueError
            If the timestamp or CAN identifier is invalid.
        """

        timestamp = float(timestamp)

        self._validate_timestamp(timestamp)

        self._validate_arbitration_id(message)

        message_key = (
            int(message.arbitration_id),
            bool(message.is_extended_id),
        )

        payload = bytes(message.data)

        # ---------------------------------------------------------
        # Global inter-arrival time
        # ---------------------------------------------------------

        if self._previous_timestamp is None:
            inter_arrival_time = 0.0

        else:
            inter_arrival_time = timestamp - self._previous_timestamp

        # ---------------------------------------------------------
        # Per-ID inter-arrival time
        # ---------------------------------------------------------

        previous_id_timestamp = self._previous_timestamp_by_id.get(message_key)

        if previous_id_timestamp is None:
            id_inter_arrival_time = 0.0

        else:
            id_inter_arrival_time = timestamp - previous_id_timestamp

        # ---------------------------------------------------------
        # Previous same-ID payload features
        # ---------------------------------------------------------

        previous_payload = self._previous_payload_by_id.get(message_key)

        if previous_payload is None:
            same_payload_as_previous_id = 0
            changed_byte_count = 0

        else:
            same_payload_as_previous_id = int(payload == previous_payload)

            changed_byte_count = self._count_changed_bytes(
                previous_payload,
                payload,
            )

        # ---------------------------------------------------------
        # Payload history
        #
        # Only PREVIOUS frames are visible here.
        # ---------------------------------------------------------

        payload_history = self._payload_history_by_id.get(message_key)

        if payload_history is None:
            payload_history = deque()

            self._payload_history_by_id[message_key] = payload_history

        payload_counter = self._payload_counter_by_id.get(message_key)

        if payload_counter is None:
            payload_counter = Counter()

            self._payload_counter_by_id[message_key] = payload_counter

        payload_repeat_count_last_20 = int(
            payload_counter.get(
                payload,
                0,
            )
        )

        if payload_history:
            payload_unique_ratio_last_20 = len(payload_counter) / len(payload_history)

        else:
            payload_unique_ratio_last_20 = 1.0

        # ---------------------------------------------------------
        # CAN-ID history
        #
        # The current frame is not yet present in either history.
        # ---------------------------------------------------------

        id_seen_before = int(message_key in self._seen_ids)

        id_count_last_100 = int(
            self._recent_id_counts.get(
                message_key,
                0,
            )
        )

        # ---------------------------------------------------------
        # Payload bytes
        #
        # Keep the original byte features in processed datasets for
        # compatibility and analysis. The selected hybrid classifier
        # will not use them directly.
        # ---------------------------------------------------------

        payload_bytes = list(payload[:8])

        payload_bytes.extend([0] * (8 - len(payload_bytes)))

        # ---------------------------------------------------------
        # Build feature dictionary.
        #
        # Ordering intentionally matches FEATURE_NAMES.
        # ---------------------------------------------------------

        features: dict[
            str,
            int | float,
        ] = {
            "arbitration_id": int(message.arbitration_id),
            "is_extended_id": int(message.is_extended_id),
            "dlc": int(message.dlc),
            "byte_0": int(payload_bytes[0]),
            "byte_1": int(payload_bytes[1]),
            "byte_2": int(payload_bytes[2]),
            "byte_3": int(payload_bytes[3]),
            "byte_4": int(payload_bytes[4]),
            "byte_5": int(payload_bytes[5]),
            "byte_6": int(payload_bytes[6]),
            "byte_7": int(payload_bytes[7]),
            "inter_arrival_time": (inter_arrival_time),
            "id_inter_arrival_time": (id_inter_arrival_time),
            "same_payload_as_previous_id": (same_payload_as_previous_id),
            "changed_byte_count": (changed_byte_count),
            "payload_repeat_count_last_20": (payload_repeat_count_last_20),
            "payload_unique_ratio_last_20": (payload_unique_ratio_last_20),
            "id_seen_before": (id_seen_before),
            "id_count_last_100": (id_count_last_100),
        }

        # ---------------------------------------------------------
        # Update original extractor history.
        #
        # This MUST happen after calculation of all current features.
        # ---------------------------------------------------------

        self._previous_timestamp = timestamp

        self._previous_timestamp_by_id[message_key] = timestamp

        self._previous_payload_by_id[message_key] = payload

        # ---------------------------------------------------------
        # Update per-ID payload history.
        # ---------------------------------------------------------

        if len(payload_history) >= PAYLOAD_HISTORY_SIZE:
            oldest_payload = payload_history.popleft()

            payload_counter[oldest_payload] -= 1

            if payload_counter[oldest_payload] <= 0:
                del payload_counter[oldest_payload]

        payload_history.append(payload)

        payload_counter[payload] += 1

        # ---------------------------------------------------------
        # Update global recent-ID history.
        # ---------------------------------------------------------

        if len(self._recent_ids) >= ID_HISTORY_SIZE:
            oldest_key = self._recent_ids.popleft()

            self._recent_id_counts[oldest_key] -= 1

            if self._recent_id_counts[oldest_key] <= 0:
                del self._recent_id_counts[oldest_key]

        self._recent_ids.append(message_key)

        self._recent_id_counts[message_key] += 1

        self._seen_ids.add(message_key)

        return features

    def _validate_timestamp(
        self,
        timestamp: float,
    ) -> None:
        """
        Validate timestamp before modifying extractor state.
        """

        if not math.isfinite(timestamp):
            raise ValueError("timestamp must be finite.")

        if (
            self._previous_timestamp is not None
            and timestamp < self._previous_timestamp
        ):
            raise ValueError("timestamp must be monotonically increasing.")

    @staticmethod
    def _validate_arbitration_id(
        message: can.Message,
    ) -> None:
        """
        Validate standard and extended CAN identifiers.
        """

        arbitration_id = int(message.arbitration_id)

        if arbitration_id < 0:
            raise ValueError("CAN arbitration ID must not be negative.")

        if message.is_extended_id:
            if arbitration_id > 0x1FFFFFFF:
                raise ValueError(
                    "Extended CAN arbitration ID "
                    "must be between 0x00000000 "
                    "and 0x1FFFFFFF."
                )

        else:
            if arbitration_id > 0x7FF:
                raise ValueError(
                    "Standard CAN arbitration ID " "must be between 0x000 " "and 0x7FF."
                )

    @staticmethod
    def _validate_dlc_and_payload(
        message: can.Message,
    ) -> None:
        """
        Validate classic CAN DLC and payload consistency.
        """

        dlc = int(message.dlc)

        payload_length = len(message.data)

        if dlc < 0 or dlc > 8:
            raise ValueError("CAN DLC must be between 0 and 8.")

        if payload_length != dlc:
            raise ValueError("CAN DLC must match payload length.")

    @staticmethod
    def _count_changed_bytes(
        previous_payload: bytes,
        current_payload: bytes,
    ) -> int:
        """
        Count changed byte positions between two payloads.

        Bytes that exist only in one of the payloads are also
        considered changed.
        """

        shared_length = min(
            len(previous_payload),
            len(current_payload),
        )

        changed_byte_count = sum(
            1
            for index in range(shared_length)
            if (previous_payload[index] != current_payload[index])
        )

        changed_byte_count += abs(len(previous_payload) - len(current_payload))

        return changed_byte_count
