import math
from itertools import zip_longest

import can


class FeatureExtractor:
    """Extract machine-learning features from CAN frames."""

    #Only works with standard can frames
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
    )

    def __init__(self):
        self.reset()

    def reset(self) ->  None:
        """Reset all state derived from previously processed frames."""

        self.previous_timestamp: float | None = None

        self.previous_timestamp_by_id: dict[
            tuple[int, bool],
            float,
        ] = {}

        self.previous_payload_by_id: dict[
            tuple[int, bool],
            bytes,
        ] = {}

    def extract(
      self,
      message: can.Message,
      timestamp: float,      
    )-> dict[str, int | float]:
        """Extract features from one CAN frame."""

        self._validate_frame(
            message = message,
            timestamp = timestamp
        )

        timestamp = float(timestamp)
        data = bytes(message.data)

        frame_key = (
            message.arbitration_id,
            message.is_extended_id
        )

        # Time since the previous CAN frame.
        if self.previous_timestamp is None:
            inter_arrival_time = 0.0
        else:
            inter_arrival_time = (
                timestamp - self.previous_timestamp
            )

        if inter_arrival_time < 0:
            raise ValueError(
                "CAN frame timestamps must be monotonically increasing."
            )

        previous_id_timestamp = (
            self.previous_timestamp_by_id.get(
                frame_key
            )
        )

        # Time since the previous frame with the same CAN ID.
        if previous_id_timestamp is None:
            id_inter_arrival_time = 0.0
        else:
            id_inter_arrival_time = (
                timestamp - previous_id_timestamp
            )
        
        if id_inter_arrival_time < 0:
            raise ValueError(
                "CAN frame timestamps must be monotonically increasing."
            )

        previous_payload = (
            self.previous_payload_by_id.get(
                frame_key
            )
        )

        if previous_payload is None:
            same_payload_as_previous_id = 0
            changed_byte_count = 0
        else:
            same_payload_as_previous_id = int(
                data == previous_payload
            )

            changed_byte_count = sum(
                1
                for previous_byte, current_byte in zip_longest(
                    previous_payload,
                    data,
                    fillvalue= None
                )
                if previous_byte != current_byte
            )
        padded_data = data + bytes(
            8 - len(data) 
        )

        features = {
            "arbitration_id": message.arbitration_id,
            "is_extended_id": int(
                message.is_extended_id
            ),
            "dlc": message.dlc,
            "byte_0": padded_data[0],
            "byte_1": padded_data[1],
            "byte_2": padded_data[2],
            "byte_3": padded_data[3],
            "byte_4": padded_data[4],
            "byte_5": padded_data[5],
            "byte_6": padded_data[6],
            "byte_7": padded_data[7],
            "inter_arrival_time": inter_arrival_time,
            "id_inter_arrival_time": id_inter_arrival_time,
            "same_payload_as_previous_id": (
                same_payload_as_previous_id
            ),
            "changed_byte_count": changed_byte_count,
        }

        # Update internal state only after successful extraction.

        self.previous_timestamp = timestamp

        self.previous_timestamp_by_id[
            frame_key
        ] = timestamp

        self.previous_payload_by_id[
            frame_key
        ] = data

        return features

    def _validate_frame(
            self,
            message = can.Message,
            timestamp = float
    ) -> None:
        """Validate a CAN frame before feature extraction."""

        if not math.isfinite(float(timestamp)):
            raise ValueError(
                "timestamp must be a finite number."
            )

        if message.dlc < 0 or message.dlc > 8:
            raise ValueError(
                "DLC must be between 0 and 8."
            )

        if len(message.data) != message.dlc:
            raise ValueError(
                "DLC does not match payload length."
            )

        max_id = (
            0x1FFFFFFF
            if message.is_extended_id
            else 0x7FF
        )

        if not 0 <= message.arbitration_id <= max_id:
            raise ValueError(
                "arbitration_id is outside the valid CAN ID range."
            )