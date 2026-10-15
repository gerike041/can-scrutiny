import time

import can

from can_scrutiny.attacks.base import AttackGenerator

class SpoofingAttack(AttackGenerator):
    """Inject crafted CAN frames using a selected arbitration ID."""

    def __init__(
        self, 
        interface: str,
        capture_id: str,
        attack_run_id: str, 
        arbitration_id: int,
        payload: bytes,
        frame_count: int = 100,
        interval: float =0.01,
        is_extended_id: bool = False, 
        ground_truth_directory = "data/ground_truth"
    ):
        super().__init__(
            interface = interface, 
            capture_id = capture_id,
            attack_run_id = attack_run_id, 
            attack_type = "spoofing", 
            ground_truth_directory = ground_truth_directory
        )


        # Chacking can be refactord and collected between the files
        if frame_count <= 0:
            raise ValueError(
                "frame_count must be greater than zero."
            )

        if interval < 0:
            raise ValueError(
                "interval cannot be negative."
            )

        max_id = (
            0x1FFFFFFF
            if is_extended_id
            else 0x7FF
        )

        if not 0 <= arbitration_id <= max_id:
            raise ValueError(
                "arbitration_id is outside the valid CAN ID range."
            )

        if not isinstance(payload, (bytes, bytearray)):
            raise TypeError(
                "payload must be bytes or bytearray."
            )

        if not 0 <= len(payload) <= 8:
            raise ValueError(
                "payload length must be between 0 and 8 bytes."
            )

        self.arbitration_id = arbitration_id
        self.payload = bytes(payload)
        self.frame_count = frame_count
        self.interval = interval
        self.is_extended_id = is_extended_id

    def _create_message(self) -> can.Message:
        """Create one spoofed CAN frame."""

        return can.Message(
            arbitration_id= self.arbitration_id,
            is_extended_id= self.is_extended_id,
            data= self.payload
        )

    def run(self) -> None:
        """Inject the configured spoofed CAN frames."""

        for frame_index in range(self.frame_count):
            message = self._create_message()

            self._send_and_log(message)

            if (
                self.interval > 0
                and frame_index < self.frame_count - 1
            ):
                time.sleep(self.interval)