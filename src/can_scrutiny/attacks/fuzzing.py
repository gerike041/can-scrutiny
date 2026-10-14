import random
import time

import can

from can_scrutiny.attacks.base import AttackGenerator

class FuzzingAttack(AttackGenerator):
    """Generate random CAN frames for fuzzing experiments"""
    #TODO: This sholution is gerating random can id-s too, need to make it real ids

    def __init__(
            self, 
            interface: str, 
            capture_id: str, 
            attack_run_id: str,
            ground_truth_directory = "data/ground_truth",
            frame_count: int = 100,
            interval: float = 0.01,
            id_min: int = 0x000,
            id_max: int = 0x7FF,
            payload_length: int = 8,
            seed: int | None = None,
    ):
        super().__init__(
            interface = interface, 
            capture_id = capture_id,
            attack_run_id = attack_run_id,
            attack_type= "fuzzing",
            ground_truth_directory = ground_truth_directory
        )

        if frame_count <= 0:
            raise ValueError(
                "frame_count must be bigger than 0"
            )

        if frame_count < 0:
            raise ValueError(
                "frame can not be negative"
            )

        if not 0 <= id_min <= 0x7FF:
            raise ValueError(
                "id_min must be between 0x000 and 0x7FF."
            )

        if not 0 <= id_max <= 0x7FF:
            raise ValueError(
                "id_max must be between 0x000 and 0x7FF."
            )

        if id_min > id_max:
            raise ValueError(
                "id_min cannot be greater than id_max."
            )

        if not 0 <= payload_length <= 8:
            raise ValueError(
                "payload_length must be between 0 and 8."
            )
        if interval < 0:
            raise ValueError(
                "interval cannot be negative."
            )

        self.farame_count = frame_count
        self.interval = interval
        self.id_min = id_min
        self.id_max = id_max
        self.payload_length = payload_length

        self.random_generator = random.Random(seed)


    def _generate_message(self)-> can.Message:
        """Generate one random CAN frame"""

        arbitration_id = self.random_generator.randint(
            self.id_min,
            self.id_max
        )

        data = bytes(
            self.random_generator.randint(0,255)
            for _ in range(self.payload_length)
        )

        return can.Message(
            arbitration_id= arbitration_id,
            is_extended_id=False,
            data= data
        )

    def run(self)-> None:
        """Genearte and inject the configured number of fuzzing frames"""

        for frame_index in range(self.farame_count):
            message = self._generate_message()

            self._send_and_log(message)

            if(
                self.interval > 0
                and frame_index < self.farame_count-1
            ):
                time.sleep(self.interval)