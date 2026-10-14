import csv
import time
from pathlib import Path

import can

from can_scrutiny.attacks.base import AttackGenerator

class ReplayAttack(AttackGenerator):
    """Replay CAN frames from preveousli recorded CAN Capture"""

    REQUIRED_COLUMNS = {
        "relative_time",
        "arbitration_id",
        "is_extended_id",
        "dlc",
        "data",
    }

    def __init__(
        self, 
        interface: str, 
        capture_id: str, 
        attack_run_id: str,
        source_file: str,
        ground_truth_directory = "data/ground_truth",
        speed: float = 1.0,
    ):
        super().__init__(
            interface = interface, 
            capture_id = capture_id, 
            attack_run_id = attack_run_id, 
            attack_type = "replay", 
            ground_truth_directory = ground_truth_directory
        )

        if speed <= 0:
            raise ValueError(
                "speed must be bigger than zero"
            )

        self.source_file = Path(source_file)
        self.speed = speed

    def _parse_extended_id(self, value: str)->bool:
        """Convert CSV bool text to Python boolean"""

        normalize_value = value.strip().lower()

        if normalize_value == "true":
            return True
        
        if normalize_value == "false":
            return False

        raise ValueError(
            f"Invalid is_extended_id value: '{value}'."
        )

    def _read_source_frames(self):
        """Read and validate CAN frames from the source capture."""

        if not self.source_file.exists():
            raise RuntimeError(
                f"Replay source file does not exist: "
                f"{self.source_file}"
            )

        with self.source_file.open(
            newline=""
        ) as csv_file:

            reader = csv.DictReader(csv_file)

            if reader.fieldnames is None:
                raise RuntimeError(
                    "Replay source file does not contain a CSV header."
                )

            missing_columns = (
                self.REQUIRED_COLUMNS 
                - set(reader.fieldnames)
            )

            if missing_columns:
                raise RuntimeError(
                    "Replay source file is missing required columns: "
                    + ", ".join(sorted(missing_columns))
                )

            frame_found = False

            for row_number, row in enumerate(
                reader,
                start=2,
            ):
                try:
                    relative_time = float(
                        row["relative_time"]
                    )

                    arbitration_id = int(
                        row["arbitration_id"]
                    )

                    is_extended_id = self._parse_extended_id(
                        row["is_extended_id"]
                    )

                    dlc = int(
                        row["dlc"]
                    )

                    data = bytes.fromhex(
                        row["data"]
                    )
                except (ValueError, TypeError) as error:
                    raise RuntimeError(
                        f"Invalid CAN data in replay source "
                        f"at row {row_number}."
                    ) from error

                if relative_time < 0:
                    raise RuntimeError(
                        f"Negative relative_time at row "
                        f"{row_number}."
                    )

                max_id = (
                    0x1FFFFFFF
                    if is_extended_id
                    else 0x7FF  
                )

                if not 0 <= arbitration_id <= max_id:
                    raise RuntimeError(
                        f"Invalid arbitration_id at row "
                        f"{row_number}."
                    )

                if not 0 <= dlc <= 8:
                    raise RuntimeError(
                        f"Invalid DLC at row {row_number}."
                    )

                if len(data) != dlc:
                    raise RuntimeError(
                        f"DLC does not match payload length "
                        f"at row {row_number}."
                    )

                message = can.Message(
                    arbitration_id= arbitration_id,
                    is_extended_id= is_extended_id,
                    data= data
                )

                frame_found = True

                yield relative_time, message

            if not frame_found:
                raise RuntimeError(
                    "Replay source file does not contain any CAN frames."
                )

    def run(self) -> None:
        """Replay the recorded CAN frames using their original timing."""

        previous_relative_time = None

        for relative_time, message in self._read_source_frames():

            if previous_relative_time is not None:
                delay = (
                    relative_time - previous_relative_time
                ) / self.speed

                if delay < 0:
                    raise RuntimeError(
                        "Replay source relative_time values "
                        "must be monotonically increasing."
                    )

                if delay > 0:
                    time.sleep(delay)

            self._send_and_log(message)

            previous_relative_time = relative_time

