import csv
from pathlib import Path
from typing import TextIO

import can

class GroundTruthLogger:
    """Store ground-truth information about injected CAN frames"""

    def __init__(
            self,
            attack_run_id: str,
            capture_id: str,
            attack_type: str,
            interface: str,
            output_directory: str = "data/ground_truth"
            ):
        self.attack_run_id = attack_run_id
        self.capture_id = capture_id
        self.attack_type = attack_type
        self.interface = interface
        self.output_directory = Path(output_directory)

        self.output_file = (
            self.output_directory / f"{self.attack_run_id}.csv"
        )

        self.sequence_number = 0

        self.csv_file: TextIO | None = None

    def start(self)-> None:
        """Create ground-truth file and crate its header"""

        if self.csv_file is not None:
            raise RuntimeError(
                "Ground truth logging is already has been started"
            )

        self.output_directory.mkdir(
            parents= True,
            exist_ok= True
        )

        try:
            self.csv_file = self.output_file.open(
                "x",
                newline= ""
            )


        except FileExistsError as error:
            raise RuntimeError(
                f"Ground-truth file for attack run"
                f"{self.attack_run_id} already exists: "
                f"{self.output_file}"
            ) from error

        self.writer = csv.writer(self.csv_file)

        self.writer.writerow(
            [
                "timestamp",
                "attack_run_id",
                "capture_id",
                "attack_type",
                "sequence_number",
                "arbitration_id",
                "is_extended_id",
                "dlc",
                "data",
                "channel",
            ]
        )

        self.csv_file.flush

    def log_frame(
            self,
            message: can.Message,
            timestamp: float, #date?
    ) -> None:
        """Record one succesfully injected CAN frame"""

        if self.csv_file is None or self.writer is None:
            raise RuntimeError(
                "Ground-truth logging has not been started"
            )
        self.sequence_number += 1

        self.writer.writerow(
            [
                f"{timestamp:.6f}",
                self.attack_run_id,
                self.capture_id,
                self.attack_type,
                self.sequence_number,
                message.arbitration_id,
                str(message.is_extended_id).lower(),
                message.dlc,
                message.data.hex().upper(),
                self.interface,
            ]
        )

        self.csv_file.flush

    def close(self)-> None:
        """ Close the ground-truth file."""

        if self.csv_file is not None:
            self.csv_file.close()
            self.csv_file = None
            self.writer = None