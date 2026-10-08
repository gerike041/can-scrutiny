import socket
import time
from abc import ABC, abstractmethod

import can

from can_scrutiny.attacks.ground_truth import GroundTruthLogger

class AttackGenerator(ABC):
    """Base class for CAN attack generators. """

    def __init__(
            self,
            interface: str,
            capture_id: str,
            attack_run_id: str,
            attack_type: str,
            ground_truth_directory: str = "data/ground_truth"
    ):
        self.interface = interface
        self.capture_id = capture_id
        self.attack_run_id = attack_run_id
        self.attack_type = attack_type

        self.bus = None

        self.ground_truth_logger = GroundTruthLogger(
            attack_run_id= self.attack_run_id,
            capture_id= self.capture_id,
            attack_type= self.attack_type,
            interface= self.interface,
            output_directory= ground_truth_directory
        )

    def _validate_interface(self)-> None:
        """Check whether the configured CAN interface exists."""

        try:
            socket.if_nametoindex(self.interface)
        except OSError as error:
            raise RuntimeError(
                f"CAN interface '{self.interface}' does not exist. "
                f"Try running 'can-scrutiny setup-vcan'"
            ) from error

    def start(self)-> None:
        """Open the CAN connection and start ground-truth logging."""

        if self.bus is not None:
            raise RuntimeError(
                "AttackGenerator has already been started."
            )

        self._validate_interface()

        try:
            self.bus = can.Bus(
                interface="socketcan",
                channel= self.interface
            )
        except (can.CanError, OSError) as error:
            raise RuntimeError(
                f"Could not open CAN interface '{self.interface}'."
            ) from error

        try:
            self.ground_truth_logger.start()
        except Exception:
            self.bus.shutdown()
            self.bus = None
            raise

    def _send_and_log(self, message: can.Message)-> float:
        """Send one CAN frame and record it in the ground-truth log."""

        if self.bus is None:
            raise RuntimeError(
                "AttackGenerator has not been started."
            )
        try:
            self.bus.send(message)
        except can.CanError as error:
            raise RuntimeError(
                "CAN frame transmission failed."
            )from error

        timestamp = time.time()

        self.ground_truth_logger.log_frame(
            message= message,
            timestamp= timestamp
        )

        return timestamp

    @abstractmethod
    def run(self)-> None:
        """Execute attack-specific behaviour."""
        raise NotImplementedError

    def stop(self) -> None:
        """Stop ground-truth logging and close the CAN connection."""

        self.ground_truth_logger.close()

        if self.bus is not None:
            self.bus.shutdown()
            self.bus = None

    def execute(self)-> None:
        """Execute the complete attack lifecycle."""

        self.start()

        try:
            self.run()
        finally:
            self.stop()
