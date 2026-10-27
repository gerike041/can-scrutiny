import csv 
from pathlib import Path
import can
import socket #for user friendly errors
import time

class CANCollector:
    """Collect CAN frames from a SocketCAN interface and store them as raw CSV data."""
    def __init__(self,
                  interface: str,
                  capture_id: str,
                  scenario: str,
                  output_directory: str = "data/raw",
                ):
      self.interface = interface
      self.capture_id = capture_id
      self.scenario = scenario
      self.output_directory = Path(output_directory)

      self.bus = None
      self.first_timestamp = None
      self.first_monotonic_time = None

    def start(self)-> None:
      """Start collecting CAN frames."""

      self._validate_interface()

      self.output_directory.mkdir(parents=True, exist_ok=True)
      output_file = self.output_directory / f"{self.capture_id}.csv"

      try:
        self.bus = can.Bus( interface = "socketcan", channel = self.interface)
      except (can.CanError, OSError) as exc:
        raise RuntimeError(
            f"Could not open CAN interface '{self.interface}'. "
            "Check that the interface exists and is active."
        ) from exc
      try:
         with output_file.open("x", newline="") as csv_file:
            writer = csv.writer(csv_file)

            writer.writerow([
                  "timestamp",
                  "relative_time",
                  "arbitration_id",
                  "is_extended_id",
                  "dlc",
                  "data",
                  "channel",
                  "capture_id",
                  "scenario",
              ])
            
            for message in self.bus:
               self._write_frame(writer, message)

      except KeyboardInterrupt:
          print("\nCapture stopped.")
      except FileExistsError as exc:
        raise RuntimeError(
            f"Capture '{self.capture_id}' already exists.\n"
            f"Existing file: {output_file}\n"
            "Use a different capture ID to avoid overwriting raw measurement data."
        ) from exc
          
      finally:
         self.stop()

    def stop(self) -> None:
        """Close the CAN interface."""

        self.first_timestamp = None
        self.first_monotonic_time = None

        if self.bus is not None:
            self.bus.shutdown()
            self.bus = None

    def _write_frame(
        self,
        writer,
        message: can.Message,
    ) -> None:
        """Write one received CAN frame to the CSV file."""

        receive_monotonic_time = (
            time.monotonic()
        )

        if self.first_timestamp is None:
            self.first_timestamp = (
                message.timestamp
            )

        if self.first_monotonic_time is None:
            self.first_monotonic_time = (
                receive_monotonic_time
            )

        relative_time = (
            receive_monotonic_time
            - self.first_monotonic_time
        )

        writer.writerow([
            f"{message.timestamp:.6f}",
            f"{relative_time:.6f}",
            message.arbitration_id,
            str(
                message.is_extended_id
            ).lower(),
            message.dlc,
            message.data.hex().upper(),
            message.channel,
            self.capture_id,
            self.scenario,
        ])

    def _validate_interface(self) -> None:
      """Check whether the configured CAN interface exists."""

      try:
          socket.if_nametoindex(self.interface)
      except OSError as exc:
          raise RuntimeError(
              f"CAN interface '{self.interface}' was not found.\n"
              "Create the virtual CAN interface with:\n"
              "  sudo modprobe vcan\n"
              f"  sudo ip link add dev {self.interface} type vcan\n"
              f"  sudo ip link set up {self.interface}"
          ) from exc