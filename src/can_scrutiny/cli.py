import argparse
import sys
import subprocess


from can_scrutiny.acquisition.collector import CANCollector
from can_scrutiny.acquisition.vcan import setup_vcan

SCENARIOS = (
    "normal",
    "fuzzing",
    "replay",
    "spoofing",
)

def create_parser() -> argparse.ArgumentParser:
    """Create CLI argument parser"""

    parser = argparse.ArgumentParser(
        prog="can-scrutiny",
        description= "CAN Scrutiny - CAN intrusion detection research tool"
    )

    subparsers = parser.add_subparsers(
        dest= "command",
        required= True
    )

    collect_parser = subparsers.add_parser(
        "collect",
        help="Collect CAN traffic and stores in raw CSV data"
    )

    collect_parser.add_argument(
        "--interface",
        default= "vcan0",
        help= "SocketCAN interface to use. Default: vcan0"
    )

    collect_parser.add_argument(
        "--capture-id",
        required= True,
        help= "Unique identifier for measurement session"
    )

    collect_parser.add_argument(
        "--scenario",
        required= True,
        choices= SCENARIOS,
        help="Measurement scenario"
    )

    collect_parser.add_argument(
        "--output-directory",
        default="data/raw",
        help="Directory for raw measurement files. Default: data/raw"
    )

    setup_vcan_parser = subparsers.add_parser(
    "setup-vcan",
    help="Create and activate a virtual CAN interface.",
)

    setup_vcan_parser.add_argument(
        "--interface",
        default="vcan0",
        help="Virtual CAN interface to configure. Default: vcan0",
    )

    return parser

def main() -> None:
    """Main entry point for the CAN Scrutiny CLI."""

    parser = create_parser()
    args = parser.parse_args()

    if args.command == "collect":
        collector = CANCollector(
            interface= args.interface,
            capture_id= args.capture_id,
            scenario= args.scenario,
            output_directory= args.output_directory
        )

        try:
            collector.start()
        except RuntimeError as error:
            print(f"ERROR: {error}", file=sys.stderr)
            sys.exit(1)

    if args.command == "setup-vcan":
        try:
            setup_vcan(args.interface)

        except (RuntimeError, subprocess.CalledProcessError) as error:
            print(f"ERROR: {error}", file=sys.stderr)
            sys.exit(1)

if __name__ == "__main__": # Atomated start protection.
    main()