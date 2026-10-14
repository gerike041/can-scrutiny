import argparse
import sys
import subprocess


from can_scrutiny.acquisition.collector import CANCollector
from can_scrutiny.acquisition.vcan import setup_vcan
from can_scrutiny.attacks.fuzzing import FuzzingAttack
from can_scrutiny.attacks.replay import ReplayAttack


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

    attack_parser = subparsers.add_parser(
        "attack",
        help= "Generate controlled CAN attack traffic"
    )

    attack_subparsers = attack_parser.add_subparsers(
        dest= "attack_command",
        required= True
    )

    fuzzing_parser = attack_subparsers.add_parser(
        "fuzzing",
        help="Genearte random CAN frames for fuzzing experiments"
    )

    fuzzing_parser.add_argument(
        "--interface",
        default="vcan0",
        help="CAN interface to use. Default is vcan0"
    )

    fuzzing_parser.add_argument(
        "--capture-id",
        required= True,
        help="Identifier of the related CAN capture."
    )

    fuzzing_parser.add_argument(
        "--attack-run-id",
        required= True,
        help="Unique identifier of the attack execution."
    )

    fuzzing_parser.add_argument(
    "--frame-count",
    type=int,
    default=100,
    help="Number of fuzzing frames to send. Default: 100",
    )

    fuzzing_parser.add_argument(
        "--interval",
        type=float,
        default=0.01,
        help="Delay between frames in seconds. Default: 0.01",
    )

    fuzzing_parser.add_argument(
        "--id-min",
        type=lambda value: int(value, 0),
        default=0x000,
        help="Minimum CAN ID. Accepts decimal or hexadecimal. Default: 0x000",
    )

    fuzzing_parser.add_argument(
        "--id-max",
        type=lambda value: int(value, 0),
        default=0x7FF,
        help="Maximum CAN ID. Accepts decimal or hexadecimal. Default: 0x7FF",
    )

    fuzzing_parser.add_argument(
        "--payload-length",
        type=int,
        default=8,
        help="CAN payload length in bytes. Default: 8",
    )

    fuzzing_parser.add_argument(
        "--seed",
        type=int,
        default=None,
        help="Optional random seed for reproducible fuzzing.",
    )

    replay_parser = attack_subparsers.add_parser(
        "replay",
        help="Replay CAN frames from a previously recorded capture.",
    )

    replay_parser.add_argument(
        "--interface",
        default="vcan0",
        help="CAN interface to use. Default: vcan0",
    )

    replay_parser.add_argument(
        "--capture-id",
        required=True,
        help="Identifier of the CAN capture associated with this attack.",
    )

    replay_parser.add_argument(
        "--attack-run-id",
        required=True,
        help="Unique identifier of the replay attack execution.",
    )

    replay_parser.add_argument(
        "--source-file",
        required=True,
        help="Path to the CANCollector CSV file to replay.",
    )

    replay_parser.add_argument(
        "--speed",
        type=float,
        default=1.0,
        help="Replay speed multiplier. Default: 1.0",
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

    if args.command == "attack":
        if args.attack_command == "fuzzing":
            try:
                attack = FuzzingAttack(
                    interface= args.interface,
                    capture_id=args.capture_id,
                    attack_run_id=args.attack_run_id,
                    frame_count=args.frame_count,
                    interval=args.interval,
                    id_min=args.id_min,
                    id_max=args.id_max,
                    payload_length=args.payload_length,
                    seed=args.seed,
                )

                attack.execute()
            except (RuntimeError, ValueError) as error:
                print(
                    f"ERROR: {error}",
                    file=sys.stderr,
                )
                sys.exit(1)

        elif args.attack_command == "replay":
            try:
                attack = ReplayAttack(
                    interface=args.interface,
                    capture_id=args.capture_id,
                    attack_run_id=args.attack_run_id,
                    source_file=args.source_file,
                    speed=args.speed,
                )
                
                attack.execute()
            except (RuntimeError, ValueError) as error:
                print(
                    f"ERROR: {error}",
                    file=sys.stderr,
                )
                sys.exit(1)
        

    if args.command == "setup-vcan":
        try:
            setup_vcan(args.interface)

        except (RuntimeError, subprocess.CalledProcessError) as error:
            print(f"ERROR: {error}", file=sys.stderr)
            sys.exit(1)

if __name__ == "__main__": # Atomated start protection.
    main()