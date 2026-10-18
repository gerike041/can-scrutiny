import argparse
import sys
import subprocess

# Refactor inports
from can_scrutiny.acquisition.collector import CANCollector
from can_scrutiny.attacks.fuzzing import FuzzingAttack
from can_scrutiny.attacks.replay import ReplayAttack
from can_scrutiny.attacks.spoofing import SpoofingAttack
from can_scrutiny.acquisition.vcan import setup_vcan
from can_scrutiny.features.processor import FeatureProcessor
from can_scrutiny.dataset.builder import DatasetBuilder


SCENARIOS = (
    "normal",
    "fuzzing",
    "replay",
    "spoofing",
)

def parse_hex_data(value: str) -> bytes:
    """Convert hexadecimal CLI input to bytes."""

    try:
        return bytes.fromhex(value)

    except ValueError as error:
        raise argparse.ArgumentTypeError(
            "data must contain valid hexadecimal bytes."
        ) from error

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

    spoofing_parser = attack_subparsers.add_parser(
        "spoofing",
        help="Inject crafted CAN frames using a selected arbitration ID.",
    )

    spoofing_parser.add_argument(
        "--interface",
        default="vcan0",
        help="CAN interface to use. Default: vcan0",
    )

    spoofing_parser.add_argument(
        "--capture-id",
        required=True,
        help="Identifier of the CAN capture associated with this attack.",
    )

    spoofing_parser.add_argument(
        "--attack-run-id",
        required=True,
        help="Unique identifier of the spoofing attack execution.",
    )

    spoofing_parser.add_argument(
        "--arbitration-id",
        required=True,
        type=lambda value: int(value, 0),
        help="CAN arbitration ID. Accepts decimal or hexadecimal values.",
    )

    spoofing_parser.add_argument(
        "--data",
        required=True,
        type=parse_hex_data,
        help="CAN payload as hexadecimal bytes, for example AABBCCDD.",
    )

    spoofing_parser.add_argument(
        "--frame-count",
        type=int,
        default=100,
        help="Number of spoofed CAN frames to send. Default: 100",
    )

    spoofing_parser.add_argument(
        "--interval",
        type=float,
        default=0.01,
        help="Delay between frames in seconds. Default: 0.01",
    )

    spoofing_parser.add_argument(
        "--extended-id",
        action="store_true",
        help="Use a 29-bit extended CAN identifier.",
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

    features_parser = subparsers.add_parser(
        "features",
        help="Extract machine-learning features from a CAN capture.",
    )

    features_parser.add_argument(
        "--source-file",
        required=True,
        help="Path to the CANCollector CSV file to process.",
    )

    features_parser.add_argument(
        "--output-directory",
        default="data/processed",
        help="Directory for processed feature files. Default: data/processed",
    )

    features_parser.add_argument(
        "--output-file",
        default=None,
        help="Optional explicit output file path.",
    )

    dataset_parser = subparsers.add_parser(
        "dataset",
        help="Build a labeled machine-learning dataset.",
    )

    dataset_parser.add_argument(
        "--processed-file",
        required=True,
        help="Path to the processed feature CSV file.",
    )

    dataset_parser.add_argument(
        "--ground-truth",
        action="append",
        default=None,
        help=(
            "Path to a ground-truth CSV file. "
            "Can be specified multiple times."
        ),
    )

    dataset_parser.add_argument(
        "--output-directory",
        default="data/datasets",
        help=(
            "Directory for generated datasets. "
            "Default: data/datasets"
        ),
    )

    dataset_parser.add_argument(
        "--output-file",
        default=None,
        help="Optional explicit dataset output file path.",
    )

    dataset_parser.add_argument(
        "--timestamp-tolerance",
        type=float,
        default=0.005,
        help=(
            "Maximum timestamp difference in seconds "
            "when matching ground-truth frames. "
            "Default: 0.005"
        ),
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
        elif args.attack_command == "spoofing":
            try:
                attack = SpoofingAttack(
                    interface=args.interface,
                    capture_id=args.capture_id,
                    attack_run_id=args.attack_run_id,
                    arbitration_id=args.arbitration_id,
                    payload=args.data,
                    frame_count=args.frame_count,
                    interval=args.interval,
                    is_extended_id=args.extended_id,
                )

                attack.execute()

            except (RuntimeError, ValueError, TypeError) as error:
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

    if args.command == "features":
        try:
            processor = FeatureProcessor(
                output_directory=args.output_directory,
            )

            output_file = processor.process_file(
                source_file=args.source_file,
                output_file=args.output_file,
            )

            print(
                f"Feature extraction completed: {output_file}"
            )

        except (RuntimeError, ValueError) as error:
            print(
                f"ERROR: {error}",
                file=sys.stderr,
            )
            sys.exit(1)

    if args.command == "dataset":
        try:
            builder = DatasetBuilder(
                output_directory=args.output_directory,
                timestamp_tolerance=args.timestamp_tolerance,
            )

            output_file = builder.build(
                processed_file=args.processed_file,
                ground_truth_files=args.ground_truth,
                output_file=args.output_file,
            )

            print(
                f"Dataset generation completed: {output_file}"
            )

        except (RuntimeError, ValueError) as error:
            print(
                f"ERROR: {error}",
                file=sys.stderr,
            )
            sys.exit(1)

if __name__ == "__main__": # Atomated start protection.
    main()