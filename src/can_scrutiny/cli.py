import argparse
import sys
import subprocess
from pathlib import Path

# Refactor imports
from can_scrutiny.acquisition.collector import CANCollector
from can_scrutiny.attacks.fuzzing import FuzzingAttack
from can_scrutiny.attacks.replay import ReplayAttack
from can_scrutiny.attacks.spoofing import SpoofingAttack
from can_scrutiny.acquisition.vcan import setup_vcan
from can_scrutiny.features.processor import FeatureProcessor
from can_scrutiny.dataset.builder import DatasetBuilder
from can_scrutiny.experiments.runner import ExperimentRunner
from can_scrutiny.experiments.training_config import (
    TrainingDataConfigLoader,
)
from can_scrutiny.experiments.training_data import (
    TrainingDataRunner,
)
from can_scrutiny.experiments.activity_profiles import (
    prompt_for_activity_profile,
)
from can_scrutiny.experiments.training_validation import (
    TrainingDataValidator,
)
from can_scrutiny.ml.training_runner import (
    MLTrainingRunner,
    SUPPORTED_MODELS,
)
from can_scrutiny.ml.evaluation_runner import (
    HybridEvaluationRunner,
    MLEvaluationRunner,
    SUPPORTED_HYBRID_PARTITIONS,
    SUPPORTED_PARTITIONS,
)
from can_scrutiny.ml.hybrid_training_runner import (
    HybridTrainingRunner,
)
from can_scrutiny.detection.live_detector import (
    LiveDetector,
)
from can_scrutiny.detection.socketcan_runner import (
    SocketCANLiveRunner,
)
from can_scrutiny.detection.alert_aggregator import (
    LiveAlertAggregator,
    LiveWindowSummary,
)

from can_scrutiny.detection.alert_detector import (
    LiveAlert,
    LiveAlertDetector,
)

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
        description="CAN Scrutiny - CAN intrusion detection research tool",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    collect_parser = subparsers.add_parser(
        "collect", help="Collect CAN traffic and stores in raw CSV data"
    )

    collect_parser.add_argument(
        "--interface",
        default="vcan0",
        help="SocketCAN interface to use. Default: vcan0",
    )

    collect_parser.add_argument(
        "--capture-id", required=True, help="Unique identifier for measurement session"
    )

    collect_parser.add_argument(
        "--scenario", required=True, choices=SCENARIOS, help="Measurement scenario"
    )

    collect_parser.add_argument(
        "--output-directory",
        default="data/raw",
        help="Directory for raw measurement files. Default: data/raw",
    )

    attack_parser = subparsers.add_parser(
        "attack", help="Generate controlled CAN attack traffic"
    )

    attack_subparsers = attack_parser.add_subparsers(
        dest="attack_command", required=True
    )

    fuzzing_parser = attack_subparsers.add_parser(
        "fuzzing", help="Genearte random CAN frames for fuzzing experiments"
    )

    fuzzing_parser.add_argument(
        "--interface", default="vcan0", help="CAN interface to use. Default is vcan0"
    )

    fuzzing_parser.add_argument(
        "--capture-id", required=True, help="Identifier of the related CAN capture."
    )

    fuzzing_parser.add_argument(
        "--attack-run-id",
        required=True,
        help="Unique identifier of the attack execution.",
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
        help=("Path to a ground-truth CSV file. " "Can be specified multiple times."),
    )

    dataset_parser.add_argument(
        "--output-directory",
        default="data/datasets",
        help=("Directory for generated datasets. " "Default: data/datasets"),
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

    experiment_parser = subparsers.add_parser(
        "experiment",
        help=(
            "Run an automated CAN data collection " "and dataset generation experiment."
        ),
    )

    experiment_subparsers = experiment_parser.add_subparsers(
        dest="experiment_command",
        required=True,
    )

    training_data_parser = subparsers.add_parser(
        "training-data",
        help="Run training-data collection from a YAML configuration.",
    )

    training_data_parser.add_argument(
        "--config",
        type=Path,
        required=True,
        help="Path to the training-data YAML configuration file.",
    )

    training_data_parser.add_argument(
        "--non-interactive",
        action="store_true",
        help=(
            "Run training-data collection without waiting "
            "for operator confirmation before each capture."
        ),
    )

    training_data_parser.add_argument(
        "training_data_action",
        nargs="?",
        choices=(
            "collect",
            "validate",
        ),
        default="collect",
        help=("Training-data operation. " "Defaults to collection."),
    )

    training_data_parser.add_argument(
        "--resume",
        action="store_true",
        help=(
            "Skip already completed captures and "
            "continue an interrupted training-data "
            "collection."
        ),
    )

    # ---------------------------------------------------------
    # ml
    # ---------------------------------------------------------

    ml_parser = subparsers.add_parser(
        "ml",
        help="Train and evaluate machine-learning models.",
    )

    ml_subparsers = ml_parser.add_subparsers(
        dest="ml_command",
        required=True,
    )

    # ---------------------------------------------------------
    # ml train
    # ---------------------------------------------------------

    ml_train_parser = ml_subparsers.add_parser(
        "train",
        help="Train a CAN Scrutiny machine-learning model.",
    )

    ml_train_parser.add_argument(
        "--model",
        required=True,
        choices=SUPPORTED_MODELS,
        help="Machine-learning model to train.",
    )

    ml_train_parser.add_argument(
        "--manifest-file",
        default="results/ml/split_manifest.json",
        help=(
            "Capture-level split manifest. " "Default: results/ml/split_manifest.json"
        ),
    )

    ml_train_parser.add_argument(
        "--models-directory",
        default="models",
        help=("Directory for trained models. " "Default: models"),
    )

    ml_train_parser.add_argument(
        "--results-directory",
        default="results/ml",
        help=("Directory for ML results. " "Default: results/ml"),
    )

    # ---------------------------------------------------------
    # ml evaluate
    # ---------------------------------------------------------

    ml_evaluate_parser = ml_subparsers.add_parser(
        "evaluate",
        help="Evaluate a trained CAN Scrutiny ML model.",
    )

    ml_evaluate_parser.add_argument(
        "--model",
        required=True,
        choices=SUPPORTED_MODELS,
        help="Trained machine-learning model to evaluate.",
    )

    ml_evaluate_parser.add_argument(
        "--partition",
        required=True,
        choices=SUPPORTED_PARTITIONS,
        help="Dataset partition to evaluate.",
    )

    ml_evaluate_parser.add_argument(
        "--manifest-file",
        default="results/ml/split_manifest.json",
        help=(
            "Capture-level split manifest. " "Default: results/ml/split_manifest.json"
        ),
    )

    ml_evaluate_parser.add_argument(
        "--models-directory",
        default="models",
        help=("Directory containing trained models. " "Default: models"),
    )

    ml_evaluate_parser.add_argument(
        "--results-directory",
        default="results/ml",
        help=("Directory for ML evaluation results. " "Default: results/ml"),
    )

    # ---------------------------------------------------------
    # ml train-hybrid
    # ---------------------------------------------------------

    hybrid_train_parser = ml_subparsers.add_parser(
        "train-hybrid",
        help=("Train the two-stage hybrid " "Random Forest IDS model."),
    )

    hybrid_train_parser.add_argument(
        "--manifest",
        type=Path,
        default=Path("results/ml/split_manifest_v2.json"),
        help=("Dataset split manifest. " "Default: results/ml/split_manifest_v2.json"),
    )

    hybrid_train_parser.add_argument(
        "--dataset-directory",
        type=Path,
        default=Path("data/datasets_v2"),
        help=(
            "Directory containing labeled "
            "training datasets. "
            "Default: data/datasets_v2"
        ),
    )

    hybrid_train_parser.add_argument(
        "--output-directory",
        type=Path,
        default=Path("models/production/" "hybrid-random-forest-v2"),
        help=(
            "Directory for trained hybrid models. "
            "Default: models/production/"
            "hybrid-random-forest-v2"
        ),
    )

    hybrid_train_parser.add_argument(
        "--overwrite",
        action="store_true",
        help=("Allow existing hybrid model files " "to be replaced."),
    )
    # ---------------------------------------------------------
    # ml evaluate-hybrid
    # ---------------------------------------------------------

    hybrid_evaluate_parser = ml_subparsers.add_parser(
        "evaluate-hybrid",
        help=("Evaluate the two-stage hybrid " "Random Forest IDS model."),
    )

    hybrid_evaluate_parser.add_argument(
        "--partition",
        required=True,
        choices=SUPPORTED_HYBRID_PARTITIONS,
        help="Dataset partition to evaluate.",
    )

    hybrid_evaluate_parser.add_argument(
        "--manifest",
        type=Path,
        default=Path("results/ml/split_manifest_v2.json"),
        help=("Dataset split manifest. " "Default: results/ml/split_manifest_v2.json"),
    )

    hybrid_evaluate_parser.add_argument(
        "--dataset-directory",
        type=Path,
        default=Path("data/datasets_v2"),
        help=("Directory containing labeled datasets. " "Default: data/datasets_v2"),
    )

    hybrid_evaluate_parser.add_argument(
        "--models-directory",
        type=Path,
        default=Path("models/production/" "hybrid-random-forest-v2"),
        help=(
            "Directory containing the hybrid models. "
            "Default: models/production/"
            "hybrid-random-forest-v2"
        ),
    )

    hybrid_evaluate_parser.add_argument(
        "--results-directory",
        type=Path,
        default=Path("results/ml"),
        help=("Directory for evaluation results. " "Default: results/ml"),
    )

    hybrid_evaluate_parser.add_argument(
        "--attack-threshold",
        type=float,
        default=0.50,
        help=("Stage 1 attack probability threshold. " "Default: 0.50"),
    )

    # ---------------------------------------------------------
    # detect
    # ---------------------------------------------------------

    detect_parser = subparsers.add_parser(
        "detect",
        help=("Run live CAN intrusion detection " "on a SocketCAN interface."),
    )

    detect_parser.add_argument(
        "--interface",
        default="vcan0",
        help=("SocketCAN interface to monitor. " "Default: vcan0"),
    )

    detect_parser.add_argument(
        "--models-directory",
        type=Path,
        default=Path("models/production/" "hybrid-random-forest-v2"),
        help=("Directory containing the frozen " "hybrid production models."),
    )

    detect_parser.add_argument(
        "--attack-threshold",
        type=float,
        default=0.50,
        help=("Stage 1 attack probability threshold. " "Default: 0.50"),
    )

    detect_parser.add_argument(
        "--receive-timeout",
        type=float,
        default=1.0,
        help=("SocketCAN receive timeout in seconds. " "Default: 1.0"),
    )

    detect_parser.add_argument(
        "--show-normal",
        action="store_true",
        help=("Also print frames classified as normal."),
    )

    detect_parser.add_argument(
        "--max-messages",
        type=int,
        default=None,
        help=("Optional maximum number of CAN frames " "to process before stopping."),
    )
    detect_parser.add_argument(
        "--batch-size",
        type=int,
        default=256,
        help=("Maximum number of CAN frames per " "ML inference batch. Default: 256"),
    )
    detect_parser.add_argument(
        "--window-duration",
        type=float,
        default=10.0,
        help=("Live statistics window duration in seconds. " "Default: 10.0"),
    )

    detect_parser.add_argument(
        "--show-frame-predictions",
        action="store_true",
        help=(
            "Print individual frame-level predictions "
            "in addition to window summaries."
        ),
    )

    detect_parser.add_argument(
        "--fuzzing-alert-count",
        type=int,
        default=50,
        help=(
            "Minimum fuzzing predictions in one completed "
            "window required for an alert. Default: 50"
        ),
    )

    detect_parser.add_argument(
        "--spoofing-alert-count",
        type=int,
        default=50,
        help=(
            "Minimum spoofing predictions in one completed "
            "window required for an alert. Default: 50"
        ),
    )

    detect_parser.add_argument(
        "--replay-alert-rate",
        type=float,
        default=0.10,
        help=(
            "Minimum replay prediction ratio in one completed "
            "window required for an alert. Default: 0.10"
        ),
    )

    def add_experiment_common_arguments(
        parser,
    ):
        parser.add_argument(
            "--capture-id",
            required=True,
            help="Unique identifier of the capture.",
        )

        parser.add_argument(
            "--interface",
            default="vcan0",
            help="SocketCAN interface. Default: vcan0",
        )

        parser.add_argument(
            "--duration",
            type=float,
            default=60.0,
            help=("Total experiment duration in seconds. " "Default: 60"),
        )

        parser.add_argument(
            "--raw-directory",
            default="data/raw",
            help="Raw capture output directory.",
        )

        parser.add_argument(
            "--processed-directory",
            default="data/processed",
            help="Processed feature output directory.",
        )

        parser.add_argument(
            "--ground-truth-directory",
            default="data/ground_truth",
            help="Ground Truth output directory.",
        )

        parser.add_argument(
            "--dataset-directory",
            default="data/datasets",
            help="Labeled dataset output directory.",
        )

        parser.add_argument(
            "--timestamp-tolerance",
            type=float,
            default=0.005,
            help=("Ground Truth matching tolerance " "in seconds. Default: 0.005"),
        )

    def add_attack_experiment_arguments(
        parser,
    ):
        parser.add_argument(
            "--attack-run-id",
            required=True,
            help="Unique identifier of the attack run.",
        )

        parser.add_argument(
            "--attack-start",
            type=float,
            default=15.0,
            help=("Attack start time relative to the " "experiment start. Default: 15"),
        )

    # ---------------------------------------------------------
    # experiment normal
    # ---------------------------------------------------------

    experiment_normal_parser = experiment_subparsers.add_parser(
        "normal",
        help="Run a normal CAN traffic experiment.",
    )

    add_experiment_common_arguments(experiment_normal_parser)

    # ---------------------------------------------------------
    # experiment fuzzing
    # ---------------------------------------------------------

    experiment_fuzzing_parser = experiment_subparsers.add_parser(
        "fuzzing",
        help="Run an automated fuzzing experiment.",
    )

    add_experiment_common_arguments(experiment_fuzzing_parser)

    add_attack_experiment_arguments(experiment_fuzzing_parser)

    experiment_fuzzing_parser.add_argument(
        "--attack-duration",
        type=float,
        default=30.0,
        help="Fuzzing duration in seconds. Default: 30",
    )

    experiment_fuzzing_parser.add_argument(
        "--interval",
        type=float,
        default=0.01,
        help=("Delay between fuzzing frames " "in seconds. Default: 0.01"),
    )

    experiment_fuzzing_parser.add_argument(
        "--id-min",
        type=lambda value: int(
            value,
            0,
        ),
        default=0,
        help="Minimum CAN identifier. Default: 0x0",
    )

    experiment_fuzzing_parser.add_argument(
        "--id-max",
        type=lambda value: int(
            value,
            0,
        ),
        default=0x7FF,
        help="Maximum CAN identifier. Default: 0x7FF",
    )

    experiment_fuzzing_parser.add_argument(
        "--payload-length",
        type=int,
        default=8,
        help="Generated payload length. Default: 8",
    )

    experiment_fuzzing_parser.add_argument(
        "--seed",
        type=int,
        default=None,
        help="Optional random seed.",
    )

    # ---------------------------------------------------------
    # experiment replay
    # ---------------------------------------------------------

    experiment_replay_parser = experiment_subparsers.add_parser(
        "replay",
        help="Run an automated replay experiment.",
    )

    add_experiment_common_arguments(experiment_replay_parser)

    add_attack_experiment_arguments(experiment_replay_parser)

    experiment_replay_parser.add_argument(
        "--source-file",
        required=True,
        help=("Raw CAN capture used as the " "replay attack source."),
    )

    experiment_replay_parser.add_argument(
        "--speed",
        type=float,
        default=1.0,
        help="Replay speed multiplier. Default: 1.0",
    )

    # ---------------------------------------------------------
    # experiment spoofing
    # ---------------------------------------------------------

    experiment_spoofing_parser = experiment_subparsers.add_parser(
        "spoofing",
        help="Run an automated spoofing experiment.",
    )

    add_experiment_common_arguments(experiment_spoofing_parser)

    add_attack_experiment_arguments(experiment_spoofing_parser)

    experiment_spoofing_parser.add_argument(
        "--attack-duration",
        type=float,
        default=30.0,
        help="Spoofing duration in seconds. Default: 30",
    )

    experiment_spoofing_parser.add_argument(
        "--interval",
        type=float,
        default=0.1,
        help=("Delay between spoofed frames " "in seconds. Default: 0.1"),
    )

    experiment_spoofing_parser.add_argument(
        "--arbitration-id",
        type=lambda value: int(
            value,
            0,
        ),
        required=True,
        help=("CAN arbitration identifier. " "Decimal or hexadecimal."),
    )

    experiment_spoofing_parser.add_argument(
        "--data",
        required=True,
        help="Spoofed CAN payload as hexadecimal.",
    )

    return parser


def print_live_detection(
    result,
    *,
    show_normal: bool = False,
) -> None:
    """
    Print one live detection result.

    Normal frames are hidden by default to avoid excessive
    terminal output on high-frequency CAN traffic.
    """

    if not result.is_attack and not show_normal:
        return

    status = "ATTACK" if result.is_attack else "NORMAL"

    print(
        f"[{status}] "
        f"ID=0x{result.arbitration_id:X} "
        f"label={result.label} "
        f"attack_probability="
        f"{result.attack_probability:.3f}"
    )


def print_live_window_summary(
    summary: LiveWindowSummary,
) -> None:
    """
    Print aggregated live IDS statistics for one time window.
    """

    duration = summary.window_end - summary.window_start

    top_ids = summary.top_attack_ids(5)

    if top_ids:
        top_ids_text = ", ".join(
            f"0x{arbitration_id:X}:{count}"
            for (
                arbitration_id,
                count,
            ) in top_ids
        )

    else:
        top_ids_text = "none"

    print(
        "[LIVE WINDOW] "
        f"duration={duration:.2f}s "
        f"frames={summary.frame_count} "
        f"normal={summary.normal_count} "
        f"attack={summary.attack_count} "
        f"attack_rate="
        f"{summary.attack_rate * 100:.2f}%"
    )

    print(
        "  "
        f"fuzzing={summary.fuzzing_count} "
        f"replay={summary.replay_count} "
        f"spoofing={summary.spoofing_count} "
        f"mean_score="
        f"{summary.mean_attack_probability:.3f} "
        f"max_score="
        f"{summary.max_attack_probability:.3f}"
    )

    print("  " f"top_attack_ids={top_ids_text}")


def print_live_alert(
    alert: LiveAlert,
) -> None:
    print(f"[ALERT] {alert.label.upper()} ATTACK")

    print(
        "  "
        f"evidence={alert.evidence_count} "
        f"frames "
        f"rate={alert.evidence_rate * 100:.2f}%"
    )


def main() -> None:
    """Main entry point for the CAN Scrutiny CLI."""

    parser = create_parser()
    args = parser.parse_args()

    if args.command == "collect":
        collector = CANCollector(
            interface=args.interface,
            capture_id=args.capture_id,
            scenario=args.scenario,
            output_directory=args.output_directory,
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
                    interface=args.interface,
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

            print(f"Feature extraction completed: {output_file}")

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

            print(f"Dataset generation completed: {output_file}")

        except (RuntimeError, ValueError) as error:
            print(
                f"ERROR: {error}",
                file=sys.stderr,
            )
            sys.exit(1)
    if args.command == "experiment":
        try:
            runner = ExperimentRunner(
                raw_directory=(args.raw_directory),
                processed_directory=(args.processed_directory),
                ground_truth_directory=(args.ground_truth_directory),
                dataset_directory=(args.dataset_directory),
                timestamp_tolerance=(args.timestamp_tolerance),
            )

            if args.experiment_command == "normal":
                result = runner.run_normal(
                    capture_id=args.capture_id,
                    duration=args.duration,
                    interface=args.interface,
                )

            elif args.experiment_command == "fuzzing":
                result = runner.run_fuzzing(
                    capture_id=args.capture_id,
                    attack_run_id=(args.attack_run_id),
                    duration=args.duration,
                    attack_start=(args.attack_start),
                    attack_duration=(args.attack_duration),
                    interval=args.interval,
                    interface=args.interface,
                    id_min=args.id_min,
                    id_max=args.id_max,
                    payload_length=(args.payload_length),
                    seed=args.seed,
                )

            elif args.experiment_command == "replay":
                result = runner.run_replay(
                    capture_id=args.capture_id,
                    attack_run_id=(args.attack_run_id),
                    source_file=(args.source_file),
                    duration=args.duration,
                    attack_start=(args.attack_start),
                    speed=args.speed,
                    interface=args.interface,
                )

            elif args.experiment_command == "spoofing":
                result = runner.run_spoofing(
                    capture_id=args.capture_id,
                    attack_run_id=(args.attack_run_id),
                    arbitration_id=(args.arbitration_id),
                    data=args.data,
                    duration=args.duration,
                    attack_start=(args.attack_start),
                    attack_duration=(args.attack_duration),
                    interval=args.interval,
                    interface=args.interface,
                )

            else:
                raise RuntimeError("Unsupported experiment command.")

            print("Experiment completed successfully.")

            print(f"Raw capture: " f"{result.raw_file}")

            if result.ground_truth_files:
                for ground_truth_file in result.ground_truth_files:
                    print("Ground Truth: " f"{ground_truth_file}")

            print("Processed features: " f"{result.processed_file}")

            print(f"Dataset: " f"{result.dataset_file}")

        except (
            RuntimeError,
            ValueError,
        ) as error:
            print(
                f"ERROR: {error}",
                file=sys.stderr,
            )
            sys.exit(1)

    if args.command == "training-data":
        try:
            config_loader = TrainingDataConfigLoader()

            loaded_config = config_loader.load(args.config)

            if args.training_data_action == "validate":
                validator = TrainingDataValidator()

                result = validator.validate(loaded_config.plan)

                print("Training-data validation " "completed successfully.")

                print(f"Validated captures: " f"{len(result.captures)}")

                print(f"ML captures: " f"{result.ml_capture_count}")

                print(f"Replay-source captures: " f"{result.replay_source_count}")

                print(f"Total frames: " f"{result.total_frame_count}")

                print(f"Attack frames: " f"{result.total_attack_frame_count}")

                return

            experiment_runner = ExperimentRunner()

            before_capture = None

            if not args.non_interactive:
                before_capture = prompt_for_activity_profile

            training_data_runner = TrainingDataRunner(
                experiment_runner=(experiment_runner),
                interface=(loaded_config.interface),
                before_capture=(before_capture),
            )

            result = training_data_runner.run_initial_collection(
                loaded_config.plan, resume=args.resume
            )

            print("Training-data collection " "completed successfully.")

            print(f"Normal captures: " f"{len(result.normal)}")

            print(f"Replay-source captures: " f"{len(result.replay_sources)}")

            print(f"Fuzzing captures: " f"{len(result.fuzzing)}")

            print(f"Spoofing captures: " f"{len(result.spoofing)}")

            print(f"Replay captures: " f"{len(result.replay)}")

            print(f"Skipped captures: " f"{len(result.skipped_capture_ids)}")

        except (
            RuntimeError,
            ValueError,
            FileNotFoundError,
        ) as error:
            print(
                f"ERROR: {error}",
                file=sys.stderr,
            )
            sys.exit(1)
    if args.command == "ml":
        if args.ml_command == "train":
            try:
                runner = MLTrainingRunner(
                    manifest_file=Path(args.manifest_file),
                    models_directory=Path(args.models_directory),
                    results_directory=Path(args.results_directory),
                )

                result = runner.run(args.model)

                print()
                print("ML training completed successfully.")

                print(f"Model: {result.model_name}")

                print("Validation Macro-F1: " f"{result.validation.macro_f1:.6f}")

            except (
                FileNotFoundError,
                RuntimeError,
                ValueError,
            ) as error:
                print(
                    f"ERROR: {error}",
                    file=sys.stderr,
                )

                sys.exit(1)

        elif args.ml_command == "evaluate":
            try:
                runner = MLEvaluationRunner(
                    manifest_file=Path(args.manifest_file),
                    models_directory=Path(args.models_directory),
                    results_directory=Path(args.results_directory),
                )

                result = runner.run(
                    args.model,
                    partition=args.partition,
                )

                print()
                print("ML evaluation completed successfully.")

                print(f"Model: {result.model_name}")

                print(f"Partition: {result.partition}")

                print("Macro-F1: " f"{result.evaluation.macro_f1:.6f}")

            except (
                FileNotFoundError,
                RuntimeError,
                ValueError,
            ) as error:
                print(
                    f"ERROR: {error}",
                    file=sys.stderr,
                )

                sys.exit(1)

        elif args.ml_command == "train-hybrid":
            try:
                runner = HybridTrainingRunner(
                    dataset_directory=(args.dataset_directory)
                )

                runner.run(
                    manifest_file=(args.manifest),
                    output_directory=(args.output_directory),
                    overwrite=(args.overwrite),
                )

                print()
                print("Hybrid model training " "completed successfully.")

                print("Models directory: " f"{args.output_directory}")

            except (
                FileNotFoundError,
                RuntimeError,
                ValueError,
                OSError,
            ) as error:
                print(
                    f"ERROR: {error}",
                    file=sys.stderr,
                )

                sys.exit(1)
        elif args.ml_command == "evaluate-hybrid":
            try:
                runner = HybridEvaluationRunner(
                    manifest_file=(args.manifest),
                    dataset_directory=(args.dataset_directory),
                    models_directory=(args.models_directory),
                    results_directory=(args.results_directory),
                    attack_threshold=(args.attack_threshold),
                )

                result = runner.run(partition=(args.partition))

                print()
                print("Hybrid model evaluation " "completed successfully.")

                print(f"Partition: " f"{result.partition}")

                print(f"Captures: " f"{len(result.capture_ids)}")

                print(f"Frames: " f"{result.evaluation.sample_count}")

                print("Macro-F1: " f"{result.evaluation.macro_f1:.6f}")

                print("Metrics: " f"{result.metrics_file}")

            except (
                FileNotFoundError,
                RuntimeError,
                ValueError,
                OSError,
            ) as error:
                print(
                    f"ERROR: {error}",
                    file=sys.stderr,
                )

                sys.exit(1)
    if args.command == "detect":
        aggregator = None

        try:
            live_detector = LiveDetector.from_model_directory(
                args.models_directory,
                attack_threshold=(args.attack_threshold),
            )

            aggregator = LiveAlertAggregator(window_duration=(args.window_duration))

            alert_detector = LiveAlertDetector(
                fuzzing_count_threshold=(args.fuzzing_alert_count),
                spoofing_count_threshold=(args.spoofing_alert_count),
                replay_rate_threshold=(args.replay_alert_rate),
            )

            runner = SocketCANLiveRunner(
                detector=live_detector,
                interface=args.interface,
                receive_timeout=(args.receive_timeout),
                batch_size=(args.batch_size),
            )

            print("CAN Scrutiny live detection started.")

            print(f"Interface: {args.interface}")

            print("Models: " f"{args.models_directory}")

            print(
                "Alert thresholds: "
                f"fuzzing>={args.fuzzing_alert_count}, "
                f"spoofing>={args.spoofing_alert_count}, "
                f"replay_rate>={args.replay_alert_rate:.2f}"
            )

            print("Statistics window: " f"{args.window_duration:.1f} s")

            print("Press Ctrl+C to stop.")

            print()

            def on_result(
                result,
            ):
                summary = aggregator.add(result)

                show_frame_predictions = args.show_frame_predictions or args.show_normal

                if show_frame_predictions:
                    print_live_detection(
                        result,
                        show_normal=(args.show_normal),
                    )

                if summary is not None:
                    print_live_window_summary(summary)

                    alerts = alert_detector.evaluate(summary)

                    for alert in alerts:
                        print_live_alert(alert)

            processed_count = runner.run(
                on_result=on_result,
                max_messages=(args.max_messages),
            )

            final_summary = aggregator.flush()

            if final_summary is not None:
                print_live_window_summary(final_summary)

            print()
            print("Live detection completed.")

            print("Processed frames: " f"{processed_count}")

        except KeyboardInterrupt:
            if aggregator is not None:
                final_summary = aggregator.flush()

                if final_summary is not None:
                    print()
                    print_live_window_summary(final_summary)

            print()
            print("Live detection stopped.")

        except (
            FileNotFoundError,
            RuntimeError,
            ValueError,
        ) as error:
            print(
                f"ERROR: {error}",
                file=sys.stderr,
            )

            sys.exit(1)

    return


if __name__ == "__main__":  # Atomated start protection.
    main()
