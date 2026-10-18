import math
import csv
from pathlib import Path

import can

from can_scrutiny.dataset.matcher import (
    FrameSignature,
    GroundTruthFrame,
    GroundTruthMatcher,
    ProcessedFrame
)

from can_scrutiny.features.extractor import FeatureExtractor
from can_scrutiny.features.processor import FeatureProcessor


class DatasetBuilder:
    """Build labeled machine-learning datasets from processed CAN data."""

    GROUND_TRUTH_REQUIRED_COLUMNS = {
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
    }

    ATTACK_LABELS = {
        "fuzzing",
        "replay",
        "spoofing",
    }

    OUTPUT_LABEL_COLUMNS = (
        "label",
        "attack_run_id",
    )

    def __init__(
        self,
        output_directory: str = "data/datasets",
        timestamp_tolerance: float = 0.005
    ):
        self.output_directory = Path(output_directory)

        self.matcher = GroundTruthMatcher(
            timestamp_tolerance= timestamp_tolerance
        )

    def build(
      self,
      processed_file: str,
      ground_truth_files: list[str] | None = None,
      output_file: str | None = None     
    ) -> Path:
        """Build one labeld dataset. """
        processed_path = Path(processed_file)

        if not processed_path.exists():
            raise RuntimeError(
                f"Processed feature file does not exist: "
                f"{processed_path}"
            )

        if ground_truth_files is None:
            ground_truth_files = []

        ground_truth_paths = [
            Path(path)
            for path in ground_truth_files
        ]

        if len(set(ground_truth_files)) != len(ground_truth_paths):
            raise ValueError(
                "Ground-truth file paths must be unique."
            )

        if output_file is None:
            source_stem = (
                processed_path.stem
                .removesuffix("_features")
            )

            output_path = (
                self.output_directory
                / f"{source_stem}_dataset.csv"
            )
        else:
            output_path = Path(
                output_file
            )

        if output_path.exists():
            raise RuntimeError(
                f"Dataset file already exists: "
                f"{output_path}"
            )

        output_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        try:
            (
                processed_rows,
                processed_frames,
                capture_id,
                processed_columns
            ) = self._read_processed_file(
                processed_path
            )

            ground_truth_frames = (
                self._read_ground_truth_files(
                    ground_truth_paths,
                    expected_capture_id=capture_id,
                )
            )

            matches = self.matcher.match(
                processed_frames=processed_frames,
                ground_truth_frames=ground_truth_frames,
            )

            self._write_dataset(
                output_path=output_path,
                processed_rows=processed_rows,
                processed_columns=processed_columns,
                matches=matches,
            )

        except Exception:
            if output_path.exists():
                output_path.unlink()
            raise

        return output_path

    def _read_processed_file(
            self,
            processed_path: Path,
    ) -> tuple[
        list[dict[str, str]],
        list[ProcessedFrame],
        str,
        list[str],
    ]:
        """Read a processed feature CSV file."""

        required_columns = (
            set(FeatureProcessor.METADATA_COLUMNS)
            | set(FeatureExtractor.FEATURE_NAMES)
        )

        with processed_path.open(
            newline=""
        ) as csv_file:
            reader = csv.DictReader(
                csv_file
            )

            if reader.fieldnames is None:
                raise RuntimeError(
                    "Processed feature file does not "
                    "contain a CSV header."
                )
            if len(
                reader.fieldnames
            ) != len(set(reader.fieldnames)):
                raise RuntimeError(
                    "Processed feature file contains "
                    "duplicate column names."
                )

            
            missing_columns = (
                required_columns
                - set(reader.fieldnames)
            )

            if missing_columns:
                raise RuntimeError(
                    "Processed feature file is missing "
                    "required columns: "
                    + ", ".join(
                        sorted(missing_columns)
                    )
                )

            for column in self.OUTPUT_LABEL_COLUMNS:
                if column in reader.fieldnames:
                    raise RuntimeError(
                        "Processed feature file already "
                        f"contains dataset column '{column}'."
                    )

            rows: list[
                dict[str, str]
            ] = []

            processed_frames: list[
                ProcessedFrame
            ] = []

            capture_id: str | None = None

            for index, row in enumerate(
                reader
            ):
                try:
                    frame = (
                        self._processed_row_to_frame(
                            row=row,
                            index=index,
                        )
                    )

                except (
                    ValueError,
                    TypeError,
                ) as error:
                    raise RuntimeError(
                        "Invalid processed CAN data "
                        f"at row {index + 2}."
                    ) from error

                row_capture_id = (
                    row["capture_id"].strip()
                )

                if not row_capture_id:
                    raise RuntimeError(
                        "Processed CAN data contains "
                        f"an empty capture_id at row "
                        f"{index + 2}."
                    )

                if capture_id is None:
                    capture_id = (
                        row_capture_id
                    )

                elif (
                    row_capture_id
                    != capture_id
                ):
                    raise RuntimeError(
                        "Processed feature file contains "
                        "multiple capture_id values."
                    )

                rows.append(
                    dict(row)
                )

                processed_frames.append(
                    frame
                )

            if not rows:
                raise RuntimeError(
                    "Processed feature file does not "
                    "contain any CAN frames."
                )

            assert capture_id is not None

            return (
                rows,
                processed_frames,
                capture_id,
                list(reader.fieldnames),
            )

    def _processed_row_to_frame(
        self,
        row: dict[str, str],
        index: int,
    ) -> ProcessedFrame:
        """Convert a processed CSV row into a frame reference."""

        timestamp = float(
            row["timestamp"]
        )

        if not math.isfinite(
            timestamp
        ):
            raise ValueError(
                "timestamp must be finite."
            )

        arbitration_id = int(
            row["arbitration_id"]
        )

        is_extended_id = (
            self._parse_boolean(
                row["is_extended_id"]
            )
        )

        dlc = int(
            row["dlc"]
        )

        if not 0 <= dlc <= 8:
            raise ValueError(
                "DLC must be between 0 and 8."
            )

        max_id = (
            0x1FFFFFFF
            if is_extended_id
            else 0x7FF
        )

        if not (
            0
            <= arbitration_id
            <= max_id
        ):
            raise ValueError(
                "Invalid CAN arbitration ID."
            )

        payload_values = [
            int(
                row[f"byte_{index}"]
            )
            for index in range(8)
        ]

        if any(
            not 0 <= value <= 255
            for value in payload_values
        ):
            raise ValueError(
                "CAN payload bytes must be "
                "between 0 and 255."
            )

        if any(
            value != 0
            for value
            in payload_values[dlc:]
        ):
            raise ValueError(
                "Payload padding bytes must be zero."
            )

        data = bytes(
            payload_values[:dlc]
        )

        channel = (
            row["channel"].strip()
        )

        if not channel:
            raise ValueError(
                "channel cannot be empty."
            )

        signature = FrameSignature(
            arbitration_id=arbitration_id,
            is_extended_id=is_extended_id,
            dlc=dlc,
            data=data,
            channel=channel,
        )

        return ProcessedFrame(
            index=index,
            timestamp=timestamp,
            signature=signature,
        )

    def _read_ground_truth_files(
        self,
        ground_truth_paths: list[Path],
        expected_capture_id: str,
    ) -> list[GroundTruthFrame]:
        """Read ground-truth frames from one or more CSV files."""

        ground_truth_frames: list[
            GroundTruthFrame
        ] = []

        seen_sequences: set[
            tuple[str, int]
        ] = set()

        for path in ground_truth_paths:

            if not path.exists():
                raise RuntimeError(
                    f"Ground-truth file does not exist: "
                    f"{path}"
                )

            with path.open(
                newline="",
            ) as csv_file:

                reader = csv.DictReader(
                    csv_file
                )

                if reader.fieldnames is None:
                    raise RuntimeError(
                        "Ground-truth file does not "
                        f"contain a CSV header: {path}"
                    )

                missing_columns = (
                    self.GROUND_TRUTH_REQUIRED_COLUMNS
                    - set(reader.fieldnames)
                )

                if missing_columns:
                    raise RuntimeError(
                        "Ground-truth file is missing "
                        "required columns: "
                        + ", ".join(
                            sorted(missing_columns)
                        )
                    )

                frame_found = False

                for row_number, row in enumerate(
                    reader,
                    start=2,
                ):
                    try:
                        frame = (
                            self._ground_truth_row_to_frame(
                                row
                            )
                        )

                    except (
                        ValueError,
                        TypeError,
                    ) as error:
                        raise RuntimeError(
                            "Invalid ground-truth CAN data "
                            f"in '{path}' at row "
                            f"{row_number}."
                        ) from error

                    if (
                        frame.capture_id
                        != expected_capture_id
                    ):
                        raise RuntimeError(
                            "Ground-truth capture_id "
                            f"'{frame.capture_id}' does not "
                            "match processed capture_id "
                            f"'{expected_capture_id}'."
                        )

                    sequence_key = (
                        frame.attack_run_id,
                        frame.sequence_number,
                    )

                    if (
                        sequence_key
                        in seen_sequences
                    ):
                        raise RuntimeError(
                            "Duplicate ground-truth "
                            "sequence detected for "
                            f"attack run "
                            f"'{frame.attack_run_id}', "
                            f"sequence "
                            f"{frame.sequence_number}."
                        )

                    seen_sequences.add(
                        sequence_key
                    )

                    ground_truth_frames.append(
                        frame
                    )

                    frame_found = True

                if not frame_found:
                    raise RuntimeError(
                        "Ground-truth file does not "
                        f"contain any CAN frames: {path}"
                    )

        return ground_truth_frames

    def _ground_truth_row_to_frame(
        self,
        row: dict[str, str],
    ) -> GroundTruthFrame:
        """Convert one ground-truth CSV row into a frame."""

        timestamp = float(
            row["timestamp"]
        )

        if not math.isfinite(
            timestamp
        ):
            raise ValueError(
                "Ground-truth timestamp must be finite."
            )

        attack_run_id = (
            row["attack_run_id"].strip()
        )

        if not attack_run_id:
            raise ValueError(
                "attack_run_id cannot be empty."
            )

        capture_id = (
            row["capture_id"].strip()
        )

        if not capture_id:
            raise ValueError(
                "capture_id cannot be empty."
            )

        attack_type = (
            row["attack_type"]
            .strip()
            .lower()
        )

        if (
            attack_type
            not in self.ATTACK_LABELS
        ):
            raise ValueError(
                f"Unsupported attack type: "
                f"'{attack_type}'."
            )

        sequence_number = int(
            row["sequence_number"]
        )

        if sequence_number < 0:
            raise ValueError(
                "sequence_number cannot be negative."
            )

        arbitration_id = int(
            row["arbitration_id"]
        )

        is_extended_id = (
            self._parse_boolean(
                row["is_extended_id"]
            )
        )

        dlc = int(
            row["dlc"]
        )

        if not 0 <= dlc <= 8:
            raise ValueError(
                "DLC must be between 0 and 8."
            )

        data = bytes.fromhex(
            row["data"]
        )

        if len(data) != dlc:
            raise ValueError(
                "Ground-truth DLC does not match "
                "payload length."
            )

        max_id = (
            0x1FFFFFFF
            if is_extended_id
            else 0x7FF
        )

        if not (
            0
            <= arbitration_id
            <= max_id
        ):
            raise ValueError(
                "Invalid CAN arbitration ID."
            )

        channel = (
            row["channel"].strip()
        )

        if not channel:
            raise ValueError(
                "channel cannot be empty."
            )

        signature = FrameSignature(
            arbitration_id=arbitration_id,
            is_extended_id=is_extended_id,
            dlc=dlc,
            data=data,
            channel=channel,
        )

        return GroundTruthFrame(
            timestamp=timestamp,
            attack_run_id=attack_run_id,
            capture_id=capture_id,
            attack_type=attack_type,
            sequence_number=sequence_number,
            signature=signature,
        )

    def _write_dataset(
        self,
        output_path: Path,
        processed_rows: list[
            dict[str, str]
        ],
        processed_columns: list[str],
        matches,
    ) -> None:
        """Write processed frames with frame-level labels."""

        output_columns = (
            processed_columns
            + list(
                self.OUTPUT_LABEL_COLUMNS
            )
        )

        with output_path.open(
            "x",
            newline="",
        ) as csv_file:

            writer = csv.DictWriter(
                csv_file,
                fieldnames=output_columns,
            )

            writer.writeheader()

            for index, row in enumerate(
                processed_rows
            ):
                match = matches.get(
                    index
                )

                output_row = dict(
                    row
                )

                if match is None:
                    output_row["label"] = (
                        "normal"
                    )

                    output_row[
                        "attack_run_id"
                    ] = ""

                else:
                    output_row["label"] = (
                        match.label
                    )

                    output_row[
                        "attack_run_id"
                    ] = (
                        match.attack_run_id
                    )

                writer.writerow(
                    output_row
                )

    @staticmethod
    def _parse_boolean(
        value: str,
    ) -> bool:
        """Parse textual or numerical boolean values."""

        normalized_value = (
            value.strip().lower()
        )

        if normalized_value in {
            "true",
            "1",
        }:
            return True

        if normalized_value in {
            "false",
            "0",
        }:
            return False

        raise ValueError(
            f"Invalid boolean value: '{value}'."
        )