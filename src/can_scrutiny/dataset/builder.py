from __future__ import annotations

import csv
import math
from collections.abc import Mapping, Sequence
from pathlib import Path

from can_scrutiny.dataset.matcher import (
    FrameSignature,
    GroundTruthFrame,
    GroundTruthMatcher,
    ProcessedFrame,
)


class DatasetBuilder:
    """
    Build frame-level labeled CAN datasets.

    The builder is intentionally feature-agnostic.

    It validates only the columns that are required for:
        - CAN frame reconstruction,
        - Ground Truth matching,
        - experiment traceability.

    Every additional feature column present in the processed CSV is
    preserved unchanged in the generated dataset.

    Therefore both legacy processed files and future feature schemas
    can be used without changing DatasetBuilder.
    """

    REQUIRED_PROCESSED_COLUMNS = (
        "timestamp",
        "relative_time",
        "arbitration_id",
        "is_extended_id",
        "dlc",
        "byte_0",
        "byte_1",
        "byte_2",
        "byte_3",
        "byte_4",
        "byte_5",
        "byte_6",
        "byte_7",
        "channel",
        "capture_id",
        "scenario",
    )

    REQUIRED_GROUND_TRUTH_COLUMNS = (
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
    )

    RESERVED_OUTPUT_COLUMNS = (
        "label",
        "attack_run_id",
    )

    SUPPORTED_ATTACK_TYPES = {
        "fuzzing",
        "replay",
        "spoofing",
    }

    SUPPORTED_LABELS = {
        "normal",
        "fuzzing",
        "replay",
        "spoofing",
    }

    def __init__(
        self,
        output_directory: str | Path = "data/datasets",
        timestamp_tolerance: float = 0.005,
        matcher: GroundTruthMatcher | None = None,
    ) -> None:
        self.output_directory = Path(output_directory)

        self.timestamp_tolerance = float(timestamp_tolerance)

        if (
            not math.isfinite(self.timestamp_tolerance)
            or self.timestamp_tolerance < 0.0
        ):
            raise ValueError("timestamp_tolerance must be " "finite and non-negative.")

        self.matcher = (
            matcher
            if matcher is not None
            else GroundTruthMatcher(timestamp_tolerance=(self.timestamp_tolerance))
        )

    def build(
        self,
        processed_file: str | Path,
        ground_truth_files: Sequence[str | Path] | None = None,
        output_file: str | Path | None = None,
    ) -> Path:
        """
        Build one labeled dataset.

        Parameters
        ----------
        processed_file:
            FeatureProcessor output CSV.

        ground_truth_files:
            Zero, one or multiple Ground Truth CSV files.

            When omitted, every frame is labeled normal.

        output_file:
            Optional explicit output path.

            When omitted:
                <output_directory>/<capture>_dataset.csv
        """

        processed_path = Path(processed_file)

        if not processed_path.is_file():
            raise RuntimeError(
                "Processed feature file does not exist: " f"{processed_path}"
            )

        output_path = self._determine_output_path(
            processed_path=processed_path,
            output_file=output_file,
        )

        if output_path.exists():
            raise RuntimeError("Dataset output already exists: " f"{output_path}")

        try:
            (
                processed_fieldnames,
                capture_id,
                processed_frames,
            ) = self._read_processed_frames(processed_path)

            ground_truth_paths = self._normalise_ground_truth_paths(ground_truth_files)

            ground_truth_frames = self._read_ground_truth_frames(
                ground_truth_paths=(ground_truth_paths),
                expected_capture_id=(capture_id),
            )

            labels = self._match_frames(
                processed_frames=processed_frames,
                ground_truth_frames=(ground_truth_frames),
            )

            output_path.parent.mkdir(
                parents=True,
                exist_ok=True,
            )

            self._write_dataset(
                processed_path=processed_path,
                output_path=output_path,
                processed_fieldnames=(processed_fieldnames),
                labels=labels,
            )

        except Exception:
            output_path.unlink(missing_ok=True)

            raise

        return output_path

    def _determine_output_path(
        self,
        processed_path: Path,
        output_file: str | Path | None,
    ) -> Path:
        if output_file is not None:
            return Path(output_file)

        stem = processed_path.stem

        if stem.endswith("_features"):
            stem = stem[: -len("_features")]

        return self.output_directory / f"{stem}_dataset.csv"

    def _read_processed_frames(
        self,
        processed_path: Path,
    ) -> tuple[
        tuple[str, ...],
        str,
        list[ProcessedFrame],
    ]:
        processed_frames: list[ProcessedFrame] = []

        capture_ids: set[str] = set()

        try:
            with processed_path.open(
                "r",
                encoding="utf-8",
                newline="",
            ) as handle:
                reader = csv.DictReader(handle)

                fieldnames = self._validate_processed_header(reader.fieldnames)

                for index, row in enumerate(reader):
                    capture_id = self._require_text(
                        row.get("capture_id"),
                        "capture_id",
                    )

                    capture_ids.add(capture_id)

                    timestamp = self._parse_float(
                        row.get("timestamp"),
                        "timestamp",
                    )

                    # relative_time is not used for matching,
                    # but it is part of the production processed
                    # schema and must contain a valid value.
                    self._parse_float(
                        row.get("relative_time"),
                        "relative_time",
                    )

                    self._require_text(
                        row.get("scenario"),
                        "scenario",
                    )

                    signature = self._processed_signature(row)

                    processed_frames.append(
                        ProcessedFrame(
                            index=index,
                            timestamp=timestamp,
                            signature=signature,
                        )
                    )

        except OSError as error:
            raise RuntimeError(
                "Could not read processed feature file: " f"{processed_path}"
            ) from error

        if not processed_frames:
            raise ValueError("Processed feature file contains " "no CAN frames.")

        if len(capture_ids) != 1:
            raise ValueError(
                "Processed feature file must contain " "exactly one capture_id."
            )

        capture_id = next(iter(capture_ids))

        return (
            fieldnames,
            capture_id,
            processed_frames,
        )

    def _validate_processed_header(
        self,
        fieldnames: list[str] | None,
    ) -> tuple[str, ...]:
        if fieldnames is None:
            raise ValueError("Processed feature file has no CSV header.")

        if any(not field_name for field_name in fieldnames):
            raise ValueError(
                "Processed feature file contains " "an invalid CSV column name."
            )

        if len(fieldnames) != len(set(fieldnames)):
            raise ValueError(
                "Processed feature file contains " "duplicate CSV columns."
            )

        missing = [
            column
            for column in self.REQUIRED_PROCESSED_COLUMNS
            if column not in fieldnames
        ]

        if missing:
            raise ValueError(
                "Processed feature file is missing "
                "required columns: " + ", ".join(missing)
            )

        reserved = [
            column for column in self.RESERVED_OUTPUT_COLUMNS if column in fieldnames
        ]

        if reserved:
            raise ValueError(
                "Processed feature file already "
                "contains reserved dataset columns: " + ", ".join(reserved)
            )

        return tuple(fieldnames)

    def _processed_signature(
        self,
        row: dict[str, str],
    ) -> FrameSignature:
        is_extended_id = self._parse_boolean(
            row.get("is_extended_id"),
            "is_extended_id",
        )

        arbitration_id = self._parse_integer(
            row.get("arbitration_id"),
            "arbitration_id",
        )

        self._validate_can_id(
            arbitration_id=(arbitration_id),
            is_extended_id=(is_extended_id),
        )

        dlc = self._parse_integer(
            row.get("dlc"),
            "dlc",
        )

        self._validate_dlc(dlc)

        byte_values = [
            self._parse_payload_byte(
                row.get(f"byte_{index}"),
                f"byte_{index}",
            )
            for index in range(8)
        ]

        for index in range(
            dlc,
            8,
        ):
            if byte_values[index] != 0:
                raise ValueError(
                    "Processed payload contains " "non-zero padding outside DLC."
                )

        payload = bytes(byte_values[:dlc])

        channel = self._require_text(
            row.get("channel"),
            "channel",
        )

        return FrameSignature(
            arbitration_id=(arbitration_id),
            is_extended_id=(is_extended_id),
            dlc=dlc,
            data=payload,
            channel=channel,
        )

    def _normalise_ground_truth_paths(
        self,
        ground_truth_files: Sequence[str | Path] | None,
    ) -> tuple[Path, ...]:
        if not ground_truth_files:
            return ()

        paths = tuple(Path(path) for path in ground_truth_files)

        canonical_paths = [path.resolve() for path in paths]

        if len(canonical_paths) != len(set(canonical_paths)):
            raise ValueError("Ground Truth file paths " "must be unique.")

        for path in paths:
            if not path.is_file():
                raise RuntimeError("Ground Truth file does not exist: " f"{path}")

        return paths

    def _read_ground_truth_frames(
        self,
        ground_truth_paths: Sequence[Path],
        expected_capture_id: str,
    ) -> list[GroundTruthFrame]:
        ground_truth_frames: list[GroundTruthFrame] = []

        sequence_keys: set[tuple[str, int]] = set()

        for path in ground_truth_paths:
            file_frame_count = 0

            try:
                with path.open(
                    "r",
                    encoding="utf-8",
                    newline="",
                ) as handle:
                    reader = csv.DictReader(handle)

                    self._validate_ground_truth_header(reader.fieldnames)

                    for row in reader:
                        frame = self._ground_truth_frame(
                            row=row,
                            expected_capture_id=(expected_capture_id),
                        )

                        sequence_key = (
                            frame.attack_run_id,
                            frame.sequence_number,
                        )

                        if sequence_key in sequence_keys:
                            raise ValueError(
                                "Duplicate Ground Truth "
                                "sequence entry: "
                                f"{sequence_key}"
                            )

                        sequence_keys.add(sequence_key)

                        ground_truth_frames.append(frame)

                        file_frame_count += 1

            except OSError as error:
                raise RuntimeError(
                    "Could not read Ground Truth file: " f"{path}"
                ) from error

            if file_frame_count == 0:
                raise ValueError(
                    "Ground Truth file contains " "no CAN frames: " f"{path}"
                )

        return ground_truth_frames

    def _validate_ground_truth_header(
        self,
        fieldnames: list[str] | None,
    ) -> None:
        if fieldnames is None:
            raise ValueError("Ground Truth file has no CSV header.")

        missing = [
            column
            for column in self.REQUIRED_GROUND_TRUTH_COLUMNS
            if column not in fieldnames
        ]

        if missing:
            raise ValueError(
                "Ground Truth file is missing "
                "required columns: " + ", ".join(missing)
            )

    def _ground_truth_frame(
        self,
        row: dict[str, str],
        expected_capture_id: str,
    ) -> GroundTruthFrame:
        timestamp = self._parse_float(
            row.get("timestamp"),
            "timestamp",
        )

        attack_run_id = self._require_text(
            row.get("attack_run_id"),
            "attack_run_id",
        )

        capture_id = self._require_text(
            row.get("capture_id"),
            "capture_id",
        )

        if capture_id != expected_capture_id:
            raise ValueError(
                "Ground Truth capture_id does not "
                "match processed capture_id: "
                f"{capture_id} != "
                f"{expected_capture_id}"
            )

        attack_type = self._require_text(
            row.get("attack_type"),
            "attack_type",
        ).lower()

        if attack_type not in self.SUPPORTED_ATTACK_TYPES:
            raise ValueError(
                "Unsupported Ground Truth " "attack_type: " f"{attack_type}"
            )

        sequence_number = self._parse_integer(
            row.get("sequence_number"),
            "sequence_number",
        )

        if sequence_number < 0:
            raise ValueError("Ground Truth sequence_number " "must be non-negative.")

        is_extended_id = self._parse_boolean(
            row.get("is_extended_id"),
            "is_extended_id",
        )

        arbitration_id = self._parse_integer(
            row.get("arbitration_id"),
            "arbitration_id",
        )

        self._validate_can_id(
            arbitration_id=(arbitration_id),
            is_extended_id=(is_extended_id),
        )

        dlc = self._parse_integer(
            row.get("dlc"),
            "dlc",
        )

        self._validate_dlc(dlc)

        raw_data = row.get("data")

        if raw_data is None:
            raise ValueError("Ground Truth data is missing.")

        try:
            payload = bytes.fromhex(raw_data.strip())

        except ValueError as error:
            raise ValueError(
                "Ground Truth data must contain " "valid hexadecimal bytes."
            ) from error

        if len(payload) != dlc:
            raise ValueError("Ground Truth DLC does not " "match payload length.")

        channel = self._require_text(
            row.get("channel"),
            "channel",
        )

        signature = FrameSignature(
            arbitration_id=(arbitration_id),
            is_extended_id=(is_extended_id),
            dlc=dlc,
            data=payload,
            channel=channel,
        )

        return GroundTruthFrame(
            timestamp=timestamp,
            attack_run_id=(attack_run_id),
            capture_id=capture_id,
            attack_type=attack_type,
            sequence_number=(sequence_number),
            signature=signature,
        )

    def _match_frames(
        self,
        processed_frames: Sequence[ProcessedFrame],
        ground_truth_frames: Sequence[GroundTruthFrame],
    ) -> dict[int, object]:
        if not ground_truth_frames:
            return {}

        result = self.matcher.match(
            processed_frames,
            ground_truth_frames,
        )

        if not isinstance(
            result,
            Mapping,
        ):
            raise RuntimeError("GroundTruthMatcher returned " "an invalid result.")

        labels: dict[
            int,
            object,
        ] = {}

        for index, frame_label in result.items():
            if not isinstance(
                index,
                int,
            ):
                raise RuntimeError(
                    "GroundTruthMatcher returned " "a non-integer frame index."
                )

            if index < 0 or index >= len(processed_frames):
                raise RuntimeError(
                    "GroundTruthMatcher returned " "an invalid frame index."
                )

            label = getattr(
                frame_label,
                "label",
                None,
            )

            if label not in self.SUPPORTED_LABELS:
                raise RuntimeError(
                    "GroundTruthMatcher returned " "an invalid frame label."
                )

            labels[index] = frame_label

        return labels

    def _write_dataset(
        self,
        processed_path: Path,
        output_path: Path,
        processed_fieldnames: Sequence[str],
        labels: Mapping[
            int,
            object,
        ],
    ) -> None:
        output_fieldnames = [
            *processed_fieldnames,
            "label",
            "attack_run_id",
        ]

        with processed_path.open(
            "r",
            encoding="utf-8",
            newline="",
        ) as source_handle:
            reader = csv.DictReader(source_handle)

            with output_path.open(
                "x",
                encoding="utf-8",
                newline="",
            ) as output_handle:
                writer = csv.DictWriter(
                    output_handle,
                    fieldnames=(output_fieldnames),
                )

                writer.writeheader()

                for index, row in enumerate(reader):
                    frame_label = labels.get(index)

                    if frame_label is None:
                        row["label"] = "normal"

                        row["attack_run_id"] = ""

                    else:
                        row["label"] = str(frame_label.label)

                        attack_run_id = getattr(
                            frame_label,
                            "attack_run_id",
                            "",
                        )

                        row["attack_run_id"] = (
                            "" if attack_run_id is None else str(attack_run_id)
                        )

                    writer.writerow(row)

    @staticmethod
    def _require_text(
        value: object,
        field_name: str,
    ) -> str:
        if value is None:
            raise ValueError(f"{field_name} is missing.")

        text = str(value).strip()

        if not text:
            raise ValueError(f"{field_name} must not be empty.")

        return text

    @staticmethod
    def _parse_float(
        value: object,
        field_name: str,
    ) -> float:
        try:
            parsed = float(str(value).strip())

        except (
            TypeError,
            ValueError,
        ) as error:
            raise ValueError(f"{field_name} must be numeric.") from error

        if not math.isfinite(parsed):
            raise ValueError(f"{field_name} must be finite.")

        return parsed

    @staticmethod
    def _parse_integer(
        value: object,
        field_name: str,
    ) -> int:
        if value is None:
            raise ValueError(f"{field_name} is missing.")

        text = str(value).strip()

        try:
            return int(
                text,
                0,
            )

        except ValueError:
            try:
                return int(
                    text,
                    10,
                )

            except ValueError as error:
                raise ValueError(f"{field_name} must be an integer.") from error

    @staticmethod
    def _parse_boolean(
        value: object,
        field_name: str,
    ) -> bool:
        if isinstance(
            value,
            bool,
        ):
            return value

        text = str(value).strip().lower()

        if text in {
            "true",
            "1",
            "yes",
        }:
            return True

        if text in {
            "false",
            "0",
            "no",
        }:
            return False

        raise ValueError(f"{field_name} must be boolean.")

    def _parse_payload_byte(
        self,
        value: object,
        field_name: str,
    ) -> int:
        parsed = self._parse_integer(
            value,
            field_name,
        )

        if parsed < 0 or parsed > 255:
            raise ValueError(f"{field_name} must be between " "0 and 255.")

        return parsed

    @staticmethod
    def _validate_dlc(
        dlc: int,
    ) -> None:
        if dlc < 0 or dlc > 8:
            raise ValueError("CAN DLC must be between 0 and 8.")

    @staticmethod
    def _validate_can_id(
        arbitration_id: int,
        is_extended_id: bool,
    ) -> None:
        maximum = 0x1FFFFFFF if is_extended_id else 0x7FF

        if arbitration_id < 0 or arbitration_id > maximum:
            frame_type = "extended" if is_extended_id else "standard"

            raise ValueError(f"Invalid {frame_type} CAN ID: " f"{arbitration_id}")
