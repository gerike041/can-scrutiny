import csv
import math
from pathlib import Path

import can

from can_scrutiny.features.extractor import FeatureExtractor


class FeatureProcessor:
    """Process CANCollector CSV files into feature CSV files."""

    REQUIRED_COLUMNS = {
        "timestamp",
        "relative_time",
        "arbitration_id",
        "is_extended_id",
        "dlc",
        "data",
        "channel",
        "capture_id",
        "scenario",
    }

    METADATA_COLUMNS = (
        "timestamp",
        "relative_time",
        "channel",
        "capture_id",
        "scenario",
    )

    def __init__(
        self,
        output_directory: str = "data/processed"
    ):
        self.output_directory = Path(output_directory)
        self.extractor =  FeatureExtractor()

    def process_file(
        self,
        source_file: str,
        output_file: str | None = None
    ) -> Path:
        """Process one CANCollector CSV file."""

        source_path = Path(source_file)

        if not source_path.exists():
            raise RuntimeError(
                f"Source CAN capture does not exist: {source_path}"
            )

        if output_file is None:
             output_path = (
                self.output_directory
                / f"{source_path.stem}_features.csv"
            )
        else:
            output_path = Path(output_file)

        if output_path.exists():
            raise RuntimeError(
                f"Processed feature file already exists: {output_path}"
            )

        output_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        self.extractor.reset()

        try:
            self._process_csv(
                source_path = source_path,
                output_path = output_path
            )
        except:
            if output_path.exists():
                output_path.unlink()

            raise

        return output_path

    def _process_csv(
        self,
        source_path: Path,
        output_path: Path
    ) -> None:
        """Read raw CAN data and write extracted features."""

        with source_path.open(
            newline=""
        )as source_csv:

            reader = csv.DictReader(source_csv)


            if reader.fieldnames is None:
                raise RuntimeError(
                    "Source CAN capture does not contain a CSV header."
                )

            missing_columns = (
                self.REQUIRED_COLUMNS
                - set(reader.fieldnames)
            )

            if missing_columns:
                raise RuntimeError(
                    "Source CAN capture is missing required columns: "
                    + ", ".join(sorted(missing_columns))
                )

            output_columns = (
                list(self.METADATA_COLUMNS)
                + list(FeatureExtractor.FEATURE_NAMES)
            )

            with output_path.open(
                "x",
                newline= ""
            ) as output_csv:

                writer = csv.DictWriter(
                    output_csv,
                    fieldnames= output_columns
                )

                writer.writeheader()

                frame_found = False

                for row_number, row in enumerate(
                    reader,
                    start=2
                ):
                    try:
                        processed_row = self._process_row(row)
                    except (ValueError, TypeError) as error:
                        raise RuntimeError(
                            f"Invalid CAN data in source capture "
                            f"at row {row_number}."
                        ) from error

                    writer.writerow(processed_row)

                    frame_found = True

                if not frame_found:
                    raise RuntimeError(
                        "Source CAN capture does not contain any CAN frames."
                    )
    def _process_row(
            self,
            row: dict[str, str]
    ) -> dict[str, int | float | str]:
        """Convert one raw CSV row into extracted features."""

        timestamp = float(
            row["timestamp"]
        )

        relative_time = float(
            row["relative_time"]
        )

        if not math.isfinite(relative_time):
            raise ValueError(
                "relative_time must be finite."
            )

        if relative_time < 0:
            raise ValueError(
                "relative_time cannot be negative."
            )

        arbitration_id = int(
            row["arbitration_id"]
        )

        is_extended_id = self._parse_boolean(
            row["is_extended_id"]
        )

        dlc = int(
            row["dlc"]
        )

        data = bytes.fromhex(
            row["data"]
        )

        message = can.Message(
            arbitration_id=arbitration_id,
            is_extended_id=is_extended_id,
            dlc=dlc,
            data=data,
            check=False,
        )

        features = self.extractor.extract(
            message=message,
            timestamp=relative_time,
        )

        processed_row = {
            "timestamp": f"{timestamp:.6f}",
            "relative_time": f"{relative_time:.6f}",
            "channel": row["channel"],
            "capture_id": row["capture_id"],
            "scenario": row["scenario"],
        }

        processed_row.update(features)

        return processed_row

    @staticmethod
    def _parse_boolean(value: str) -> bool:
        """Convert CSV boolean text to a Python boolean."""

        normalized_value = value.strip().lower()

        if normalized_value == "true":
            return True

        if normalized_value == "false":
            return False

        raise ValueError(
            f"Invalid boolean value: '{value}'."
        )