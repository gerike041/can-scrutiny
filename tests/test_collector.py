import csv
import io
import can
import socket
import pytest

from can_scrutiny.acquisition.collector import CANCollector

def test_write_first_frame():
    collector = CANCollector(
        interface="vcan0",
        capture_id="test_001",
        scenario="normal" #for this an enum?
    )

    message = can.Message(
        timestamp=100.5,
        arbitration_id=0x123,
        is_extended_id=False,
        dlc=3,
        data=[0x11, 0x22, 0x33],
        channel="vcan0",
    )

    output = io.StringIO(newline="")
    writer = csv.writer(output)

    collector._write_frame(writer, message)

    output.seek(0)
    row = next(csv.reader(output))

    assert row == [
        "100.500000",
        "0.000000",
        "291",
        "false",
        "3",
        "112233",
        "vcan0",
        "test_001",
        "normal",
    ]
def test_relative_time_between_frames():
    collector = CANCollector(
        interface="vcan0",
        capture_id="test_001",
        scenario="normal",
    )

    first_message = can.Message(
        timestamp=100.5,
        arbitration_id=0x123,
        is_extended_id=False,
        dlc=1,
        data=[0x11],
        channel="vcan0",
    )

    second_message = can.Message(
        timestamp=100.75,
        arbitration_id=0x123,
        is_extended_id=False,
        dlc=1,
        data=[0x22],
        channel="vcan0",
    )

    output = io.StringIO(newline="")
    writer = csv.writer(output)

    collector._write_frame(writer, first_message)
    collector._write_frame(writer, second_message)

    output.seek(0)
    rows = list(csv.reader(output))

    assert rows[0][1] == "0.000000"
    assert rows[1][1] == "0.250000"


def test_missing_interface_raises_clear_error(monkeypatch):
    collector = CANCollector(
        interface="vcan0",
        capture_id="test_001",
        scenario="normal",
    )

    def mock_if_nametoindex(interface):
        raise OSError

    monkeypatch.setattr(socket, "if_nametoindex", mock_if_nametoindex)

    with pytest.raises(RuntimeError) as error:
        collector._validate_interface()

    assert "CAN interface 'vcan0' was not found." in str(error.value)
