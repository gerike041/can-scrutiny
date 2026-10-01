import pytest

import can_scrutiny.acquisition.vcan as vcan


def test_setup_vcan_when_interface_is_already_up(monkeypatch):
    """No system command should run if vcan0 already exists and is UP."""

    monkeypatch.setattr(
        vcan,
        "interface_exists",
        lambda interface: True,
    )

    monkeypatch.setattr(
        vcan,
        "interface_is_up",
        lambda interface: True,
    )

    def fail_if_called(*args, **kwargs):
        pytest.fail("subprocess.run() should not have been called.")

    monkeypatch.setattr(
        vcan.subprocess,
        "run",
        fail_if_called,
    )

    vcan.setup_vcan("vcan0")


def test_setup_vcan_when_interface_is_down(monkeypatch):
    """An existing DOWN interface should only be activated."""

    state = {
        "up": False,
    }

    commands = []

    monkeypatch.setattr(
        vcan,
        "interface_exists",
        lambda interface: True,
    )

    monkeypatch.setattr(
        vcan,
        "interface_is_up",
        lambda interface: state["up"],
    )

    def fake_run(command, **kwargs):
        commands.append(command)

        if command == [
            "sudo",
            "ip",
            "link",
            "set",
            "dev",
            "vcan0",
            "up",
        ]:
            state["up"] = True

    monkeypatch.setattr(
        vcan.subprocess,
        "run",
        fake_run,
    )

    vcan.setup_vcan("vcan0")

    assert commands == [
        [
            "sudo",
            "ip",
            "link",
            "set",
            "dev",
            "vcan0",
            "up",
        ]
    ]


def test_setup_vcan_when_interface_does_not_exist(monkeypatch):
    """A missing interface should be created and activated."""

    state = {
        "exists": False,
        "up": False,
    }

    commands = []

    monkeypatch.setattr(
        vcan,
        "interface_exists",
        lambda interface: state["exists"],
    )

    monkeypatch.setattr(
        vcan,
        "interface_is_up",
        lambda interface: state["up"],
    )

    def fake_run(command, **kwargs):
        commands.append(command)

        if command == [
            "sudo",
            "ip",
            "link",
            "add",
            "dev",
            "vcan0",
            "type",
            "vcan",
        ]:
            state["exists"] = True

        if command == [
            "sudo",
            "ip",
            "link",
            "set",
            "dev",
            "vcan0",
            "up",
        ]:
            state["up"] = True

    monkeypatch.setattr(
        vcan.subprocess,
        "run",
        fake_run,
    )

    vcan.setup_vcan("vcan0")

    assert commands == [
        [
            "sudo",
            "modprobe",
            "vcan",
        ],
        [
            "sudo",
            "ip",
            "link",
            "add",
            "dev",
            "vcan0",
            "type",
            "vcan",
        ],
        [
            "sudo",
            "ip",
            "link",
            "set",
            "dev",
            "vcan0",
            "up",
        ],
    ]


def test_setup_vcan_rejects_invalid_interface_name():
    """A non-vcan interface name should be rejected."""

    with pytest.raises(RuntimeError) as error:
        vcan.setup_vcan("can0")

    assert "'can0' is not a virtual CAN interface name." in str(error.value)