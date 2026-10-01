import json
import socket
import subprocess


def interface_exists(interface: str) -> bool:
    """Check whether a network interface exists."""

    try:
        socket.if_nametoindex(interface)
        return True
    except OSError:
        return False

def interface_is_up(interface: str) -> bool:
    """Check whether a network interface is administratively UP."""

    result = subprocess.run(
        ["ip", "-j", "link", "show", "dev", interface],
        capture_output=True,
        text=True,
        check=False,
    )

    if result.returncode != 0:
        return False

    interface_data = json.loads(result.stdout)

    if not interface_data:
        return False

    return "UP" in interface_data[0].get("flags", [])

def setup_vcan(interface: str = "vcan0") -> None:
    """Create and activate a virtual CAN interface."""

    if not interface.startswith("vcan"):
        raise RuntimeError(
            f"'{interface}' is not a virtual CAN interface name."
        )

    # Create the interface if it does not exist.
    if not interface_exists(interface):
        print(f"CAN interface '{interface}' was not found.")
        print("Loading vcan kernel module...")

        subprocess.run(
            ["sudo", "modprobe", "vcan"],
            check=True,
        )

        print(f"Creating '{interface}'...")

        subprocess.run(
            [
                "sudo",
                "ip",
                "link",
                "add",
                "dev",
                interface,
                "type",
                "vcan",
            ],
            check=True,
        )

    # Activate the interface if it exists but is DOWN.
    if not interface_is_up(interface):
        print(f"Activating '{interface}'...")

        subprocess.run(
            [
                "sudo",
                "ip",
                "link",
                "set",
                "dev",
                interface,
                "up",
            ],
            check=True,
        )

    
    if not interface_exists(interface) or not interface_is_up(interface):
        raise RuntimeError(
            f"Virtual CAN interface '{interface}' could not be configured."
        )

    print(f"Virtual CAN interface '{interface}' is ready.")