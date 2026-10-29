from enum import Enum
from typing import Callable


class ActivityProfile(Enum):
    """Operator activity profiles used during ICSim data collection."""

    A = (
        "A",
        "Steady",
        (
            "Reach a low or moderate speed.",
            "Keep the speed mostly stable.",
            "Make one or two small speed corrections.",
            "Use the indicators at most once.",
        ),
    )

    B = (
        "B",
        "Speed",
        (
            "Perform several acceleration and deceleration cycles.",
            "Use low, medium, and higher speeds.",
            "Approach zero speed at least once.",
            "Use little or no indicator activity.",
        ),
    )

    C = (
        "C",
        "Indicators",
        (
            "Maintain a low or moderate speed.",
            "Use both left and right indicators several times.",
            "Perform one or two small speed changes.",
        ),
    )

    D = (
        "D",
        "Urban mixed",
        (
            "Perform several accelerations and decelerations.",
            "Come to a complete or near-complete stop at least once.",
            "Use both left and right indicators.",
            "Avoid holding one constant speed for the whole capture.",
        ),
    )

    E = (
        "E",
        "Dynamic mixed",
        (
            "Change speed frequently.",
            "Perform one or two short stops.",
            "Use both left and right indicators several times.",
            "Keep the activity varied but controlled.",
        ),
    )

    def __init__(
        self,
        code: str,
        title: str,
        instructions: tuple[str, ...],
    ) -> None:
        self.code = code
        self.title = title
        self.instructions = instructions


def activity_profile_for_position(
    position: int,
    *,
    offset: int = 0,
) -> ActivityProfile:
    """
    Return a deterministic activity profile for a 1-based capture position.
    """

    if position <= 0:
        raise ValueError("Activity profile position must be greater than zero.")

    profiles = tuple(ActivityProfile)

    index = (position - 1 + offset) % len(profiles)

    return profiles[index]


def prompt_for_activity_profile(
    capture_id: str,
    profile: ActivityProfile,
    *,
    input_func: Callable[[str], str] | None = None,
    output_func: Callable[[str], None] | None = None,
) -> None:
    """
    Show the operator which ICSim activity profile should be performed.
    """

    if input_func is None:
        input_func = input

    if output_func is None:
        output_func = print

    output_func("")
    output_func("-" * 60)

    output_func(f"Next capture: {capture_id}")

    output_func("Activity profile: " f"{profile.code} - {profile.title}")

    output_func("")

    output_func("Instructions:")

    for instruction in profile.instructions:
        output_func(f"- {instruction}")

    output_func("")

    input_func("Press ENTER to start capture...")

    output_func("-" * 60)
