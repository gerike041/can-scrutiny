import pytest

from can_scrutiny.experiments.activity_profiles import (
    ActivityProfile,
    activity_profile_for_position,
    prompt_for_activity_profile,
)


def test_activity_profile_sequence():
    assert activity_profile_for_position(1) is ActivityProfile.A

    assert activity_profile_for_position(2) is ActivityProfile.B

    assert activity_profile_for_position(3) is ActivityProfile.C

    assert activity_profile_for_position(4) is ActivityProfile.D

    assert activity_profile_for_position(5) is ActivityProfile.E


def test_activity_profile_sequence_wraps():
    assert activity_profile_for_position(6) is ActivityProfile.A

    assert activity_profile_for_position(10) is ActivityProfile.E


def test_activity_profile_supports_offset():
    assert (
        activity_profile_for_position(
            1,
            offset=2,
        )
        is ActivityProfile.C
    )

    assert (
        activity_profile_for_position(
            4,
            offset=2,
        )
        is ActivityProfile.A
    )


def test_activity_profile_rejects_invalid_position():
    with pytest.raises(
        ValueError,
        match="greater than zero",
    ):
        activity_profile_for_position(0)


def test_activity_profile_prompt():
    output: list[str] = []
    prompts: list[str] = []

    def fake_output(
        text: str,
    ) -> None:
        output.append(text)

    def fake_input(
        text: str,
    ) -> str:
        prompts.append(text)

        return ""

    prompt_for_activity_profile(
        "fuzzing_003",
        ActivityProfile.C,
        input_func=fake_input,
        output_func=fake_output,
    )

    combined_output = "\n".join(output)

    assert "fuzzing_003" in combined_output

    assert "C - Indicators" in combined_output

    assert len(prompts) == 1

    assert prompts[0] == "Press ENTER to start capture..."
