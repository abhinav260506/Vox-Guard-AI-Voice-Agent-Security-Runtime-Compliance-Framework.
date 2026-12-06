"""Argument parsing for the operator CLI. Behaviour against the database is in the integration tests."""

from __future__ import annotations

import pytest

from app.cli.agents import build_parser


def test_create_takes_a_documented_channel_and_defaults_the_profile():
    args = build_parser().parse_args(
        ["create", "--agent-key", "bank-voice-1", "--name", "Bank agent", "--channel", "VOICE"]
    )
    assert (args.command, args.channel, args.profile) == ("create", "VOICE", "EXTERNAL")


def test_create_refuses_an_undocumented_channel():
    with pytest.raises(SystemExit):
        build_parser().parse_args(
            ["create", "--agent-key", "bank-voice-1", "--name", "Bank agent", "--channel", "PHONE"]
        )


def test_create_refuses_an_undocumented_profile():
    with pytest.raises(SystemExit):
        build_parser().parse_args(
            [
                "create",
                "--agent-key",
                "bank-voice-1",
                "--name",
                "Bank agent",
                "--channel",
                "TEXT",
                "--profile",
                "ADMIN",
            ]
        )


@pytest.mark.parametrize("command", ["rotate", "disable"])
def test_rotate_and_disable_take_only_the_agent_key(command):
    args = build_parser().parse_args([command, "--agent-key", "bank-voice-1"])
    assert (args.command, args.agent_key) == (command, "bank-voice-1")
