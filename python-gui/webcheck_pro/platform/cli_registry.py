"""Registry for CLI subcommands contributed by domain packages (``platform.cli``).

    def configure(parser: argparse.ArgumentParser) -> None:
        parser.add_argument("seed")
        parser.add_argument("--depth", type=int, default=2)

    def run(platform, args) -> int:
        job = platform.jobs.enqueue("crawler.crawl", {"seed": args.seed, "depth": args.depth},
                                    created_by=cli_actor())
        print("queued job", job)
        return 0

    platform.cli.register_command("crawl", configure, run, help="Queue a crawl")

``python -m webcheck_pro crawl https://example.com --depth 3`` then opens the platform (with plugins),
builds the parser and calls ``run(platform, args)``; the return value is the exit code.
"""

from __future__ import annotations

import argparse
import getpass
import re
from dataclasses import dataclass
from typing import Any, Callable

Handler = Callable[[Any, argparse.Namespace], int | None]
Configure = Callable[[argparse.ArgumentParser], None]


@dataclass
class Command:
    name: str
    configure: Configure
    handler: Handler
    help: str = ""


class CommandRegistry:
    def __init__(self) -> None:
        self._commands: dict[str, Command] = {}

    def register_command(self, name: str, configure_parser: Configure, handler: Handler, *, help: str = "") -> None:
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,40}", name):
            raise ValueError("command names: lowercase letters, digits and '-'")
        self._commands[name] = Command(name, configure_parser, handler, help)

    def get(self, name: str) -> Command | None:
        return self._commands.get(name)

    def commands(self) -> list[Command]:
        return [self._commands[k] for k in sorted(self._commands)]

    def __contains__(self, name: str) -> bool:
        return name in self._commands


def cli_actor() -> str:
    """Audit actor for CLI actions: ``cli:<os user>``."""
    try:
        return f"cli:{getpass.getuser()}"
    except Exception:  # noqa: BLE001 - no user name (containers)
        return "cli"
