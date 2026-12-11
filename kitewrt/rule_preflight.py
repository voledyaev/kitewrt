"""Check an imported rules document against the router's generated config before saving it."""

from __future__ import annotations

import asyncio
import json
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from kitewrt import rulesets
from kitewrt.rules import RulesParseError
from kitewrt.singbox.config import build_config
from kitewrt.singbox.service import SINGBOX_BIN
from kitewrt.state import Data


async def preflight_rules(
    snap: Data, parsed: dict[str, Any], rule_set_dir: Path, *, binary: str = SINGBOX_BIN
) -> None:
    if not Path(binary).is_file():
        # Development hosts without the data plane still use the importer's validation.
        return
    await asyncio.to_thread(_check, snap, parsed, rule_set_dir, binary)


def _check(snap: Data, parsed: dict[str, Any], directory: Path, binary: str) -> None:
    candidate = snap.model_copy(update={"rules": parsed["rules"], "rule_sets": parsed["rule_set"]})
    with tempfile.TemporaryDirectory() as work:
        # Match the apply pipeline's offline startup. Existing files are read-only
        # inputs; placeholders for new remote sets exist only during this check.
        for rule_set in candidate.rule_sets:
            if rule_set.get("type") == "remote":
                cached = rulesets.local_path(directory, rule_set)
                if cached.is_file():
                    link = Path(work) / cached.name
                    if not link.exists():
                        link.symlink_to(cached.resolve())
        rulesets.ensure_present(candidate.rule_sets, work)
        config = build_config(
            candidate,
            ruleset_dir=work,
            ruleset_kinds=rulesets.kinds(candidate.rule_sets, directory),
        )
        try:
            result = subprocess.run(
                [binary, "check", "-c", "stdin"],
                input=json.dumps(config).encode(),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                timeout=20,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise RulesParseError("Could not run the local sing-box configuration check") from exc
    if result.returncode:
        # Do not expose credentials from unrelated sections of the assembled config.
        raise RulesParseError("The installed sing-box rejected the generated configuration")
