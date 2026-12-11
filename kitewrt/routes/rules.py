"""Routing rules — set URL + refresh."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import tempfile
import uuid
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException

from kitewrt import rulesets
from kitewrt.deps import (
    FetcherDep,
    PipelineDep,
    PipelineLike,
    RulesParser,
    RulesParserDep,
    StateDep,
    commit_and_signal,
)
from kitewrt.fetch import MAX_BODY_BYTES, FetchError, fetch_url
from kitewrt.proxied import Fetcher
from kitewrt.rule_preflight import preflight_rules
from kitewrt.rules import RulesParseError
from kitewrt.schemas import RulesURLReq, state_payload
from kitewrt.singbox.service import SINGBOX_BIN
from kitewrt.state import Data, RuleSetOutbound, State, now_iso

router = APIRouter(prefix="/api", tags=["rules"])


@router.post("/rules-url")
async def set_rules_url(
    req: RulesURLReq,
    state: StateDep,
    fetcher: FetcherDep,
    pipeline: PipelineDep,
    parse_rules: RulesParserDep,
) -> dict[str, Any]:
    if not req.url:

        def clear(d: Data) -> None:
            d.rules_url = ""
            d.rule_set_outbound = None
            d.rules_fetched_at = ""
            d.rules = []
            d.rule_sets = []
            d.rules_bypass_address = []
            d.rules_warnings = []
            d.rules_skipped_count = 0
            d.applying = True

        return state_payload(await commit_and_signal(state, pipeline, clear))
    return await _install(req.url, req.rule_set_outbound, state, fetcher, pipeline, parse_rules)


@router.post("/rules/refresh")
async def refresh_rules(
    state: StateDep,
    fetcher: FetcherDep,
    pipeline: PipelineDep,
    parse_rules: RulesParserDep,
) -> dict[str, Any]:
    snap = state.snapshot()
    if not snap.rules_url:
        raise HTTPException(400, "no rules_url configured")
    return await _install(
        snap.rules_url,
        snap.rule_set_outbound,
        state,
        fetcher,
        pipeline,
        parse_rules,
        expected=snap,
    )


async def _install(
    url: str,
    outbound: RuleSetOutbound | None,
    state: State,
    fetcher: Fetcher,
    pipeline: PipelineLike,
    parse_rules: RulesParser,
    *,
    expected: Data | None = None,
) -> dict[str, Any]:
    try:
        raw = await fetch_url(
            fetcher, url, max_bytes=rulesets.MAX_RULESET_BYTES if outbound else MAX_BODY_BYTES
        )
    except FetchError as exc:
        raise HTTPException(502, str(exc)) from exc

    return await install_rules_content(
        raw, url, outbound, state, pipeline, parse_rules, expected=expected
    )


async def install_rules_content(
    raw: bytes,
    url: str,
    outbound: RuleSetOutbound | None,
    state: State,
    pipeline: PipelineLike,
    parse_rules: RulesParser,
    *,
    expected: Data | None = None,
    binary: str | None = None,
) -> dict[str, Any]:
    """Publish a validated revision, shared by manual and scheduled refreshes."""
    directory = rulesets.ruleset_dir(state.directory)
    directory.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        staged = Path(tmp)
        candidate: Path | None = None
        try:
            if outbound:
                binary = binary or shutil.which("sing-box") or SINGBOX_BIN
                rs = {
                    "type": "remote",
                    "tag": f"kitewrt-import-{uuid.uuid4().hex}",
                    "url": url,
                    "format": "binary" if raw.startswith(b"SRS") else "source",
                }
                # Validate the exact bytes that will be installed. The active cache
                # is untouched until the complete derived configuration passes too.
                try:
                    candidate, kind = await rulesets.stage_standalone(
                        staged, raw, rs, binary, outbound=outbound
                    )
                except ValueError as exc:
                    raise RulesParseError(str(exc)) from exc
                document = {
                    "rules": rulesets.standalone_rules(outbound, rs["tag"], kind),
                    "rule_set": [rs],
                }
                parsed = await asyncio.to_thread(parse_rules, json.dumps(document))
            else:
                if raw.startswith(b"SRS"):
                    raise RulesParseError("select an outbound to import a standalone rule-set")
                parsed = await asyncio.to_thread(parse_rules, raw)
            await preflight_rules(state.snapshot(), parsed, staged if outbound else directory)
        except RulesParseError as exc:
            raise HTTPException(400, str(exc)) from exc

        def install(d: Data) -> None:
            if expected is not None and (
                d.rules_url != url
                or d.rule_set_outbound != outbound
                or d.rule_sets != expected.rule_sets
                or d.rules != expected.rules
            ):
                raise HTTPException(409, "rules source changed while refreshing")
            if candidate is not None:
                target = directory / candidate.name
                os.replace(candidate, target)
                os.replace(rulesets.kind_path(candidate), rulesets.kind_path(target))
                fd = os.open(directory, os.O_RDONLY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
            d.rules_url = url
            d.rule_set_outbound = outbound
            d.rules_fetched_at = now_iso()
            d.rules = parsed["rules"]
            d.rule_sets = parsed["rule_set"]
            d.rules_bypass_address = parsed["bypass_address"]
            d.rules_warnings = []
            d.rules_skipped_count = 0
            d.applying = True

        return state_payload(await commit_and_signal(state, pipeline, install))
