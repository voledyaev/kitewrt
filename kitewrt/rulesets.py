"""Local copies of the user's remote rule-sets.

The user's rules may reference `type: remote` rule-sets (geo data, block lists)
that sing-box downloads itself. That made **startup depend on the network**:
sing-box 1.13 with no cached copy of a remote rule-set downloads it before it
binds a single inbound, and exits FATAL ("initial rule-set") when the download
fails. With `download_detour` pointing at the selector, that download rides the
active node — so a dead node plus a missing cache (a fresh install, a dropped
cache.db, a rule-set newly added to the rules) meant no listener, a procd crash
loop, and a LAN with no DNS at all. Measured on the live router, end to end.

So kitewrt owns the download now:

* Every remote rule-set is rewritten to `type: local`, pointing at a file in
  `<base>/rulesets/` (under `/etc/kitewrt/data`, so it survives a sysupgrade
  via the installer's keep.d entry). The file name is derived from the URL, so
  the generated config — and with it the structural key — does not change when
  the contents do.
* A missing file is replaced by an **empty** rule-set before sing-box ever sees
  the config. An empty set matches nothing: the rules that use it are inert
  until the real data arrives, which is a far better failure than an outage.
  Deliberately generic — no country's data is bundled.
* A background pump downloads the real files — the way the user's
  `download_detour` asks first, then the other way — validates them, and
  swaps them in with a rename. sing-box watches local rule-set files and
  reloads them in place (measured on 1.13.16: a placeholder replaced by
  rename took effect with no restart), so an update costs no restart either.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import os
import time
from collections.abc import Awaitable, Callable, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from kitewrt.process import OutputLimitError, communicate, wait_process
from kitewrt.rules import _check_direct_ip_coverage

logger = logging.getLogger(__name__)

# `sing-box rule-set compile` of `{"version": 1, "rules": []}` (sing-box 1.13):
# the "SRS" magic, format version 1, then a zlib stream of an empty set. Kept as
# bytes so a placeholder can be written without the binary (and in tests).
EMPTY_SRS = bytes.fromhex("5352530178da6200040000ffff00010001")
EMPTY_SOURCE = b'{"version": 1, "rules": []}\n'

# Geo rule-sets are tens of KB to a few MB; this only stops a wrong URL from
# filling the overlay.
MAX_RULESET_BYTES = 32 << 20
MAX_DECOMPILED_BYTES = 32 << 20

# A file younger than this is not re-downloaded. sing-box's own default
# `update_interval` for a remote rule-set is one day.
MAX_AGE_S = 24 * 3600

Download = Callable[[str, bool], Awaitable[bytes]]
"""`download(url, via_proxy_first)` → body. Raises on failure."""


def ruleset_dir(base: str | Path) -> Path:
    return Path(base) / "rulesets"


def _format(rule_set: dict[str, Any]) -> str:
    fmt = rule_set.get("format")
    if fmt in ("binary", "source"):
        return str(fmt)
    # sing-box infers it from the extension when the field is omitted.
    path = urlsplit(str(rule_set.get("url", ""))).path
    return "source" if path.endswith(".json") else "binary"


def _is_remote(rule_set: dict[str, Any]) -> bool:
    return rule_set.get("type") == "remote" and bool(rule_set.get("url"))


def local_path(directory: str | Path, rule_set: dict[str, Any]) -> Path:
    """Where a remote rule-set lives locally. Keyed on the URL (not the tag), so
    two rules documents naming the same data share one file, and a changed URL
    never inherits a stale file."""
    key = str(rule_set["url"])
    tag = str(rule_set.get("tag", ""))
    if tag.startswith("kitewrt-import-"):
        # An explicit standalone install stages a new revision, even on a
        # refresh of the same URL. Keep the active file until state commits.
        key += "\0" + tag
    digest = hashlib.sha256(key.encode()).hexdigest()[:16]
    ext = "srs" if _format(rule_set) == "binary" else "json"
    return Path(directory) / f"{digest}.{ext}"


def localize(rule_sets: Sequence[dict[str, Any]], directory: str | Path) -> list[dict[str, Any]]:
    """Rewrite every remote rule-set as a local one. Others pass through."""
    out: list[dict[str, Any]] = []
    for rs in rule_sets:
        if not _is_remote(rs):
            out.append(rs)
            continue
        out.append(
            {
                "type": "local",
                "tag": rs["tag"],
                "format": _format(rs),
                "path": str(local_path(directory, rs)),
            }
        )
    return out


def classify(rules: Sequence[Any]) -> str:
    """Only sets decided entirely by hostnames can safely participate in DNS."""
    domains = {"domain", "domain_suffix", "domain_keyword", "domain_regex"}
    stack = list(rules)
    while stack:
        r = stack.pop()
        if not isinstance(r, dict):
            return "ip"
        if r.get("type") == "logical":
            if set(r) - {"type", "mode", "invert", "rules"} or not isinstance(r.get("rules"), list):
                return "ip"
            stack.extend(r["rules"])
        elif set(r) - domains - {"type", "invert"} or not domains.intersection(r):
            return "ip"
    return "domain"


def kind_path(path: Path) -> Path:
    return path.with_name(path.name + ".kind")


def _read_kind(path: Path) -> str | None:
    with contextlib.suppress(OSError):
        marker = kind_path(path).read_text().strip()
        if marker in ("v2:domain", "v2:ip"):
            return marker[3:]
    return None


def _write_kind(path: Path, kind: str) -> None:
    with contextlib.suppress(OSError):
        _atomic_write(kind_path(path), f"v2:{kind}".encode())


def kinds(rule_sets: Sequence[dict[str, Any]], directory: str | Path | None) -> dict[str, str]:
    """{tag: "domain" | "ip"} for every rule-set whose contents are known —
    inline sets from their rules, downloaded ones from the note `refresh`
    leaves beside the file. A set not listed is unknown (not downloaded yet,
    or a placeholder) and is kept out of DNS until it is."""
    out: dict[str, str] = {}
    for rs in rule_sets:
        tag = str(rs.get("tag", ""))
        if rs.get("type", "inline") == "inline":
            out[tag] = classify(rs.get("rules") or [])
        elif rs.get("type") == "local" and rs.get("format") == "source":
            # The user's own source-format file: readable without sing-box.
            # (A binary one would need a decompile on every config build, so it
            # stays unknown — kept out of DNS — as before.)
            with contextlib.suppress(OSError, ValueError, AttributeError):
                doc = json.loads(Path(str(rs.get("path", ""))).read_text())
                out[tag] = classify(doc.get("rules") or [])
        elif _is_remote(rs) and directory is not None:
            path = local_path(directory, rs)
            if not path.is_file() or is_placeholder(path):
                continue
            kind = _read_kind(path)
            if kind is not None:
                out[tag] = kind
    return out


def _placeholder(rule_set: dict[str, Any]) -> bytes:
    return EMPTY_SRS if _format(rule_set) == "binary" else EMPTY_SOURCE


def is_placeholder(path: Path) -> bool:
    try:
        if path.stat().st_size not in (len(EMPTY_SRS), len(EMPTY_SOURCE)):
            return False
        data = path.read_bytes()
    except OSError:
        return False
    return data in (EMPTY_SRS, EMPTY_SOURCE) and not kind_path(path).exists()


def ensure_present(rule_sets: Sequence[dict[str, Any]], directory: str | Path) -> list[str]:
    """Write an empty placeholder for every remote rule-set with no local file.
    Returns the tags that got one. Must run before a config naming them is
    checked or started: a missing local file is as fatal as a failed download."""
    placed: list[str] = []
    for rs in rule_sets:
        if not _is_remote(rs):
            continue
        path = local_path(directory, rs)
        if path.exists():
            continue
        try:
            kind_path(path).unlink(missing_ok=True)
            _atomic_write(path, _placeholder(rs))
        except OSError as exc:
            logger.error("could not write a placeholder for rule-set %r: %s", rs.get("tag"), exc)
            continue
        placed.append(str(rs.get("tag")))
    if placed:
        logger.warning(
            "rule-sets %s have no local copy yet; starting with empty placeholders "
            "(their rules match nothing until the download lands)",
            ", ".join(placed),
        )
    return placed


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    try:
        mv = memoryview(data)
        while mv:
            mv = mv[os.write(fd, mv) :]
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    with contextlib.suppress(OSError):
        dir_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)


async def _sing_box_accepts(
    path: Path, sing_box_bin: str | Path | None, *, source: bool = False
) -> tuple[bool, str, list[Any] | None]:
    """Compile source or decompile SRS with the native binary before promotion."""
    if sing_box_bin is None:
        return True, "", None
    if not Path(sing_box_bin).is_file():
        return False, "sing-box binary unavailable for rule-set validation", None
    operation = "compile" if source else "decompile"
    out = path.with_name(path.name + (".check.srs" if source else ".check.json"))
    try:
        # Keep the subprocess bounded even for small compressed inputs.
        proc = await asyncio.create_subprocess_exec(
            "sh",
            "-c",
            'ulimit -f "$1" || exit; shift; exec "$@"',
            "kitewrt-rule-set",
            str(max(1, MAX_DECOMPILED_BYTES // 1024)),
            str(sing_box_bin),
            "rule-set",
            operation,
            "--output",
            str(out),
            str(path),
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        try:
            stdout, _ = await wait_process(proc, communicate(proc), 30.0)
        except (asyncio.TimeoutError, OutputLimitError) as exc:
            return False, str(exc) or f"sing-box rule-set {operation} timed out", None
        if proc.returncode != 0:
            return False, " ".join((stdout or b"").decode(errors="replace").split())[:200], None
        if source:
            return True, "", None
        if out.stat().st_size > MAX_DECOMPILED_BYTES:
            return False, "decompiled rule-set is too large", None
        rules = (await asyncio.to_thread(json.loads, out.read_bytes())).get("rules")
        if not isinstance(rules, list):
            return False, "missing decompiled rules", None
        return True, "", rules
    except (OSError, ValueError, AttributeError) as exc:
        return False, str(exc), None
    finally:
        out.unlink(missing_ok=True)


async def _validate(
    path: Path, rule_set: dict[str, Any], sing_box_bin: str | Path | None
) -> tuple[bool, str, list[Any] | None]:
    """(ok, why, rules) — rules when they could be read, for `classify`."""
    data = path.read_bytes()
    if _format(rule_set) == "binary":
        if not data.startswith(b"SRS"):
            return False, "not a compiled rule-set (no SRS header)", None
        return await _sing_box_accepts(path, sing_box_bin)
    try:
        doc = await asyncio.to_thread(json.loads, data)
    except (ValueError, RecursionError) as exc:
        return False, f"not JSON: {exc}", None
    if not isinstance(doc, dict) or not isinstance(doc.get("rules"), list):
        return False, "not a source rule-set (no `rules` list)", None
    ok, why, _ = await _sing_box_accepts(path, sing_box_bin, source=True)
    return ok, why, doc["rules"] if ok else None


async def stage_standalone(
    directory: Path,
    data: bytes,
    rule_set: dict[str, Any],
    binary: str,
    *,
    outbound: str | None = None,
) -> tuple[Path, str]:
    path = local_path(directory, rule_set)
    await asyncio.to_thread(_atomic_write, path, data)
    ok, reason, native = await _validate(path, rule_set, binary)
    if not ok or native is None:
        raise ValueError(f"invalid standalone rule-set: {reason}")
    if outbound == "direct":
        await asyncio.to_thread(
            _check_direct_ip_coverage,
            [{"rule_set": rule_set["tag"], "outbound": "direct"}],
            [{"type": "inline", "tag": rule_set["tag"], "rules": native}],
        )
    kind = await asyncio.to_thread(classify, native)
    _atomic_write(kind_path(path), f"v2:{kind}".encode())
    return path, kind


def needs_download(path: Path, *, max_age_s: float = MAX_AGE_S, now: float | None = None) -> bool:
    if not path.exists() or is_placeholder(path):
        return True
    age = (time.time() if now is None else now) - path.stat().st_mtime
    return age >= max_age_s


async def refresh(
    rule_sets: Sequence[dict[str, Any]],
    directory: str | Path,
    download: Download,
    *,
    sing_box_bin: str | Path | None = None,
    max_age_s: float = MAX_AGE_S,
    force: bool = False,
) -> dict[str, str]:
    """Download every remote rule-set that is missing, a placeholder, or older
    than `max_age_s`, and swap it in atomically. Never raises.

    Returns {tag: "updated" | "unchanged" | "fresh" | "failed: <why>"}.
    """
    results: dict[str, str] = {}
    for rs in rule_sets:
        if not _is_remote(rs):
            continue
        tag = str(rs.get("tag"))
        path = local_path(directory, rs)
        if not force and not needs_download(path, max_age_s=max_age_s):
            results[tag] = "fresh"
            if _read_kind(path) is None:
                # Downloaded before kinds were recorded (an upgrade): classify
                # the file in place. Until this runs the set is "unknown" and
                # kept out of DNS — which sends its domains to fake-IP.
                with contextlib.suppress(OSError):
                    ok, _, rules = await _validate(path, rs, sing_box_bin)
                    if ok and rules is not None:
                        _write_kind(path, classify(rules))
            continue
        via_proxy_first = rs.get("download_detour") not in (None, "", "direct")
        try:
            body = await download(str(rs["url"]), via_proxy_first)
        except Exception as exc:  # any failure is a retry later, never a crash
            results[tag] = f"failed: {exc}"
            logger.warning("rule-set %r download failed: %s", tag, exc)
            continue
        new = path.with_name(path.name + ".new")
        try:
            _atomic_write(new, body)
            ok, why, rules = await _validate(new, rs, sing_box_bin)
            if not ok:
                results[tag] = f"failed: {why}"
                logger.warning("rule-set %r download rejected: %s", tag, why)
                continue
            if path.exists() and path.read_bytes() == body:
                # Touch it so the age check restarts; no swap, no reload.
                os.utime(path)
                if rules is not None:
                    _write_kind(path, classify(rules))
                results[tag] = "unchanged"
                continue
            kind_path(path).unlink(missing_ok=True)
            os.replace(new, path)
            # Only after the swap: a kind written first and a failed replace
            # would describe a file that is not there (red-team finding).
            if rules is not None:
                _write_kind(path, classify(rules))
            results[tag] = "updated"
            logger.info("rule-set %r updated (%d bytes)", tag, len(body))
        except OSError as exc:
            results[tag] = f"failed: {exc}"
            logger.warning("rule-set %r could not be stored: %s", tag, exc)
        finally:
            with contextlib.suppress(OSError):
                new.unlink()
    return results


# A file this young is never pruned. The rule-sets in a snapshot can lag the
# data plane by an apply: a placeholder written for a set the user added a
# second ago must not be deleted by a pump holding the previous list — a
# missing local file is fatal at startup.
PRUNE_MIN_AGE_S = 3600


def referenced_paths(config_path: str | Path) -> set[str]:
    """Local rule-set paths the sing-box config on disk names. A file in this
    set is never pruned: whatever restarts sing-box next starts it from that
    config, and a missing local rule-set is FATAL."""
    try:
        cfg = json.loads(Path(config_path).read_text())
        sets = cfg.get("route", {}).get("rule_set", [])
    except (OSError, ValueError, AttributeError):
        return set()
    return {str(rs["path"]) for rs in sets if isinstance(rs, dict) and rs.get("path")}


def prune(
    rule_sets: Sequence[dict[str, Any]],
    directory: str | Path,
    *,
    now: float | None = None,
    keep_paths: set[str] | None = None,
) -> None:
    """Delete local files no current rule-set — and no on-disk config
    (`keep_paths`) — refers to, and only once old enough."""
    keep = {local_path(directory, rs).name for rs in rule_sets if _is_remote(rs)}
    keep |= {Path(p).name for p in keep_paths or ()}
    d = Path(directory)
    if not d.is_dir():
        return
    t = time.time() if now is None else now
    for f in d.iterdir():
        if f.suffix == ".kind":
            if f.name[: -len(".kind")] in keep:
                continue
        elif f.suffix not in (".srs", ".json") or f.name in keep:
            continue
        with contextlib.suppress(OSError):
            if t - f.stat().st_mtime >= PRUNE_MIN_AGE_S:
                f.unlink()


def standalone_rules(outbound: str, tag: str, kind: str | None) -> list[dict[str, Any]]:
    """Apply one native set. With a missing set, never release selected traffic directly."""
    if kind is None:
        return [
            {"network": ["tcp", "udp"], "outbound": "block" if outbound == "block" else "proxy"}
        ]
    rules: list[dict[str, Any]] = []
    if kind == "ip":
        # FakeIP packets can have only a hostname at this point. Resolve through
        # the configured proxy DNS before evaluating IP and mixed sets.
        rules.append({"action": "resolve", "server": "dns-proxy"})
    rules.append({"rule_set": tag, "outbound": outbound})
    if outbound == "proxy":
        # Nonmembers of a dedicated VPN list are direct. The explicit name
        # rule also gives the DNS builder a direct fallback for domain-only sets.
        rules.extend(
            [
                {"domain_regex": [".+"], "outbound": "direct"},
                {"network": ["tcp", "udp"], "outbound": "direct"},
            ]
        )
    return rules
