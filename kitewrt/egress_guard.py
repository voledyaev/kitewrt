"""A separate nftables table that ordinary fw3/fw4 reloads leave in place.

Forwarded IPv4 is limited to the capture's explicit direct destinations. A
TPROXY connection terminates on the router, so a forwarded packet to any other
destination is evidence that interception failed. Router OUTPUT (the tunnel,
DNS bootstrap, management) is never hooked. The table also owns the VPN-only
IPv6 policy; deleting it restores the firmware's routing and filtering.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import logging
import re
import sys
from collections.abc import Sequence

from kitewrt import divert
from kitewrt.process import OutputLimitError, communicate, wait_process

logger = logging.getLogger(__name__)
_TABLE = "inet kitewrt_guard"


async def _nft(*args: str, batch: str = "") -> bool:
    try:
        proc = await asyncio.create_subprocess_exec(
            "nft",
            *args,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.PIPE,
        )
        _, err = await wait_process(proc, communicate(proc, batch.encode()), 30)
    except (OSError, asyncio.TimeoutError, OutputLimitError):
        logger.exception("could not run nftables guard command")
        return False
    if proc.returncode and batch:
        # nft can echo an entire rejected line: keep the daemon log bounded.
        logger.error(
            "nftables guard transaction failed: %s", (err or b"")[:300].decode(errors="replace")
        )
    return proc.returncode == 0


def _version(uplinks: Sequence[str], bypass: Sequence[str]) -> str:
    # Bump the generation when the chain or set layout changes across releases.
    values = ("v1", *uplinks, "", *bypass)
    return "policy_" + hashlib.sha256("\0".join(values).encode()).hexdigest()[:16]


def _rules(uplinks: Sequence[str], bypass: Sequence[str]) -> str:
    # Validate all values before interpolating nft syntax. Interface names
    # come from the live route table and bypass networks from imported rules.
    if any(not re.fullmatch(r"[a-zA-Z0-9._:@-]{1,15}", dev) for dev in uplinks):
        raise ValueError("invalid uplink interface")
    networks = [ipaddress.IPv4Network(n, strict=False) for n in (*divert._RESERVED, *bypass)]
    if any(n.prefixlen == 0 for n in networks):
        raise ValueError("unrestricted forwarding exception")
    direct = ", ".join(str(n) for n in ipaddress.collapse_addresses(networks))
    wan = ", ".join(f'"{dev}"' for dev in uplinks)
    wan_match = f"meta nfproto ipv4 iifname {{ {wan} }}" if wan else ""
    # Run after IPv4 mangle/TPROXY (-150) and before DNAT (-100). Checking DNS
    # only in INPUT misses vendor NAT redirects to alternate dnsmasq ports.
    return f"""add table {_TABLE}
delete table {_TABLE}
table {_TABLE} {{
    set direct4 {{ type ipv4_addr; flags interval; elements = {{ {direct} }}; }}
    chain {_version(uplinks, bypass)} {{ }}
    chain dns {{
        type filter hook prerouting priority -149; policy accept;
        iifname "lo" return
        {wan_match + " return" if wan_match else ""}
        meta nfproto ipv4 meta mark != {divert.TPROXY_MARK} udp dport 53 drop
        meta nfproto ipv4 meta mark != {divert.TPROXY_MARK} tcp dport 53 drop
    }}
    chain local_dns6 {{
        type filter hook input priority -10; policy accept;
        iifname "lo" return
        meta nfproto ipv4 return
        ct direction original meta l4proto udp ct original proto-dst 53 reject with icmpx type port-unreachable
        ct direction original meta l4proto tcp ct original proto-dst 53 reject with tcp reset
        udp dport 53 reject with icmpx type port-unreachable
        tcp dport 53 reject with tcp reset
    }}
    chain forward {{
        type filter hook forward priority -10; policy drop;
        {wan_match + " accept" if wan_match else ""}
        ip daddr @direct4 accept
        ip6 daddr fc00::/7 accept
    }}
}}
"""


async def ensure(uplinks: Sequence[str], bypass: Sequence[str]) -> bool:
    # The generation chain is created in the same netlink transaction as the
    # rules. Probe only that tiny chain even when the bypass list is very large.
    if await _nft("list", "chain", "inet", "kitewrt_guard", _version(uplinks, bypass)):
        return True
    try:
        batch = _rules(uplinks, bypass)
    except ValueError as exc:
        logger.error("invalid nftables guard policy: %s", exc)
        return False
    return await _nft("-f", "/proc/self/fd/0", batch=batch)


async def hold() -> bool:
    """Arm protection before the first capture; retain an existing live policy."""
    if await _nft("list", "chain", "inet", "kitewrt_guard", "forward"):
        return True
    return await ensure((), ())


async def release() -> bool:
    # 'add' is idempotent on existing tables. The combined transaction also
    # succeeds on repeated Off without confusing an unreadable ruleset with Off.
    return await _nft("-f", "/proc/self/fd/0", batch=f"add table {_TABLE}\ndelete table {_TABLE}\n")


if __name__ == "__main__":
    sys.exit(0 if asyncio.run(hold()) else 1)
