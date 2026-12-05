"""Parse the rule specifications emitted by iptables -S."""

import shlex


def parse_chain_rules(dump: str, chain: str) -> list[list[str]]:
    rules = []
    for line in dump.splitlines():
        try:
            parts = shlex.split(line)
        except ValueError:
            continue
        if parts[:2] == ["-A", chain]:
            rules.append(parts[2:])
    return rules
