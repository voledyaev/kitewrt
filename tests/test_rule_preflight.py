import json
from pathlib import Path
from subprocess import CompletedProcess

import pytest
from kitewrt.rule_preflight import preflight_rules
from kitewrt.rules import RulesParseError
from kitewrt.state import Data


@pytest.mark.asyncio
async def test_rejected_candidate_keeps_state_and_cache(tmp_path, monkeypatch):
    snap = Data(rules=[{"domain": ["current.example"], "outbound": "proxy"}])
    original = snap.model_dump()
    parsed = {
        "rules": [{"rule_set": ["sample"], "outbound": "direct"}],
        "rule_set": [{"type": "remote", "tag": "sample", "url": "https://example.org/sample.srs"}],
    }
    cache = tmp_path / "cache"

    def check(cmd, *, input, **kwargs):
        config = json.loads(input)
        local = next(rs for rs in config["route"]["rule_set"] if rs["tag"] == "sample")
        assert cmd[-3:] == ["check", "-c", "stdin"]
        assert local["type"] == "local" and Path(local["path"]).is_file()
        assert cache not in Path(local["path"]).parents
        return CompletedProcess(cmd, 1, stderr=b"private-config-values")

    monkeypatch.setattr("kitewrt.rule_preflight.subprocess.run", check)
    with pytest.raises(RulesParseError, match="installed sing-box") as error:
        await preflight_rules(snap, parsed, cache, binary=__file__)
    assert "private-config-values" not in str(error.value)
    assert snap.model_dump() == original
    assert not cache.exists()
