"""sw2artex tests: selection logic, TOML generation, goal construction."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
import sw2artex  # noqa: E402


def host(ip, prio, services, simulator=False, status="new"):
    return {
        "ip": ip, "hostnames": [], "org": "Example Oy", "asn": "AS64500",
        "country": "FI", "city": "Oulu", "owner": None, "first_seen": "2026-12-01",
        "last_seen": "2026-12-01", "priority": prio, "summary": {},
        "services": [
            {"port": 502, "transport": "tcp", "protocol": "Modbus", "confidence": "high",
             "unauthenticated": True, "protocol_notes": "", "product": "BMX", "version": "v2",
             "device": {"vendor": None, "model": None, "order_number": None,
                        "firmware": None, "identity": None, "simulator": simulator},
             "priority": prio, "reasons": "KEV", "status": status, "shodan_seen": None,
             "first_seen": "2026-12-01",
             "cves": [{"cve": "CVE-2021-22779", "match": "shodan", "cvss": 9.8,
                       "epss": 0.61, "kev": {"date_added": "2024-01-15",
                                             "ransomware": False, "name": ""},
                       "exploit_count": 1, "poc_count": 3},
                      {"cve": "CVE-9999-0000", "match": "product_only", "cvss": 7.0,
                       "epss": None, "kev": None, "exploit_count": 0, "poc_count": 0}]}
            for _ in range(1)
        ],
        "threats": [], "attack_patterns": [],
    }


MAP = {"meta": {"run_id": 7, "scope": "country:FI", "generated": "2026-12-06 12:00 UTC",
                "version": "0.3.1"},
       "hosts": [host("192.0.2.10", "P1", 1),
                 host("192.0.2.11", "P1", 1, status="unchanged"),
                 host("198.51.100.5", "P2", 1, simulator=True),
                 host("198.51.100.6", "P3", 1),
                 host("203.0.113.9", "P3", 1)]}


@pytest.fixture
def map_file(tmp_path):
    p = tmp_path / "map.json"
    p.write_text(json.dumps(MAP), encoding="utf-8")
    return p


# ---------------------------------------------------------------- selection

def test_select_p1_only():
    hosts = sw2artex.select_hosts(MAP, "P1", None, False, None, None)
    assert [h["ip"] for h in hosts] == ["192.0.2.10", "192.0.2.11"]


def test_select_p2_includes_p1():
    hosts = sw2artex.select_hosts(MAP, "P2", None, True, None, None)
    assert {h["ip"] for h in hosts} == {"192.0.2.10", "192.0.2.11", "198.51.100.5"}


def test_simulator_host_skipped_unless_asked():
    assert "198.51.100.5" not in [h["ip"] for h in sw2artex.select_hosts(MAP, "P3", None, False, None, None)]
    assert "198.51.100.5" in [h["ip"] for h in sw2artex.select_hosts(MAP, "P3", None, True, None, None)]


def test_status_filter():
    hosts = sw2artex.select_hosts(MAP, "P1", {"new"}, False, None, None)
    assert [h["ip"] for h in hosts] == ["192.0.2.10"]
    # a host whose every service is filtered out disappears
    hosts = sw2artex.select_hosts(MAP, "P1", {"changed"}, False, None, None)
    assert hosts == []


def test_ips_filter_and_max_hosts():
    hosts = sw2artex.select_hosts(MAP, "P3", None, True, {"198.51.100.6"}, None)
    assert [h["ip"] for h in hosts] == ["198.51.100.6"]
    hosts = sw2artex.select_hosts(MAP, "P3", None, True, None, 2)
    assert len(hosts) == 2


# ---------------------------------------------------------------- generation

def test_goal_carries_evidence():
    hosts = sw2artex.select_hosts(MAP, "P1", None, False, None, None)
    goal = sw2artex.build_goal(MAP["meta"], hosts)
    assert "scadawatch run 7" in goal and "country:FI" in goal
    assert "192.0.2.10 (P1)" in goal
    assert "Modbus/502/tcp unauthenticated" in goal
    assert "CVE-2021-22779" in goal and "CVSS 9.8" in goal and "EPSS 0.61" in goal
    assert "CISA KEV" in goal and "1 public exploit" in goal
    assert "possible: version unknown" in goal          # product_only marked, not counted
    assert "do not run exploit code" in goal


def test_toml_escapes_and_parses(tmp_path):
    goal = 'line1\nquote " backslash \\ end'
    text = sw2artex.render_toml("test\nname", "engagement", goal, ["192.0.2.10"], [],
                                "anthropic", "", "", "", None)
    import tomllib
    data = tomllib.loads(text)
    assert data["engagement"]["goal"] == goal
    assert data["engagement"]["name"] == "test\nname"
    assert data["scope"]["include"] == ["192.0.2.10"]
    assert data["scope"]["exclude"] == []
    assert data["engagement"]["mode"] == "engagement"
    assert data["llm"]["provider"] == "anthropic"


def test_main_writes_workspace(map_file, tmp_path):
    out = tmp_path / "eng"
    rc = sw2artex.main([str(map_file), "-o", str(out), "--min-priority", "P1"])
    assert rc == 0
    cfg = out / "artex-lite.toml"
    assert cfg.is_file() and (out / "briefing.md").is_file() and (out / "targets.json").is_file()
    import tomllib
    data = tomllib.load(cfg.open("rb"))
    assert data["engagement"]["name"] == "scadawatch-run00007"
    assert data["scope"]["include"] == ["192.0.2.10", "192.0.2.11"]
    targets = json.loads((out / "targets.json").read_text())
    assert len(targets["targets"]) == 2
    assert targets["targets"][0]["cves"][0]["cve"] == "CVE-2021-22779"
    assert "artex-lite-hornet run" in (out / "briefing.md").read_text()


def test_main_refuses_overwrite(map_file, tmp_path):
    out = tmp_path / "eng"
    assert sw2artex.main([str(map_file), "-o", str(out)]) == 0
    assert sw2artex.main([str(map_file), "-o", str(out)]) == 1
    assert sw2artex.main([str(map_file), "-o", str(out), "--force"]) == 0


def test_main_dry_run_writes_nothing(map_file, tmp_path, capsys):
    out = tmp_path / "eng"
    rc = sw2artex.main([str(map_file), "-o", str(out), "--dry-run", "--min-priority", "P2"])
    assert rc == 0 and not out.exists()
    assert "192.0.2.10" in capsys.readouterr().out


def test_main_bad_inputs(map_file, tmp_path):
    assert sw2artex.main([str(tmp_path / "nope.json")]) == 2
    assert sw2artex.main([str(map_file), "-o", str(tmp_path / "e"), "--status", "bogus"]) == 2
    assert sw2artex.main([str(map_file), "-o", str(tmp_path / "e"), "--ips", "10.0.0.1"]) == 1


# ---------------------------------------------------------------- integration

REAL_MAP = Path(__file__).resolve().parent.parent / "fixtures" / "out" / "sw" / "data" / "out" / "map" / "run00001" / "map.json"


@pytest.mark.skipif(not REAL_MAP.is_file(), reason="run `make fixture` first")
def test_real_scadawatch_fixture(tmp_path):
    out = tmp_path / "eng"
    rc = sw2artex.main([str(REAL_MAP), "-o", str(out), "--min-priority", "P1"])
    assert rc == 0
    import tomllib
    data = tomllib.load((out / "artex-lite.toml").open("rb"))
    assert data["scope"]["include"] == ["192.0.2.10", "192.0.2.11"]
    goal = data["engagement"]["goal"]
    assert "CVE-2021-22779" in goal and "Siemens S7" in goal


# ---------------------------------------------------------------- hardening

def _mini_map(hosts, meta=None):
    return {"meta": meta or {"run_id": 3, "scope": "test", "generated": "x",
                             "version": "0.3.1"}, "hosts": hosts}


def test_empty_map_is_an_error(tmp_path):
    p = tmp_path / "map.json"
    p.write_text(json.dumps(_mini_map([])), encoding="utf-8")
    assert sw2artex.main([str(p), "-o", str(tmp_path / "e")]) == 1


def test_missing_meta_falls_back(tmp_path):
    p = tmp_path / "map.json"
    p.write_text(json.dumps({"hosts": [host("192.0.2.30", "P1", 1)]}), encoding="utf-8")
    assert sw2artex.main([str(p), "-o", str(tmp_path / "e")]) == 0
    import tomllib
    data = tomllib.load((tmp_path / "e" / "artex-lite.toml").open("rb"))
    assert data["engagement"]["name"] == "scadawatch-runNA"
    assert "run ?" in data["engagement"]["goal"]


def test_exclude_and_llm_fields_render(map_file, tmp_path):
    out = tmp_path / "eng"
    rc = sw2artex.main([str(map_file), "-o", str(out), "--min-priority", "P1",
                        "--exclude", "203.0.113.0/24", "--exclude", "10.0.0.0/8",
                        "--provider", "openai", "--model", "gpt-test",
                        "--base-url", "http://localhost:11434",
                        "--api-key-env", "MY_KEY"])
    assert rc == 0
    import tomllib
    data = tomllib.load((out / "artex-lite.toml").open("rb"))
    assert data["scope"]["exclude"] == ["203.0.113.0/24", "10.0.0.0/8"]
    assert data["llm"] == {"provider": "openai", "model": "gpt-test",
                           "base_url": "http://localhost:11434", "api_key_env": "MY_KEY"}


def test_unicode_and_control_chars_survive(tmp_path):
    m = _mini_map([host("192.0.2.40", "P1", 1)])
    m["hosts"][0]["services"][0]["product"] = "Särkilaitteet \u00e5 \u2013 ok"
    m["hosts"][0]["services"][0]["reasons"] = "tab\there \u00e5 unicode \" quote"
    p = tmp_path / "map.json"
    p.write_text(json.dumps(m, ensure_ascii=False), encoding="utf-8")
    out = tmp_path / "eng"
    assert sw2artex.main([str(p), "-o", str(out)]) == 0
    import tomllib
    data = tomllib.load((out / "artex-lite.toml").open("rb"))
    goal = data["engagement"]["goal"]
    assert "Särkilaitteet å – ok" in goal
    assert 'tab\there å unicode " quote' in goal


def test_cves_dedupe_across_services(tmp_path):
    h = host("192.0.2.50", "P1", 1)
    svc2 = json.loads(json.dumps(h["services"][0]))
    h["services"].append(svc2)  # same CVE on two services
    p = tmp_path / "map.json"
    p.write_text(json.dumps(_mini_map([h])), encoding="utf-8")
    out = tmp_path / "eng"
    assert sw2artex.main([str(p), "-o", str(out)]) == 0
    goal = sw2artex.build_goal({"run_id": 3}, [h])
    assert goal.count("CVE-2021-22779 - CVSS") == 1


def test_intent_turns_scale_with_max_hosts(tmp_path):
    m = _mini_map([host(f"192.0.2.{i}", "P1", 1) for i in range(60, 70)])
    p = tmp_path / "map.json"
    p.write_text(json.dumps(m), encoding="utf-8")
    out = tmp_path / "eng"
    assert sw2artex.main([str(p), "-o", str(out), "--max-hosts", "10"]) == 0
    import tomllib
    data = tomllib.load((out / "artex-lite.toml").open("rb"))
    assert data["budget"]["intent_turns"] == 80
    assert len(data["scope"]["include"]) == 10


def test_accepts_run_directory(map_file, tmp_path):
    rundir = tmp_path / "run00007"
    rundir.mkdir()
    (rundir / "map.json").write_text(map_file.read_text(), encoding="utf-8")
    assert sw2artex.main([str(rundir), "-o", str(tmp_path / "e"), "--min-priority", "P1"]) == 0
    assert (tmp_path / "e" / "artex-lite.toml").is_file()
