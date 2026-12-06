#!/usr/bin/env python3
"""Generate a genuine scadawatch map.json + report using scadawatch's own
offline test pipeline (fake Shodan, offline feeds, documentation-range IPs).

No network access. Output lands under fixtures/out/ (gitignored):
  fixtures/out/sw/data/out/map/run00001/map.json
  fixtures/out/sw/data/out/report/run00001_all.csv

Usage: .venv-scadawatch/bin/python fixtures/make_scadawatch_fixture.py
"""
from __future__ import annotations

import shutil
import sys
from importlib import resources
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SW = ROOT / "scadawatch"
sys.path.insert(0, str(SW / "tests"))
sys.path.insert(0, str(SW / "src"))

from helpers import FakeShodan, RUN1, write_feeds, full_run  # noqa: E402

from scadawatch.config import load_config  # noqa: E402
from scadawatch import report, vmap  # noqa: E402

work = ROOT / "fixtures" / "out" / "sw"
if work.exists():
    shutil.rmtree(work)
work.mkdir(parents=True)

for name in ("config.yaml", "rules.yaml"):
    with resources.as_file(resources.files("scadawatch") / "templates" / name) as src:
        shutil.copyfile(src, work / name)
c = load_config(work / "config.yaml")
c.queries = [{"name": "ics-tag", "query": "tag:ics"}, {"name": "modbus", "query": "port:502"}]
write_feeds(c.feeds_dir)

con, rid = full_run(c, FakeShodan(RUN1))
map_dir = vmap.write(c, con, rid)
report.write(con, rid, c.out_dir / "report", only_actionable=False)

print(f"run_id={rid}")
print(f"map={map_dir / 'map.json'}")
for h in vmap.build(c, con, rid):
    print(f"  {h['ip']}\t{h['priority']}\t"
          + ",".join(f"{s['protocol']}/{s['port']}" for s in h['services']))
