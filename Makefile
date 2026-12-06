# scadawatch-artex integration: build, fixture, bridge, end-to-end gates.
ROOT := $(CURDIR)
GO := $(if $(wildcard $(HOME)/.local/go/bin/go),$(HOME)/.local/go/bin/go,$(shell command -v go 2>/dev/null))
UV := $(if $(wildcard $(HOME)/.hermes/bin/uv),$(HOME)/.hermes/bin/uv,$(shell command -v uv 2>/dev/null))
PY := .venv/bin/python
BIN := bin/artex-lite-hornet
FIXMAP := fixtures/out/sw/data/out/map/run00001/map.json
E2EOUT := fixtures/out/e2e

.PHONY: help venv test artex fixture e2e clean

help:
	@echo "make venv     - create .venv with scadawatch installed (uv)"
	@echo "make test     - bridge unit tests"
	@echo "make artex    - build $(BIN) (needs Go >= 1.26.3)"
	@echo "make fixture  - generate offline scadawatch map.json fixture"
	@echo "make e2e      - bridge the fixture and verify all gates with the real binary"
	@echo "make clean    - remove build and fixture output"

$(PY):
	$(UV) venv .venv
	$(UV) pip install --python .venv/bin/python -e "./scadawatch" pytest

venv: $(PY)

test: $(PY)
	$(PY) -m pytest -q bridge/test_sw2artex.py

$(BIN): $(wildcard artex-lite-hornet/cmd/artex-lite-hornet/*.go) $(wildcard artex-lite-hornet/internal/*/*.go) artex-lite-hornet/go.mod
	cd artex-lite-hornet && env PATH="$$(dirname $(GO)):$$PATH" CGO_ENABLED=0 $(GO) build -o "$(ROOT)/$(BIN)" ./cmd/artex-lite-hornet

artex: $(BIN)

$(FIXMAP): $(PY) fixtures/make_scadawatch_fixture.py
	$(PY) fixtures/make_scadawatch_fixture.py

fixture: $(FIXMAP)

e2e: artex $(FIXMAP)
	@mkdir -p $(E2EOUT)
	$(PY) bridge/sw2artex.py $(FIXMAP) -o $(E2EOUT)/eng-p1 --min-priority P1
	@echo "-- gate 1: engagement mode allows the P1 targets"
	$(BIN) scope check -config $(E2EOUT)/eng-p1/artex-lite.toml 192.0.2.10 192.0.2.11
	@echo "-- gate 2: lab mode refuses public scadawatch addresses"
	$(PY) bridge/sw2artex.py $(FIXMAP) -o $(E2EOUT)/eng-lab --min-priority P1 --mode lab > /dev/null
	@if $(BIN) scope check -config $(E2EOUT)/eng-lab/artex-lite.toml 192.0.2.10 2>/dev/null; then \
		echo "FAIL: lab mode accepted a public address"; exit 1; fi
	@echo "    refused as expected"
	@echo "-- gate 3: an undeclared IP is denied in engagement mode"
	@if $(BIN) scope check -config $(E2EOUT)/eng-p1/artex-lite.toml 198.51.100.5 2>/dev/null; then \
		echo "FAIL: undeclared IP allowed"; exit 1; fi
	@echo "    denied as expected"
	@echo "-- gate 4: generated TOML loads in artex's own config parser (done above)"
	@echo "-- gate 5: an excluded target is denied even though it is included"
	$(PY) bridge/sw2artex.py $(FIXMAP) -o $(E2EOUT)/eng-excl --min-priority P1 --exclude 192.0.2.11 > /dev/null
	@if $(BIN) scope check -config $(E2EOUT)/eng-excl/artex-lite.toml 192.0.2.11 2>/dev/null; then \
		echo "FAIL: exclude did not win over include"; exit 1; fi
	$(BIN) scope check -config $(E2EOUT)/eng-excl/artex-lite.toml 192.0.2.10
	@echo "E2E: all gates passed"

clean:
	rm -rf bin fixtures/out .venv
