.PHONY: setup lint test eval stress web verify clean

PYTHON ?= .venv/Scripts/python.exe
ifeq ($(wildcard $(PYTHON)),)
PYTHON := .venv/bin/python
endif
ifeq ($(wildcard $(PYTHON)),)
PYTHON := python3
endif

setup:
	$(PYTHON) -m pip install -e ".[dev]"

lint:
	$(PYTHON) -m ruff check sentinel evals research training tests scripts

test:
	$(PYTHON) -m pytest -q

eval:
	$(PYTHON) -m evals.dataset_builder
	$(PYTHON) -m evals.run_ablations
	$(PYTHON) -m evals.redteam_jailbreak
	$(PYTHON) -m evals.redteam_frontier_protocols
	$(PYTHON) -m evals.control_setting_arena
	$(PYTHON) -m evals.latency_and_swarm_eval
	$(PYTHON) -m evals.inspect_suite

stress:
	$(PYTHON) -m evals.real_data_loader
	$(PYTHON) -m evals.brutal_fuzzer
	$(PYTHON) -m evals.chaos_load
	$(PYTHON) -m evals.infinite_property_evals

web:
	cd web && npm ci && npm run build

verify:
	$(PYTHON) scripts/verify.py

clean:
	$(PYTHON) -c "import pathlib, shutil; [shutil.rmtree(p, ignore_errors=True) for p in ['.pytest_cache']]; [p.unlink(missing_ok=True) for pat in ['data/audit.db*','data/taint.db*'] for p in pathlib.Path('.').glob(pat)]"
