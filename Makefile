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
	ruff check sentinel evals research training tests scripts

test:
	$(PYTHON) -m pytest -v

eval:
	$(PYTHON) -m evals.dataset_builder
	$(PYTHON) -m evals.run_ablations
	$(PYTHON) -m evals.redteam_jailbreak
	$(PYTHON) -m evals.inspect_suite

stress:
	$(PYTHON) -m evals.real_data_loader
	$(PYTHON) -m evals.brutal_fuzzer
	$(PYTHON) -m evals.chaos_load
	$(PYTHON) -m evals.infinite_property_evals

web:
	cd web && npm run build

verify:
	$(PYTHON) scripts/verify.py

clean:
	rm -rf .pytest_cache data/audit.db* data/taint.db*
