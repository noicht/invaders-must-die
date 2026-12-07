PY := .venv/bin/python
IMD := .venv/bin/imd
CONFIG ?= imd.toml

.PHONY: install test lint run

install:
	python3 -m venv .venv
	$(PY) -m pip install -e '.[dev,passive]'

test:
	$(PY) -m pytest

lint:
	.venv/bin/ruff check
	.venv/bin/ruff format --check

run:
	$(IMD) --config $(CONFIG) run
