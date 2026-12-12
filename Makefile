.PHONY: install test lint scenarios
install:
	python -m pip install -e ".[dev]"
test:
	pytest
lint:
	ruff check .
scenarios:
	continuity list-scenarios
	continuity run-all --output-dir artifacts
