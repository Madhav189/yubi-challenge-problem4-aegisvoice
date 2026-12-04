PYTHON ?= $(shell command -v python3 >/dev/null 2>&1 && echo python3 || echo python)

.PHONY: install run test bench clean

install:
	@$(PYTHON) -c "import pydantic, numpy, rich, pytest, hypothesis" 2>/dev/null || $(PYTHON) -m pip install --no-cache-dir .

run: install
	$(PYTHON) -m src.benchmark

test: install
	$(PYTHON) -m pytest -v

bench: install
	$(PYTHON) scripts/run_benchmarks.py

clean:
	rm -rf .pytest_cache .hypothesis __pycache__ src/__pycache__ tests/__pycache__ *.egg-info
