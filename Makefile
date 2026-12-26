PYTHON ?= python3
all:
	$(PYTHON) reproduce.py
quick:
	$(PYTHON) reproduce.py --quick
test:
	$(PYTHON) tests/test_correctness.py
	$(PYTHON) tests/test_pipeline.py
.PHONY: all quick test
