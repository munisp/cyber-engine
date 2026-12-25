PYTHON ?= python3
.PHONY: test exercise contracts verify

test:
	$(PYTHON) -m unittest discover -v
	node legacy/test_report.mjs legacy/examples/clinic.html

exercise:
	$(PYTHON) -m scripts.exercise

contracts:
	$(PYTHON) -m scripts.contracts
	$(PYTHON) -m scripts.inventory

verify: test exercise
