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

.PHONY: services full
services:
	@test -n "$(SVC)" || (echo "Set SVC as described in ops/services.md"; exit 1)
	PATH="$(SVC)/bin:$(SVC)/debs/usr/lib/postgresql/17/bin:$(SVC)/debs/usr/bin:$$PATH" \
	LD_LIBRARY_PATH="$(SVC)/debs/usr/lib/x86_64-linux-gnu" $(PYTHON) -m scripts.services

# Serialize the large disposable stacks even under make -j.
.NOTPARALLEL: full
full: verify services cluster detection providers resilience custody

.PHONY: cluster
cluster:
	@test -n "$(SVC)"
	PATH="$(SVC)/bin:$$PATH" $(PYTHON) -m scripts.cluster

DETECTION_PYTHON ?= $(PYTHON)
.PHONY: detection
detection:
	$(DETECTION_PYTHON) -m scripts.validate_mitre

.PHONY: stream frameworks
stream:
	$(PYTHON) -m scripts.stream

frameworks:
	@test -n "$(REFERENCE_DIR)"
	$(PYTHON) -m scripts.validate_frameworks "$(REFERENCE_DIR)"

.PHONY: release-review production-check
release-review:
	$(PYTHON) -m scripts.regression_inventory
	$(PYTHON) -m scripts.preflight

production-check:
	$(PYTHON) -m scripts.regression_inventory
	$(PYTHON) -m scripts.preflight --require-production

.PHONY: providers
providers:
	@test -n "$(SVC)" && test -n "$(PROVIDERS)"
	PATH="$(SVC)/bin:$(SVC)/debs/usr/bin:$$PATH" \
	LD_LIBRARY_PATH="$(SVC)/debs/usr/lib/x86_64-linux-gnu" $(PYTHON) -m scripts.providers

.PHONY: resilience
resilience:
	@test -n "$(SVC)"
	PATH="$(SVC)/bin:$(SVC)/debs/usr/lib/postgresql/17/bin:$(SVC)/debs/usr/bin:$$PATH" \
	LD_LIBRARY_PATH="$(SVC)/debs/usr/lib/x86_64-linux-gnu" $(PYTHON) -m scripts.resilience

.PHONY: desk desk-demo
desk:
	@test -n "$(SVC)"
	$(PYTHON) -m scripts.desk_lab

desk-demo:
	@test -n "$(SVC)"
	$(PYTHON) -m scripts.desk_lab --interactive

.PHONY: custody
custody:
	$(PYTHON) -m scripts.custody_drill

.PHONY: financial
financial:
	$(PYTHON) -m scripts.financial_recovery
