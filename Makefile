IMAGE := yubi-auditor:1.0.0
PWD_DIR := $(CURDIR)

.PHONY: build run test bench

build:
	docker build -t $(IMAGE) .

run: build
	mkdir -p output
	docker run --rm --network none -v "$(PWD_DIR)/output:/app/output" $(IMAGE) \
		-m auditor.cli audit --input data/sample/calls.jsonl --policy config/policy.yaml --output output/results.jsonl --db output/audit.db --report output/report.html --workers 2

test: build
	docker run --rm --network none $(IMAGE) -m pytest -v

bench: build
	mkdir -p output
	docker run --rm --network none -v "$(PWD_DIR)/output:/app/output" $(IMAGE) \
		scripts/benchmark.py --count 100000 --seed 42 --policy config/policy.yaml
