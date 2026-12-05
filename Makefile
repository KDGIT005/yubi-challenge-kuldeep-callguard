IMAGE := yubi-auditor:1.0.0
PWD_DIR := $(CURDIR)

ifeq ($(OS),Windows_NT)
DOCKER_USER :=
MK_OUT = -mkdir output
else
DOCKER_USER := --user $(shell id -u):$(shell id -g)
MK_OUT = mkdir -p output
endif

.PHONY: build run test bench

build:
	docker build -t $(IMAGE) .

run: build
	$(MK_OUT)
	docker run --rm --network none $(DOCKER_USER) -v "$(PWD_DIR)/output:/app/output" $(IMAGE) \
		-m auditor.cli audit --input data/sample/calls.jsonl --policy config/policy.yaml --output output/results.jsonl --db output/audit.db --report output/report.html --workers 2

test: build
	docker run --rm --network none $(DOCKER_USER) $(IMAGE) -m pytest -v

bench: build
	$(MK_OUT)
	docker run --rm --network none $(DOCKER_USER) -v "$(PWD_DIR)/output:/app/output" $(IMAGE) \
		scripts/benchmark.py --count 100000 --seed 42 --policy config/policy.yaml --work-dir output/bench
