.PHONY: install test lint typecheck frontend-build eval benchmark docker-test run

ifeq ($(OS),Windows_NT)
DEFAULT_PYTHON := $(if $(wildcard .venv/Scripts/python.exe),.venv/Scripts/python.exe,python)
else
DEFAULT_PYTHON := $(if $(wildcard .venv/bin/python),.venv/bin/python,python3)
endif
PYTHON ?= $(DEFAULT_PYTHON)

install:
	$(PYTHON) -m pip install -r requirements.lock
	$(PYTHON) -m pip install --no-deps -e .
	cd frontend && npm install

test:
	$(PYTHON) -m pytest -v

lint:
	$(PYTHON) -m ruff check src tests simulation

typecheck:
	$(PYTHON) -m mypy src simulation

frontend-build:
	cd frontend && npm run typecheck && npm run build

eval:
	$(PYTHON) -m simulation.eval_metrics --calls 200 --seed 42

benchmark:
	$(PYTHON) -m simulation.load_benchmark --seconds 2.0 --burst 400 --partitions 4

docker-test:
	docker build -f Dockerfile.backend -t voiceguard-backend:dev .
	docker run --rm voiceguard-backend:dev pytest -v

run:
	$(PYTHON) -m pytest -v
	$(PYTHON) -m simulation.run_demo_eval
