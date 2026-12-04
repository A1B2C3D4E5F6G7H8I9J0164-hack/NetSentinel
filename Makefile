COMPOSE ?= $(shell docker compose version >/dev/null 2>&1 && echo "docker compose" || echo "docker-compose")

.PHONY: dev up down test train benchmark native-capture

dev:
	./setup.sh
	@echo "Starting NetSentinel ($(COMPOSE))..."
	$(COMPOSE) up --build

up:
	$(COMPOSE) up -d --build

down:
	$(COMPOSE) down

test:
	PYTHONPATH=engine engine/.venv/bin/pytest engine/tests -v

train:
	PYTHONPATH=engine engine/.venv/bin/python -c "from netsentinel.detection import train_and_evaluate_models; print(train_and_evaluate_models('engine/ml_artifacts'))"

benchmark:
	PYTHONPATH=engine engine/.venv/bin/python -m netsentinel.mitigation.xdp.benchmark

native-capture:
	@echo "Running NetSentinel in native macOS/Linux capture mode (requires sudo for libpcap/pfctl)..."
	sudo PYTHONPATH=engine engine/.venv/bin/uvicorn netsentinel.api.main:app --host 0.0.0.0 --port 8000
