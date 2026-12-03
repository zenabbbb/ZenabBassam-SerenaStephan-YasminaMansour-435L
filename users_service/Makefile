# Users service build automation. Run from users_service/ with the venv active.
# Author: Zenab Bassam
PY ?= python
ROOT = cd .. &&
COMPOSE = docker compose

.PHONY: help install env build test coverage package clean run run-audit profile docker-build docker-up docker-ps docker-logs docker-restart docker-down

help:
	@echo Targets: install env build test coverage package clean run run-audit profile docker-build docker-up docker-ps docker-logs docker-restart docker-down

install:
	$(PY) -m pip install -r requirements-dev.txt

env:
	$(PY) tools.py env

build:
	$(PY) tools.py build

test:
	$(ROOT) $(PY) -m pytest users_service/tests -v -p no:cacheprovider

coverage:
	$(ROOT) $(PY) -m pytest users_service/tests -q -p no:cacheprovider --cov=users_service --cov=common --cov-config=users_service/.coveragerc --cov-report=term-missing --cov-report=html:users_service/reports/htmlcov

package: build
	$(PY) tools.py package

clean:
	$(PY) tools.py clean

run:
	$(ROOT) $(PY) -m users_service.sprint2.app

run-audit:
	$(ROOT) $(PY) -m users_service.sprint2.audit_app

profile:
	$(ROOT) $(PY) -m users_service.profiling.workload timing before
	$(ROOT) $(PY) -m users_service.profiling.workload timing after
	$(ROOT) $(PY) -m users_service.profiling.workload cpu before
	$(ROOT) $(PY) -m users_service.profiling.workload cpu after
	$(ROOT) $(PY) -m users_service.profiling.workload line before
	$(ROOT) $(PY) -m users_service.profiling.workload line after
	$(ROOT) $(PY) -m users_service.profiling.workload memory before
	$(ROOT) $(PY) -m users_service.profiling.workload memory after

docker-build: env
	$(COMPOSE) build

docker-up: env
	$(COMPOSE) up -d

docker-ps:
	$(COMPOSE) ps

docker-logs:
	$(COMPOSE) logs --tail=50

docker-restart:
	$(COMPOSE) restart users

docker-down:
	$(COMPOSE) down
