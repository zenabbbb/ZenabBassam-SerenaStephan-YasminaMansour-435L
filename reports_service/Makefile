# Makefile - Reports service (Sprint II)
# Author: Serena Stephan
#
# Run every target from the reports_service directory, e.g.  make test
# Recipes only call python / pyb / docker, so they work with GNU make on
# Windows (cmd.exe or sh) and on Linux/macOS.

PYTHON  ?= python
SERVICE := reports_service
PORT    ?= 5009
COMPOSE := docker compose --project-directory ../deploy_serena -f ../deploy_serena/docker-compose.yml

.PHONY: help install test coverage build package run profile-before profile-after \
        docker-build docker-up docker-down clean all

help:            ## List the available targets
	@$(PYTHON) -c "print('Targets: install | test | coverage | build | package | run | profile-before | profile-after | docker-build | docker-up | docker-down | clean | all')"

install:         ## Install runtime + build/test/profiling dependencies
	$(PYTHON) -m pip install -r requirements-dev.txt

test:            ## Run the pytest suite against an isolated temporary database
	$(PYTHON) -m pytest

coverage:        ## Run the tests with coverage (terminal report + htmlcov/)
	$(PYTHON) -m pytest -q --disable-warnings --cov=reports_service --cov=serena_shared --cov-report=term-missing --cov-report=html:htmlcov

build:           ## Full PyBuilder build: clean, stage sources, run tests, build sdist + wheel
	pyb

package:         ## Re-package the staged sources without re-running the tests
	pyb package -x run_unit_tests

run:             ## Start the Sprint II entry point locally (needs JWT_SECRET and SERVICE_KEY)
	cd .. && $(PYTHON) -m $(SERVICE).serve

profile-before:  ## cProfile + line_profiler + memory_profiler on the Sprint I code paths
	$(PYTHON) profiling/profile_cpu.py before
	$(PYTHON) profiling/profile_lines.py before summary
	$(PYTHON) profiling/profile_lines.py before activity
	$(PYTHON) profiling/profile_memory.py before

profile-after:   ## Same workload and tools with the Sprint II optimisations installed
	$(PYTHON) profiling/profile_cpu.py after
	$(PYTHON) profiling/profile_lines.py after summary
	$(PYTHON) profiling/profile_lines.py after activity
	$(PYTHON) profiling/profile_memory.py after
	$(PYTHON) profiling/compare.py

docker-build:    ## Build the service image
	$(COMPOSE) build reports

docker-up:       ## Start the reports service with Docker Compose
	$(COMPOSE) up -d reports

docker-down:     ## Stop and remove the reports container (other services and the data volume are kept)
	$(COMPOSE) rm --stop --force reports

clean:           ## Remove every generated artefact (target/, caches, coverage output)
	pyb clean
	$(PYTHON) -c "import shutil,glob,os; [shutil.rmtree(p, ignore_errors=True) for p in glob.glob('**/__pycache__', recursive=True) + ['.pytest_cache', 'htmlcov']]; os.path.exists('.coverage') and os.remove('.coverage')"

all: clean install test build   ## Everything, in order
