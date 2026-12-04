"""PyBuilder build descriptor for the Reports service (Sprint II).

Author: Serena Stephan

Run from the reports_service directory:
    pyb                  -> clean, stage sources, run pytest suite, build sdist + wheel
    pyb run_unit_tests   -> stage sources and run only the pytest suite

The service code lives in reports_service/ and imports the shared common/
package from the repository root, so it does not follow PyBuilder's default
src/main/python layout. Instead of moving Sprint I files, the
stage_sources action copies exactly the files that make up the deployable
service (reports_service/*.py, reports_service/sprint2/*.py, common/*.py and
serena_shared/*.py) into target/stage, and that
staging folder is used as PyBuilder's source directory.
"""
import os
import shutil
import subprocess
import sys

from pybuilder.core import Author, after, init, task, use_plugin

use_plugin("python.core")
use_plugin("python.install_dependencies")
use_plugin("python.distutils")

name = "reports_service"
version = "2.0.0"
summary = "Reports micro-service of the Security Incident Detection and Response system"
description = ("Flask REST API (port 5009) that produces security reports and "
               "time-window analytics from the shared security database.")
authors = [Author("Serena Stephan", "")]
license = "Academic use - AUB Software Tools Lab"
url = "https://github.com/zenabbbb/ZenabBassam-SerenaStephan-YasminaMansour-435L"
default_task = ["clean", "publish"]

SERVICE_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(SERVICE_DIR)
# package path inside the wheel -> source folder (only *.py files are staged)
STAGED_PACKAGES = {"reports_service": SERVICE_DIR,
                   "reports_service/sprint2": os.path.join(SERVICE_DIR, "sprint2"),
                   "common": os.path.join(REPO_ROOT, "common"),
                   "serena_shared": os.path.join(REPO_ROOT, "serena_shared")}


@init
def initialize(project):
    project.depends_on_requirements("requirements.txt")
    project.build_depends_on("pytest")
    project.set_property("dir_source_main_python", "$dir_target/stage")
    project.set_property("distutils_readme_description", False)
    project.set_property("distutils_classifiers", [
        "Programming Language :: Python :: 3",
        "Framework :: Flask",
        "Topic :: Security"])


@after("prepare")
def stage_sources(project, logger):
    """Copy the service, its sprint2 subpackage, common and serena_shared into target/stage."""
    stage = project.expand_path("$dir_source_main_python")
    shutil.rmtree(stage, ignore_errors=True)
    for package, source in STAGED_PACKAGES.items():
        dest = os.path.join(stage, package)
        os.makedirs(dest)
        modules = sorted(f for f in os.listdir(source) if f.endswith(".py") and f != "build.py")
        for module in modules:
            shutil.copy2(os.path.join(source, module), dest)
        init_file = os.path.join(dest, "__init__.py")
        if not os.path.exists(init_file):
            # reports_service/ is a namespace package in the repository;
            # a regular package is needed for setuptools packaging.
            open(init_file, "w").close()
        logger.info("Staged package %-24s %s", package.replace("/", "."), ", ".join(modules))


@task("run_unit_tests", description="Runs the pytest suite against the staged sources.")
def run_pytest(project, logger):
    stage = project.expand_path("$dir_source_main_python")
    report = project.expand_path("$dir_reports", "pytest-junit.xml")
    # The staged copy (not the repository folders) is imported by the tests:
    # PYTHONPATH points at target/stage first and the ini pythonpath (..) is
    # cleared. The repository root follows it only so that the test fixtures
    # can create the other services' tables with their own Sprint I init_db()
    # (incidents_service, vulnerabilities_service, audit_service,
    # threats_service); those modules are not part of the Reports package.
    command = [sys.executable, "-m", "pytest", "-o", "pythonpath=",
               "-p", "no:cacheprovider", f"--junitxml={report}", "tests"]
    env = dict(os.environ, PYTHONPATH=os.pathsep.join([stage, REPO_ROOT]))
    logger.info("Running: pytest against staged sources in %s", stage)
    result = subprocess.run(command, cwd=SERVICE_DIR, env=env)
    if result.returncode != 0:
        raise Exception(f"pytest failed with exit code {result.returncode}")
    logger.info("pytest passed - JUnit report written to %s", report)
