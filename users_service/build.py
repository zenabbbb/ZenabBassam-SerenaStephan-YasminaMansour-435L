"""PyBuilder configuration for the Users and Identity Management service.

Author: Zenab Bassam

Run from users_service/:  pyb            (build, test, package)
                          pyb clean
"""
import subprocess
import sys

from pybuilder.core import Author, depends, init, task, use_plugin

use_plugin("python.core")
use_plugin("python.install_dependencies")

name = "users_service"
version = "2.0.0"
summary = "Users and Identity Management Service (Sprint II)"
authors = [Author("Zenab Bassam", "zab22@mail.aub.edu")]
default_task = ["package_service"]


@init
def set_properties(project):
    """Dependencies (same pins as requirements.txt) and layout."""
    for requirement, pin in (("Flask", "==3.1.3"), ("PyJWT", "==2.15.1"),
                             ("requests", "==2.34.2"),
                             ("Werkzeug", "==3.1.9")):
        project.depends_on(requirement, pin)
    for requirement, pin in (("pytest", "==9.2.0"),
                             ("pytest-cov", "==7.1.0")):
        project.build_depends_on(requirement, pin)
    project.set_property("dir_source_main_python", "sprint2")
    project.set_property("dir_source_unittest_python", "tests")


def run(logger, *command, cwd="."):
    """Run a command and fail the build if it fails."""
    logger.info("Running: %s", " ".join(command))
    subprocess.run([sys.executable, *command], cwd=cwd, check=True)


@task
def compile_service(logger):
    """Byte-compile the sources."""
    run(logger, "tools.py", "build")


@task
@depends("compile_service")
def test_service(logger):
    """Run the Pytest suite with coverage; fail under 85 percent."""
    run(logger, "-m", "pytest", "users_service/tests", "-q",
        "-p", "no:cacheprovider", "--cov=users_service", "--cov=common",
        "--cov-config=users_service/.coveragerc",
        "--cov-fail-under=85", cwd="..")


@task
@depends("test_service")
def package_service(logger):
    """Create the distributable zip once the tests pass."""
    run(logger, "tools.py", "package")
