"""Cross-platform helpers used by the Makefile and PyBuilder.

Author: Yasmina Mansour
"""
import compileall
import os
import secrets
import shutil
import sys
import zipfile

SERVICE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(SERVICE)


def build():
    """Byte-compile the service and its shared code to catch syntax errors."""
    folders = [os.path.join(SERVICE, "sprint2"), os.path.join(ROOT, "common")]
    folders += [os.path.join(SERVICE, f) for f in ("tests", "profiling")]
    for name in ("app.py", "models.py", "database.py"):
        if not compileall.compile_file(os.path.join(SERVICE, name), quiet=1,
                                       force=True):
            sys.exit("Build failed")
    if not all(compileall.compile_dir(f, quiet=1, force=True) for f in folders):
        sys.exit("Build failed")
    print("Build OK: vulnerabilities_service and common compile")


def package():
    """Zip the runtime source into vulnerabilities_service/dist."""
    os.makedirs(os.path.join(SERVICE, "dist"), exist_ok=True)
    target = os.path.join(SERVICE, "dist", "vulnerabilities_service-2.0.0.zip")
    names = []
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
        for folder in ("vulnerabilities_service", "common"):
            for path, dirs, files in os.walk(os.path.join(ROOT, folder)):
                dirs[:] = [d for d in dirs if d not in
                           ("__pycache__", "tests", "profiling", "reports", ".pybuilder",
                            "dist", "target")]
                for name in sorted(files):
                    if name.endswith(".py") or name == "requirements.txt":
                        full = os.path.join(path, name)
                        names.append(os.path.relpath(full, ROOT))
                        archive.write(full, names[-1])
    print("\n".join(names))
    print(f"Package created: {os.path.relpath(target, ROOT)} "
          f"({len(names)} files, {os.path.getsize(target)} bytes)")


def clean():
    """Remove caches and generated build output."""
    for path, dirs, files in os.walk(SERVICE):
        for name in list(dirs):
            if name in ("__pycache__", ".pybuilder", "dist", "target", "htmlcov"):
                shutil.rmtree(os.path.join(path, name), ignore_errors=True)
                dirs.remove(name)
        for name in files:
            if name == ".coverage":
                os.remove(os.path.join(path, name))
    print("Clean done")


def env():
    """Create .env with fresh random secrets if it does not exist."""
    target = os.path.join(SERVICE, ".env")
    if os.path.exists(target):
        print(".env already exists, left unchanged")
        return
    with open(os.path.join(SERVICE, ".env.example"), encoding="utf-8") as src:
        text = src.read()
    for name in ("JWT_SECRET", "SERVICE_KEY"):
        text = text.replace(f"{name}=\n", f"{name}={secrets.token_hex(32)}\n")
    with open(target, "w", encoding="utf-8") as out:
        out.write(text)
    print(".env created with random secrets (values not shown)")


if __name__ == "__main__":
    {"build": build, "package": package, "clean": clean,
     "env": env}[sys.argv[1]]()
