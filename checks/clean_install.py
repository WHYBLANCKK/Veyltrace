"""Verify a newly installed Veyltrace from outside the checkout on the current OS."""
import argparse
import os
import platform
import subprocess
import sys
import tempfile
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--dashboard", action="store_true", help="Also run the Node/jsdom integration suite")
    args.add_argument("--expect", choices=("Windows", "Linux", "Darwin"))
    opts = args.parse_args()
    system = platform.system()
    if opts.expect and system != opts.expect:
        args.error(f"Requested {opts.expect} but this host runs {system}")
    if sys.version_info < (3, 12):
        args.error("Python 3.12+ required")
    info = f"{system} {platform.machine()}, Python {platform.python_version()}"
    print("Verifying", info, flush=True)
    with tempfile.TemporaryDirectory(prefix="veyltrace check ") as temp:
        folder = Path(temp)
        env = folder / "env"
        venv.EnvBuilder(with_pip=True).create(env)
        scripts = env / ("Scripts" if os.name == "nt" else "bin")
        python = scripts / ("python.exe" if os.name == "nt" else "python")
        launcher = scripts / ("veyltrace.exe" if os.name == "nt" else "veyltrace")

        def run(*command, cwd=folder):
            subprocess.run(command, cwd=cwd, check=True, timeout=300)

        run(python, "-I", "-m", "pip", "install", "--no-cache-dir", "-q", ".[test]", cwd=ROOT)
        run(python, "-I", "-m", "pip", "check")
        run(launcher, "--help")
        run(python, "-I", "-m", "backend", "--help")
        run(python, "-I", "-m", "pytest", "-q", "--import-mode=importlib", ROOT / "tests")
        run(python, "-I", ROOT / "checks" / "offline.py")
        if opts.dashboard:
            run(python, "-I", ROOT / "checks" / "workspace.py")
    print("PASS: clean installation on", info)


if __name__ == "__main__":
    main()
