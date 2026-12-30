"""Check the installed command independently of the source checkout."""
import os
from pathlib import Path
import subprocess
import sysconfig


def test_installed_launcher_imports_backend_outside_checkout(tmp_path):
    scripts = Path(sysconfig.get_path("scripts"))
    launcher = scripts / ("veyltrace.exe" if os.name == "nt" else "veyltrace")
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env["PYTHONNOUSERSITE"] = "1"
    result = subprocess.run(
        [str(launcher), "--port", "8001", "--temporary", "--help"],
        cwd=tmp_path, env=env, capture_output=True, text=True, timeout=15,
    )
    assert result.returncode == 0, result.stderr
    assert "Run Veyltrace locally" in result.stdout
    assert "--port" in result.stdout and "--temporary" in result.stdout
    assert not (tmp_path / "var").exists()
