"""Helpers shared by the development scripts (never part of the Goose package)."""

from pathlib import Path
import os
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = ROOT / ".artifacts"
EXE = ".exe" if os.name == "nt" else ""

# Every directory holding a program that imports `platform.aukio`, relative to the repository root.
PLATFORM_PROGRAMS = (
    "bench", "tests/unit", "tests/fuzz", "tests/sim", "tests/security", "tests/integration", "examples/leaderboard",
)


def os_name():
    """The operating system as Aukio's backend modules spell it; Mise's `os()` uses the same words."""
    if sys.platform.startswith("linux"):
        return "linux"
    if sys.platform == "darwin":
        return "macos"
    if sys.platform in ("win32", "cygwin", "msys"):
        return "windows"
    raise SystemExit(f"unsupported operating system: {sys.platform}")


def pinned_commit():
    for line in (ROOT / "goose.pin").read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            if len(line) != 40 or any(c not in "0123456789abcdef" for c in line):
                raise SystemExit("goose.pin must hold a full 40-character lowercase commit hash")
            return line
    raise SystemExit("goose.pin holds no commit")


def goose_binary():
    """The compiler on the PATH, or the one tools/setup_goose.py built."""
    found = shutil.which("goose")
    if found:
        return found
    built = ARTIFACTS / "goose-build" / f"goose{EXE}"
    if built.exists():
        return str(built)
    raise SystemExit("goose is not available: run `mise run setup`")


def goose_env():
    env = dict(os.environ)
    env.setdefault("GOOSE_HOME", str(ARTIFACTS / "goose"))
    return env


def run(command, **kwargs):
    kwargs.setdefault("cwd", ROOT)
    kwargs.setdefault("env", goose_env())
    kwargs.setdefault("check", True)
    return subprocess.run([str(part) for part in command], **kwargs)
