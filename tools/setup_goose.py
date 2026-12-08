"""Build the pinned Goose compiler.

Coroutines exist only on Goose `main`, so aukio-postgres builds the commit in goose.pin from source, unpatched: it
clones aardappel/goose read-only into .artifacts/goose-src, builds it with CMake and Ninja into
.artifacts/goose-build without the optional bundled packages (nothing here uses gfx or audio, so no SDL headers are
needed), and checks that `goose --version` names the pin. Mise puts .artifacts/goose-build on the PATH.
Nothing is ever pushed to or patched in the Goose repository.
"""

import shutil
import subprocess
import sys

from common import ARTIFACTS, EXE, pinned_commit, run

REPOSITORY = "https://github.com/aardappel/goose.git"
SOURCE = ARTIFACTS / "goose-src"
BUILD = ARTIFACTS / "goose-build"
GOOSE = BUILD / f"goose{EXE}"


def version_of(binary):
    try:
        done = subprocess.run([str(binary), "--version"], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return done.stdout.strip() if done.returncode == 0 else ""


def names_pin(version, commit):
    # `git describe --always` abbreviates the commit; accept any abbreviation of at least seven characters.
    return any(commit[:length] in version for length in range(40, 6, -1))


def fetch_source(commit):
    SOURCE.mkdir(parents=True, exist_ok=True)
    if not (SOURCE / ".git").exists():
        run(["git", "init", "--quiet", SOURCE])
        run(["git", "-C", SOURCE, "remote", "add", "origin", REPOSITORY])
    head = subprocess.run(["git", "-C", SOURCE, "rev-parse", "HEAD"], capture_output=True, text=True)
    if head.returncode == 0 and head.stdout.strip() == commit:
        return
    run(["git", "-C", SOURCE, "fetch", "--quiet", "--depth", "1", "origin", commit])
    run(["git", "-C", SOURCE, "checkout", "--quiet", "--force", "FETCH_HEAD"])


def build_goose(commit):
    fetch_source(commit)
    for tool in ("cmake", "ninja"):
        if shutil.which(tool) is None:
            raise SystemExit(f"{tool} is not on the PATH: run `mise run setup` through Mise")
    run(["cmake", "-S", SOURCE, "-B", BUILD, "-G", "Ninja", "-DCMAKE_BUILD_TYPE=Release"])
    run(["cmake", "--build", BUILD])


def main():
    commit = pinned_commit()
    if not names_pin(version_of(GOOSE), commit):
        build_goose(commit)
    version = version_of(GOOSE)
    if not names_pin(version, commit):
        raise SystemExit(f"goose --version reports {version!r}, which does not name the pin {commit}")
    print(f"{version} (pin {commit})")


if __name__ == "__main__":
    sys.exit(main())
