"""Run the Goose test programs and compare their output with tests/expected/*.out.

    python tools/run_tests.py unit          # hash, codec and protocol programs
    python tools/run_tests.py sim           # the client against a scripted backend on Aukio's simulation backend
    python tools/run_tests.py security      # a hostile server, and handles that are misused
    python tools/run_tests.py integration   # real PostgreSQL in a disposable container (docker or podman) on Linux
    python tools/run_tests.py fuzz          # the message decoder fuzzer
    python tools/run_tests.py check         # type-check every program

Programs run on both Goose backends: in process (`goose run --debug`, TinyCC) and as native executables
(`goose build --debug`, the system C compiler). Set PG_NATIVE=0 to skip the native backend on a machine without a C
compiler.
"""

import os
import shutil
import subprocess
import sys
import tempfile

from common import ARTIFACTS, EXE, ROOT, goose_binary, goose_env

EXPECTED = ROOT / "tests" / "expected"
NATIVE = os.environ.get("PG_NATIVE", "1") != "0"
TIMEOUT = 300

# (program, arguments, expected output file)
UNIT = [
    ("tests/unit/crypto.goose", [], "unit_crypto.out"),
    ("tests/unit/protocol.goose", [], "unit_protocol.out"),
    ("tests/unit/frames.goose", [], "unit_frames.out"),
]
FUZZ = [
    ("tests/fuzz/decoder.goose", [], "fuzz_decoder.out"),
]
SIM = [
    ("tests/sim/main.goose", [], "sim_client.out"),
]
HOSTILE = [
    ("tests/sim/hostile.goose", [], "sim_hostile.out"),
]
# (program, text the abort must print)
ABORTS = [
    ("tests/security/stale_connection.goose", "a closed or empty connection was used"),
    ("tests/security/cell_outside_result.goose", "a row or column outside the result was used"),
    ("tests/security/foreign_release.goose", "does not belong to a pool"),
]
INTEGRATION = [
    ("tests/integration/main.goose", [], "integration.out"),
    ("examples/leaderboard/main.goose", [], "integration_example.out"),
]
# The official PostgreSQL image, pinned by digest (17.12, Debian trixie).
POSTGRES_IMAGE = "docker.io/library/postgres:17.12@sha256:97fb53376be3e4fb1a8a61421daa69dcc3bf2fa39bda3259f5245f9a455af1a9"
# Every program that `goose check` type-checks.
CHECKED = [program for program, _, _ in UNIT + FUZZ + SIM + HOSTILE + INTEGRATION] + [program for program, _ in ABORTS] + ["bench/main.goose"]


def execute(command, **kwargs):
    return subprocess.run([str(part) for part in command], cwd=ROOT, env=goose_env(), capture_output=True, text=True,
                          timeout=TIMEOUT, **kwargs)


def check_output(label, done, want):
    if done.returncode != 0:
        raise AssertionError(f"{label} exited {done.returncode}\n{done.stdout}{done.stderr}")
    if done.stdout != want:
        raise AssertionError(f"{label} printed unexpected output\n--- expected\n{want}--- actual\n{done.stdout}{done.stderr}")


def ensure_artifacts():
    ARTIFACTS.mkdir(exist_ok=True)
    return str(ARTIFACTS)


def run_programs(programs):
    goose = goose_binary()
    stage = tempfile.mkdtemp(prefix="pg-test-", dir=ensure_artifacts())
    try:
        for program, arguments, expected in programs:
            want = (EXPECTED / expected).read_text(encoding="utf-8")
            check_output(f"{program} (run)", execute([goose, "run", "--debug", program, "--", *arguments]), want)
            if NATIVE:
                binary = os.path.join(stage, program.replace("/", "_") + EXE)
                built = execute([goose, "build", "--debug", program, "-o", binary])
                if built.returncode != 0:
                    raise AssertionError(f"{program} did not build\n{built.stdout}{built.stderr}")
                check_output(f"{program} (native)", execute([binary, *arguments]), want)
            print(f"ok {program}")
    finally:
        shutil.rmtree(stage, ignore_errors=True)


def unit():
    run_programs(UNIT)


def fuzz():
    run_programs(FUZZ)


def sim():
    run_programs(SIM)


def security():
    run_programs(HOSTILE)
    goose = goose_binary()
    for program, text in ABORTS:
        done = execute([goose, "run", "--debug", program])
        if done.returncode == 0 or text not in done.stdout + done.stderr:
            raise AssertionError(f"{program} should abort with {text!r}\n{done.stdout}{done.stderr}")
        print(f"ok {program} aborts")


def integration():
    """Starts a disposable PostgreSQL from the pinned official image, runs the program against it and removes it.
    PGHOST and PGPORT in the environment name an already running server instead (with the roles of
    tests/integration/postgres/setup.sh)."""
    import time
    if os.environ.get("PGHOST") and os.environ.get("PGPORT"):
        run_programs(INTEGRATION)
        return
    engine = shutil.which("docker") or shutil.which("podman")
    if not engine:
        raise SystemExit("integration tests need docker or podman, or PGHOST and PGPORT of a prepared server")
    init = ROOT / "tests" / "integration" / "postgres"
    name = f"aukio-postgres-test-{os.getpid()}"
    started = subprocess.run([engine, "run", "-d", "--rm", "--name", name, "-e", "POSTGRES_PASSWORD=postgres-secret",
                              "-p", "127.0.0.1::5432", "-v", f"{init}:/docker-entrypoint-initdb.d:ro,z", POSTGRES_IMAGE],
                             capture_output=True, text=True)
    if started.returncode != 0:
        raise AssertionError(f"could not start PostgreSQL\n{started.stdout}{started.stderr}")
    try:
        # The image starts a temporary server for initialisation first; wait for the final one, which is the second
        # "ready to accept connections" in the log.
        deadline = time.time() + 120
        while True:
            logs = subprocess.run([engine, "logs", name], capture_output=True, text=True)
            if (logs.stdout + logs.stderr).count("ready to accept connections") >= 2:
                break
            if time.time() > deadline:
                raise AssertionError(f"PostgreSQL did not start\n{logs.stdout}{logs.stderr}")
            time.sleep(0.5)
        mapped = subprocess.run([engine, "port", name, "5432/tcp"], capture_output=True, text=True).stdout.split()[-1]
        os.environ["PGHOST"] = "127.0.0.1"
        os.environ["PGPORT"] = mapped.rsplit(":", 1)[1]
        import socket
        while True:
            try:
                with socket.create_connection(("127.0.0.1", int(os.environ["PGPORT"])), timeout=2) as probe:
                    probe.sendall(bytes([0, 0, 0, 8, 4, 210, 22, 47]))  # SSLRequest: answered with one byte
                    if probe.recv(1):
                        break
            except OSError:
                pass
            if time.time() > deadline:
                raise AssertionError("PostgreSQL does not answer on its published port")
            time.sleep(0.3)
        run_programs(INTEGRATION)
    finally:
        subprocess.run([engine, "rm", "-f", name], capture_output=True)


def check():
    """`goose check` every program (draft 36: the package entry is not checked, the programs that import it are)."""
    goose = goose_binary()
    for program in CHECKED:
        done = execute([goose, "check", program])
        if done.returncode != 0:
            raise AssertionError(f"{program} does not type-check\n{done.stdout}{done.stderr}")
    print(f"ok {len(CHECKED)} programs type-check")


def main(argv):
    groups = {"unit": [unit], "fuzz": [fuzz], "sim": [sim], "security": [security], "integration": [integration], "check": [check]}
    if len(argv) != 2 or argv[1] not in groups:
        raise SystemExit(__doc__)
    for step in groups[argv[1]]:
        step()


if __name__ == "__main__":
    main(sys.argv)
