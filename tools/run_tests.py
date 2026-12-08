"""Run the Goose test programs and compare their output with tests/expected/*.out.

    python tools/run_tests.py unit          # hash, codec and protocol programs
    python tools/run_tests.py sim           # the client against a scripted backend on Aukio's simulation backend
    python tools/run_tests.py security      # a hostile server, and handles that are misused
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
# Every program that `goose check` type-checks.
CHECKED = [program for program, _, _ in UNIT + FUZZ + SIM + HOSTILE] + [program for program, _ in ABORTS]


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


def check():
    """`goose check` every program (draft 36: the package entry is not checked, the programs that import it are)."""
    goose = goose_binary()
    for program in CHECKED:
        done = execute([goose, "check", program])
        if done.returncode != 0:
            raise AssertionError(f"{program} does not type-check\n{done.stdout}{done.stderr}")
    print(f"ok {len(CHECKED)} programs type-check")


def main(argv):
    groups = {"unit": [unit], "fuzz": [fuzz], "sim": [sim], "security": [security], "check": [check]}
    if len(argv) != 2 or argv[1] not in groups:
        raise SystemExit(__doc__)
    for step in groups[argv[1]]:
        step()


if __name__ == "__main__":
    main(sys.argv)
