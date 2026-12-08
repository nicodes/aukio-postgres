"""Build every program as a native executable, in release and debug, and verify what it prints.

The platform files must exist (`mise run setup`). Executables land in .artifacts/build/<mode>/.
"""

import shutil
import sys

from common import ARTIFACTS, EXE, ROOT, goose_binary, run
from run_tests import FUZZ, HOSTILE, INTEGRATION, SIM, UNIT

OUTPUT = ARTIFACTS / "build"


def main():
    goose = goose_binary()
    shutil.rmtree(OUTPUT, ignore_errors=True)
    programs = UNIT + FUZZ + SIM + HOSTILE
    for mode, flags in (("release", []), ("debug", ["--debug"])):
        (OUTPUT / mode).mkdir(parents=True)
        for program, arguments, expected in programs:
            binary = OUTPUT / mode / (program.replace("/", "-").removesuffix(".goose") + EXE)
            run([goose, "build", *flags, program, "-o", binary])
            done = run([binary, *arguments], capture_output=True, text=True, timeout=300)
            want = (ROOT / "tests" / "expected" / expected).read_text(encoding="utf-8")
            if done.stdout != want:
                raise SystemExit(f"{mode} {program} printed unexpected output:\n{done.stdout}")
        # The integration programs need a server: built here, run by `mise run test:integration`.
        for program, _, _ in INTEGRATION:
            binary = OUTPUT / mode / (program.replace("/", "-").removesuffix(".goose") + EXE)
            run([goose, "build", *flags, program, "-o", binary])
    print(f"Built and verified {len(programs)} programs and built {len(INTEGRATION)} integration programs in release and debug in {OUTPUT}")


if __name__ == "__main__":
    sys.exit(main())
