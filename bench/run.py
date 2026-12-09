#!/usr/bin/env python3
"""Builds the benchmark program with generic code generation, starts a disposable PostgreSQL, runs bench/compare.py
against a Rust reference and writes a results file that records the build flags.

    python3 bench/run.py --ref PATH-TO-REFERENCE-BINARY [--build generic|native] [--client-cpu 10] [--server-cpus 12-15]
                         [--reps 7] [--out bench-results.json] [mode[:arg] ...]

Fairness: `--build generic` (the default) compiles Goose's C for the baseline x86-64 target (`-mcpu=baseline` when the C
compiler is Zig, else `-march=x86-64`), and the reference must be built with the default Rust target and empty RUSTFLAGS
(`RUSTFLAGS= cargo build --release`). `--build native` leaves the compiler's defaults (Zig's is the host CPU) and writes
`<out>-native.json`. The flags are in the results file under "build". Needs goose on PATH, Python 3, podman or docker.
"""
import argparse, json, os, shutil, stat, subprocess, sys, tempfile, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IMAGE = "docker.io/library/postgres:17.12@sha256:97fb53376be3e4fb1a8a61421daa69dcc3bf2fa39bda3259f5245f9a455af1a9"
MODES = ["connect", "connect_cold", "simple:3000", "exec:3000", "decode:200", "pool", "poolwait", "encode", "memory", "memory_freed"]


def generic_flags(cc):
    """The flags that pin the C to the baseline x86-64 target for this compiler, [] on other architectures."""
    import platform
    if platform.machine().lower() not in ("x86_64", "amd64"):
        return []
    text = ""
    try:
        text = Path(cc).read_text(errors="ignore")[:4000]
    except (OSError, UnicodeDecodeError):
        pass
    if "zig" in text or "zig" in Path(cc).resolve().name:
        return ["-mcpu=baseline"]
    return ["-march=x86-64"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ref", required=True, help="the reference benchmark binary (built with empty RUSTFLAGS)")
    ap.add_argument("--build", choices=["generic", "native"], default="generic")
    ap.add_argument("--client-cpu", default="10")
    ap.add_argument("--server-cpus", default="12-15")
    ap.add_argument("--reps", default="7")
    ap.add_argument("--out", default="bench-results.json")
    ap.add_argument("--extra", action="append", default=[], metavar="NAME=BINARY", help="another benchmark binary to run interleaved (an older release)")
    ap.add_argument("modes", nargs="*")
    a = ap.parse_args()
    if os.environ.get("RUSTFLAGS"):
        sys.exit("RUSTFLAGS is set; the reference must be built with it empty")
    work = Path(tempfile.mkdtemp(prefix="aukio-postgres-bench-"))
    cc = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
    flags = generic_flags(cc) if a.build == "generic" else []
    env = dict(os.environ)
    if flags:
        bindir = work / "bin"
        bindir.mkdir()
        wrapper = bindir / "cc"
        wrapper.write_text(f'#!/bin/sh\nexec {cc} {" ".join(flags)} "$@"\n')
        wrapper.chmod(wrapper.stat().st_mode | stat.S_IXUSR)
        env["PATH"] = f"{bindir}:{env['PATH']}"
    # The runtime object is cached per C compiler, so a build with other flags needs its own Goose home.
    home = work / "goose-home"
    if os.environ.get("GOOSE_HOME") and Path(os.environ["GOOSE_HOME"]).exists():
        shutil.copytree(os.environ["GOOSE_HOME"], home, symlinks=True, ignore=shutil.ignore_patterns("build"))
    env["GOOSE_HOME"] = str(home)
    exe = work / "bench-client"
    subprocess.run(["goose", "build", str(ROOT / "bench" / "main.goose"), "-o", str(exe)], check=True, env=env, cwd=ROOT)
    engine = shutil.which("podman") or shutil.which("docker")
    # The image trusts connections from 127.0.0.1, which would skip the SCRAM exchange the connect rows measure, so the
    # server reads its own rules: every login over TCP asks for a SCRAM password.
    hba = work / "pg_hba.conf"
    hba.write_text("local all all trust\nhost all all 127.0.0.1/32 scram-sha-256\nhost all all ::1/128 scram-sha-256\n")
    hba.chmod(0o644)
    work.chmod(0o755)
    name = f"aukio-postgres-bench-{os.getpid()}"
    subprocess.run([engine, "run", "-d", "--rm", "--name", name, "-e", "POSTGRES_PASSWORD=postgres-secret",
                    "--network", "host", "-v", f"{ROOT / 'tests' / 'integration' / 'postgres'}:/docker-entrypoint-initdb.d:ro,z",
                    "-v", f"{work}:/bench:ro,z", IMAGE, "-c", "hba_file=/bench/pg_hba.conf",
                    "-c", "port=55460", "-c", "listen_addresses=127.0.0.1", "-c", "fsync=off", "-c", "max_connections=300"],
                   check=True, capture_output=True)
    try:
        deadline = time.time() + 120
        while (lambda r: r.stdout + r.stderr)(subprocess.run([engine, "logs", name], capture_output=True, text=True)).count("ready to accept connections") < 2:
            if time.time() > deadline:
                sys.exit("PostgreSQL did not start")
            time.sleep(0.5)
        # Rootless engines cannot always set a cpuset, so pin the server processes (their children inherit it).
        for pid in subprocess.run([engine, "top", name, "pid"], capture_output=True, text=True).stdout.split()[1:]:
            subprocess.run(["taskset", "-a", "-pc", a.server_cpus, pid], capture_output=True)
        out = Path(a.out)
        if a.build == "native":
            out = out.with_name(out.stem + "-native" + out.suffix)
        raw = work / "raw.json"
        cenv = dict(os.environ, PGHOST="127.0.0.1", PGPORT="55460", BENCH_CPU=a.client_cpu, REPS=a.reps, BENCH_JSON=str(raw))
        modes = a.modes or MODES
        subprocess.run([sys.executable, str(ROOT / "bench" / "compare.py"), f"aukio_postgres={exe}", f"tokio_postgres={a.ref}"] + a.extra + ["--"] + modes, check=True, env=cenv)
        data = json.loads(raw.read_text())
        describe = subprocess.run(["git", "describe", "--tags", "--always"], capture_output=True, text=True, cwd=ROOT).stdout.strip()
        data["build"] = {"build": a.build, "goose_c_compiler": cc, "goose_c_flags": flags or "compiler defaults",
                         "reference": {"RUSTFLAGS": "", "profile": "release", "target": "default"},
                         "client_cpu": a.client_cpu, "server_cpus": a.server_cpus, "postgres_image": IMAGE,
                         "revision": describe, "date": time.strftime("%Y-%m-%d")}
        out.write_text(json.dumps(data, indent=1))
        print(f"wrote {out}")
    finally:
        subprocess.run([engine, "rm", "-f", name], capture_output=True)
        shutil.rmtree(work, ignore_errors=True)


main()
