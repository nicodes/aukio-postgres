#!/usr/bin/env python3
"""Interleaved benchmark runs: python3 bench/compare.py name=binary ... -- bench[:arg] ...  (REPS=7 by default).
Every binary runs pinned to BENCH_CPU (default 7); PGHOST/PGPORT name the server. Prints the median, min and max of each
metric, per benchmark. With BENCH_JSON=path, also writes every sample to that file (bench/run.py adds the build record)."""
import subprocess, sys, statistics, os, collections, json
args = sys.argv[1:]
i = args.index("--")
bins = dict(a.split("=", 1) for a in args[:i])
benches = args[i+1:]
reps = int(os.environ.get("REPS", "7"))
# res[bench][metric][name] = samples
res = collections.defaultdict(lambda: collections.defaultdict(lambda: collections.defaultdict(list)))
env = dict(os.environ, PGHOST=os.environ.get("PGHOST", "127.0.0.1"), PGPORT=os.environ.get("PGPORT", "55432"))
for r in range(reps):
    for b in benches:
        for name, cmd in bins.items():
            out = subprocess.run(["taskset", "-c", os.environ.get("BENCH_CPU", "7"), cmd] + b.split(":"), capture_output=True, text=True, env=env, timeout=300).stdout
            for line in out.splitlines():
                p = line.split()
                if len(p) >= 2:
                    try: res[b][p[0]][name].append(float(p[1]))
                    except ValueError: pass
for b, metrics in res.items():
    print(f"== {b}")
    for metric, d in metrics.items():
        row = [f"{n}: med {statistics.median(v):.4g} (min {min(v):.4g} max {max(v):.4g})" for n, v in d.items()]
        print(f"{metric:36s} " + " | ".join(row))
if os.environ.get("BENCH_JSON"):
    with open(os.environ["BENCH_JSON"], "w") as f:
        json.dump({"reps": reps, "benchmarks": {b: {m: {n: {"median": statistics.median(v), "min": min(v), "max": max(v), "samples": v}
                                                     for n, v in d.items()} for m, d in ms.items()} for b, ms in res.items()}}, f, indent=1)
