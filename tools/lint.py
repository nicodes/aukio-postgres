"""Repository checks that Goose's own formatter and checker do not cover.

1. The product is pure Goose: no tracked file is C, C++, Objective-C or another compiled source.
2. The only tracked Markdown file is the root README.md.
3. The README, when present, carries the digest of the reviewed source it was generated from, and the site in docs/
   ships the repository's own example byte for byte.
"""

from pathlib import Path
import hashlib
import re
import subprocess
import sys

from common import ROOT

FOREIGN_SOURCE = {".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".m", ".mm", ".rs", ".zig", ".s", ".asm"}
README_HEADER = re.compile(
    r"\A<!-- Generated from private documentation source\. Do not edit directly\. Source SHA256: ([0-9a-f]{64}) -->\n\n"
)


def tracked_files():
    done = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True)
    return [Path(line) for line in done.stdout.splitlines() if line and (ROOT / line).exists()]


def check_tree():
    problems = []
    for path in tracked_files():
        if path.suffix.lower() in FOREIGN_SOURCE:
            problems.append(f"{path}: the product is pure Goose, with no {path.suffix} source")
        if path.suffix.lower() in {".md", ".markdown"} and path != Path("README.md"):
            problems.append(f"{path}: the root README.md is the only tracked Markdown file")
    return problems


def check_docs():
    problems = []
    docs = ROOT / "docs"
    if docs.exists():
        for name in ("main", "tasks"):
            published = docs / "assets" / f"leaderboard-{name}.goose"
            example = ROOT / "examples" / "leaderboard" / f"{name}.goose"
            if not published.is_file() or published.read_bytes() != example.read_bytes():
                problems.append(f"docs/assets/{published.name} differs from {example.relative_to(ROOT)}: refresh the site")
        for name in (".nojekyll", "index.html"):
            if not (docs / name).is_file():
                problems.append(f"docs/{name} is missing")
    readme_path = ROOT / "README.md"
    if readme_path.exists():
        readme = readme_path.read_bytes()
        header = README_HEADER.match(readme.decode("utf-8"))
        if not header:
            problems.append("README.md lacks the generated-source header")
        elif hashlib.sha256(readme[header.end():]).hexdigest() != header.group(1):
            problems.append("README.md does not match the source digest in its header")
    return problems


def main():
    problems = check_tree() + check_docs()
    for problem in problems:
        print(problem, file=sys.stderr)
    if problems:
        return 1
    print("Tree and documentation checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
