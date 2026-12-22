"""Rebuild the website in docs/, which GitHub Pages serves from main.

    python3 docs-src/build.py

Edit the pages in docs-src/, not in docs/. The API reference and tables come from the source code, so rebuild after
changing public code too.
"""

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"


def run(script, *arguments):
    subprocess.run([sys.executable, "-B", script, *map(str, arguments)], cwd=ROOT, check=True)


with tempfile.TemporaryDirectory() as temporary:
    site, output = Path(temporary) / "site", Path(temporary) / "docs"
    shutil.copytree(ROOT / "docs-src", site)
    (site / "pages").mkdir(exist_ok=True)
    run(site / "build-docs.py", ROOT)
    run(site / "build-pages.py", site / "pages", output, "--retain", DOCS)
    # Only replace docs/ once every step has succeeded.
    shutil.rmtree(DOCS)
    shutil.copytree(output, DOCS)
