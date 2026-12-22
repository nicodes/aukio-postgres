"""Generate aukio-postgres's public page sources from templates, the repository's examples and its Goose source.

Run by docs-src/build.py.

Templates in `src/*.in.html` become `pages/*.html`, and the repository's examples are copied into `downloads/`, so the
pages and the repository cannot differ. Directives:
  {{file:NAME}}     a downloadable program from downloads/ as a copyable listing
  {{output:NAME:COMMAND}}  the recorded output tests/expected/NAME.out of the checkout, as a terminal figure
  {{style}}         the site-local styles from src/local.css
  {{api-index}}     a linked index of every public symbol
  {{api}}           the API reference, generated from the checkout's Goose sources

A declaration whose name starts with `detail_` is private. The description is the `//` comment directly above the
declaration; the build fails when a public declaration has none, and when a page names a `pg::` or `pg_` symbol that
does not exist.
"""

import re
import shutil
import sys
from html import escape
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCE_URL = "https://github.com/nicodes/aukio-postgres/blob/main/"

# (slug, title, files, lead). Each group becomes one section of the reference.
GROUPS = [
    ("connections", "Connections", ["src/client/slot.goose"],
     "Make a connection, configure it, and read what the last operation left behind. Ordinary functions and types in the <code>pg</code> namespace. A connection is a flat handle, <code>pg::Conn</code>, into a fixed array of slots."),
    ("coroutines", "Operations", ["src/client/conn.goose", "src/client/acquire.goose"],
     "Everything that waits on the network, as coroutines in the <code>pg</code> namespace. Each takes a handle and returns a <code>pg::Status</code>."),
    ("deprecated", "Deprecated coroutine names", ["src/client/deprecated.goose"],
     "The coroutine names from before Goose supported namespaced coroutines. Each one forwards to its <code>pg::*</code> coroutine and a call "
     "warns with the new name. They are removed in the next minor release."),
    ("pool", "Pool", ["src/client/pool.goose"],
     "A fixed number of connections shared between tasks. Take one with <code>pg::acquire</code> and give it back with <code>pg::release</code>."),
    ("encoding", "Messages and results", ["src/proto/wire.goose", "src/proto/params.goose", "src/proto/results.goose", "src/proto/errors.goose", "src/proto/rx.goose"],
     "The protocol layer, which never waits: framing, message builders, parameter encoding, result decoding and error fields. Use it to talk to a server over your own transport."),
    ("auth", "Authentication and hashes", ["src/proto/scram.goose", "src/crypto/sha256.goose", "src/crypto/md5.goose"],
     "SCRAM-SHA-256 as PostgreSQL uses it, and the SHA-256, HMAC, PBKDF2 and MD5 it and the md5 login need, written from the specifications."),
]

ITEM = re.compile(r"^(?:deprecated \"[^\"]*\" )?(coro fn|fn|root struct|struct|enum|let|var) ([A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)?)")
SKIP_PRIVATE = re.compile(r"^((pg::)?detail_|SLOT_|Slot$|SHA256_K$|MD5_K$|MD5_SHIFT$)")


def code_spans(text):
    return re.sub(r"`([^`]+)`", lambda m: f"<code>{escape(m.group(1))}</code>", escape(text, quote=False))


def namespace_of(text):
    match = re.search(r"^namespace ([A-Za-z_][A-Za-z0-9_]*);", text, re.MULTILINE)
    return match.group(1) if match else None


def top_level_items(text):
    """Yield (comment lines, line number, kind, name, block lines) for every top-level declaration."""
    lines = text.split("\n")
    comments = []
    index = 0
    while index < len(lines):
        line = lines[index]
        if line.startswith("//"):
            comments.append(line[2:].strip())
            index += 1
            continue
        match = ITEM.match(line)
        if not match:
            comments = []
            index += 1
            continue
        start, end, depth, seen = index, index, 0, False
        while end < len(lines):
            depth += lines[end].count("{") - lines[end].count("}")
            seen = seen or "{" in lines[end]
            if (seen and depth == 0) or (not seen and lines[end].rstrip().endswith(";")):
                break
            end += 1
        yield comments, start + 1, match.group(1), match.group(2), lines[start:end + 1]
        comments = []
        index = end + 1


def signature(kind, block):
    text = "\n".join(block)
    if kind in ("fn", "coro fn"):
        depth, seen = 0, False
        for position, char in enumerate(text):
            if char == "(":
                depth, seen = depth + 1, True
            elif char == ")":
                depth -= 1
            elif char == "{" and seen and depth == 0:
                return re.sub(r"\s+", " ", text[:position]).strip()
        raise ValueError("no function body in " + block[0])
    if kind in ("let", "var"):
        return re.sub(r"\s+", " ", text).strip()
    return text


def build_api(checkout):
    html, rows, names, used = [], [], set(), set()
    for slug, title, files, lead in GROUPS:
        section = [f'<section><h2 id="api-{slug}">{escape(title)}</h2>', f"<p>{lead}</p>"]
        for relative in files:
            text = (checkout / relative).read_text(encoding="utf-8")
            space = namespace_of(text)
            for comments, line, kind, name, block in top_level_items(text):
                if SKIP_PRIVATE.match(name):
                    continue
                if not comments:
                    raise ValueError(f"Describe {name} with a // comment above it ({relative}:{line})")
                qualified = f"{space}::{name}" if space else name
                names.add(qualified)
                identifier = "api-" + qualified.replace("::", "-").lower()
                if identifier in used:
                    identifier += "-" + kind.replace(" ", "-")
                label = qualified
                used.add(identifier)
                rows.append((slug, identifier, label, kind))
                section.append(
                    f'<div class="api-entry" id="{identifier}">'
                    f'<div class="api-head"><span class="api-kind">{escape(kind)}</span> <a href="#{identifier}">{escape(label)}</a>'
                    f'<a class="api-source" href="{SOURCE_URL}{relative}#L{line}">{relative}:{line}</a></div>'
                    f'<pre tabindex="0"><code>{escape(signature(kind, block))}</code></pre>'
                    f"<p>{code_spans(' '.join(comments))}</p></div>"
                )
        section.append("</section>")
        html.append("\n".join(section))
    return "\n".join(html), rows, names


def listing(name, body):
    return (
        f'<div class="listing"><div class="listing-bar"><strong><span class="file-icon" aria-hidden="true"></span>{escape(name)}</strong>'
        f'<button type="button" class="copy" data-copy aria-label="Copy {escape(name)}" hidden></button></div>'
        f'<pre tabindex="0"><code>{escape(body.rstrip())}</code></pre></div>'
    )


def figure(command, output):
    return (
        f'<figure class="output"><figcaption class="command-bar"><span class="terminal-prompt" aria-hidden="true">$</span>'
        f'<code>{escape(command)}</code><button type="button" class="copy" data-copy aria-label="Copy command" hidden></button></figcaption>'
        f"<pre>{escape(output.rstrip())}</pre></figure>"
    )


def check_names(template, names):
    """Fail when a page names a pg symbol that the source no longer has."""
    prose = re.sub(r"<pre.*?</pre>|\{\{[^}]*\}\}", "", template, flags=re.DOTALL)
    known = {n.split("::")[-1] for n in names}
    for match in re.finditer(r"pg::([A-Za-z_][A-Za-z0-9_]*)", prose):
        if match.group(1) not in known:
            raise ValueError(f"A page names {match.group(0)}, which is not in the source")
    for match in re.finditer(r"(pg_[a-z][a-z0-9_]*)", prose):
        if match.group(1) not in known:
            raise ValueError(f"A page names {match.group(1)}, which is not in the source")


def copy_downloads(checkout):
    target = HERE / "downloads"
    shutil.rmtree(target, ignore_errors=True)
    target.mkdir()
    for name in ("main", "tasks"):
        shutil.copyfile(checkout / "examples" / "leaderboard" / f"{name}.goose", target / f"leaderboard-{name}.goose")


def expand(template, checkout, api):
    api_html, rows, names = api
    check_names(template, names)
    template = re.sub(r"\{\{file:([A-Za-z_.-]+)\}\}",
                      lambda m: listing(m.group(1), (HERE / "downloads" / m.group(1)).read_text(encoding="utf-8")), template)
    template = re.sub(r"\{\{output:([a-z_]+):([^}]+)\}\}",
                      lambda m: figure(m.group(2), (checkout / "tests" / "expected" / f"{m.group(1)}.out").read_text(encoding="utf-8")),
                      template)
    index = []
    for slug, title, *_ in GROUPS:
        links = ", ".join(f'<a href="#{i}"><code>{escape(label)}</code></a>' for group, i, label, _kind in rows if group == slug)
        index.append(f'<div><dt><a href="#api-{slug}">{escape(title)}</a></dt><dd>{links}</dd></div>')
    template = template.replace("{{api-index}}", '<dl class="api-map">' + "".join(index) + "</dl>")
    css = (HERE / "src" / "local.css").read_text(encoding="utf-8").strip()
    template = template.replace("{{style}}", f"<style>\n{css}\n</style>")
    return template.replace("{{api}}", api_html)


def main():
    checkout = Path(sys.argv[1]).resolve(strict=True)
    copy_downloads(checkout)
    api = build_api(checkout)
    for source in sorted((HERE / "src").glob("*.in.html")):
        target = HERE / "pages" / source.name.replace(".in.html", ".html")
        target.write_text(expand(source.read_text(encoding="utf-8"), checkout, api), encoding="utf-8")
        print(f"Wrote {target.name}")


if __name__ == "__main__":
    main()
