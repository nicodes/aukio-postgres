"""Build a project's reviewed splash, Quickstart, and Docs for GitHub Pages."""

import argparse
from html import escape
from html.parser import HTMLParser
import json
from pathlib import Path
from shutil import copyfile
from string import Template
from urllib.parse import unquote, urlsplit


THEME = Path(__file__).resolve().parent / "theme"  # shared look, originally from Loon's site
THEME_FILES = (
    "site.css", "site.js", "copy-16.svg", "check-16.svg", "x-16.svg", "file-16.svg",
    "terminal-16.svg", "octicons-LICENSE.txt",
)
OUTLINE_SCROLL = """
@media (min-width: 801px) {
  .on-page nav {
    max-height: calc(100dvh - var(--masthead-height) - var(--masthead-border-width) - var(--docs-top-gap) - 1rem);
    overflow-y: auto;
    scrollbar-width: thin;
    padding: 4px 4px 4px 0;
  }
}
"""
SHELL = Template("""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="description" content="$description">
  <meta name="theme-color" content="#101419">
  <meta property="og:title" content="$title">
  <meta property="og:description" content="$description">
$social_image
  <title>$title</title>
  <link rel="canonical" href="$canonical">
$icon
  <link rel="stylesheet" href="@ROOT@assets/site.css">
  <script src="@ROOT@assets/site.js" defer></script>
$legacy
</head>
<body>
  <a class="skip" href="#main">Skip to content</a>
  <header class="masthead">
    <div class="wrap masthead-inner">
      <a class="brand" href="$root" aria-label="$name home">$mark$name</a>
      <nav class="navigation" aria-label="Main navigation">$navigation</nav>
    </div>
  </header>
  <main id="main">
$content
  </main>
</body>
</html>
""")


class Markup(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.ids = set()
        self.links = []
        self.headings = []
        self.heading = None
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        target = attributes.get("id")
        if target:
            if target in self.ids:
                raise ValueError(f"Duplicate ID {target!r}")
            self.ids.add(target)
        if tag in {"h2", "h3"} and target:
            self.heading = (tag, target, [])
        for attribute in ("href", "src"):
            if attributes.get(attribute):
                self.links.append(attributes[attribute])

    def handle_data(self, data):
        if self.heading:
            self.heading[2].append(data)

    def handle_endtag(self, tag):
        if self.heading and tag == self.heading[0]:
            level, target, parts = self.heading
            self.headings.append((level, target, "".join(parts).strip()))
            self.heading = None


def outline(body, grouped):
    groups = []
    for level, target, title in Markup(body).headings:
        if level == "h2":
            groups.append((target, title, []))
        elif grouped and groups:
            groups[-1][2].append((target, title))
    links = []
    for group, title, topics in groups:
        if grouped:
            if not topics:
                raise ValueError(f"Add a topic inside the {title} section")
            children = [
                f'<a href="#{escape(group if index == 0 else target)}">{escape(label)}</a>'
                for index, (target, label) in enumerate(topics)
            ]
            links.append(
                f'<details open><summary>{escape(title)}</summary>'
                f'<div class="on-page-subsections" role="group" aria-label="{escape(title)} topics">'
                + "\n".join(children) + "</div></details>"
            )
        else:
            links.append(f'<a href="#{escape(group)}">{escape(title)}</a>')
    return "\n      ".join(links)


def docs_layout(body, label, grouped):
    return f"""<div class="docs-layout wrap">
  <aside class="on-page">
    <nav aria-label="On this page">
      {outline(body, grouped=grouped)}
    </nav>
  </aside>
  <article class="article">
    <h1 class="visually-hidden">{label}</h1>
{body}
  </article>
</div>"""


def verify_links(output, pages, retained_home=None):
    for path, markup in pages.items():
        for reference in markup.links:
            url = urlsplit(reference)
            if url.scheme or url.netloc:
                continue
            if url.path.startswith("/") and path == retained_home:
                target = (output / unquote(url.path[1:])).resolve()
            elif url.path.startswith("/"):
                raise ValueError(f"Use a relative link in {path.name}: {reference}")
            else:
                target = (path.parent / unquote(url.path)).resolve() if url.path else path
            if target.is_dir():
                target = (target / "index.html").resolve()
            if not target.is_relative_to(output) or not target.is_file():
                raise ValueError(f"{path.name} links to missing output {reference!r}")
            if url.fragment and target in pages and unquote(url.fragment) not in pages[target].ids:
                raise ValueError(f"{path.name} links to missing anchor {reference!r}")


def build(source, output, retain):
    config = json.loads((source / "site.json").read_text(encoding="utf-8"))
    if config.get("draft"):
        raise ValueError(f"Cannot build a draft: {source}")
    output = output.resolve()
    assets = output / "assets"
    assets.mkdir(parents=True, exist_ok=True)
    (output / ".nojekyll").touch()
    for name in THEME_FILES:
        copyfile(THEME / name, assets / name)
    with (assets / "site.css").open("a", encoding="utf-8") as css:
        css.write(OUTLINE_SCROLL)
    for name, path in config.get("assets", {}).items():
        original = (source / path).resolve(strict=True)
        if not original.is_relative_to(source.parent) or Path(name).name != name:
            raise ValueError(f"Invalid public asset: {path}")
        copyfile(original, assets / name)
    retained = config.get("retain", [])
    if retained and retain is None:
        raise ValueError("--retain is required for this site")
    if retained:
        retain = retain.resolve()
    for name in retained:
        path = Path(name)
        if (path.parent not in (Path("."), Path("_astro")) or path.name in ("", "..")
                or str(path) != name or "\\" in name):
            raise ValueError(f"Invalid compatibility file: {name}")
        original = (retain / path).resolve()
        destination = output / path
        if not original.is_relative_to(retain) or not destination.resolve().is_relative_to(output):
            raise ValueError(f"Path escapes compatibility directory: {name}")
        if not original.is_file():
            raise ValueError(f"Missing compatibility file: {name}")
        destination.parent.mkdir(parents=True, exist_ok=True)
        copyfile(original, destination)

    # A site lists extra pages in site.json: {"slug", "label", "grouped", "nav"}. Unless retained, the home page is
    # built from home.html and each page from SLUG.html. Without a list the site has Quickstart and Docs.
    listed = config.get("pages") or [
        {"slug": "start", "label": "Quickstart"}, {"slug": "docs", "label": "Docs", "grouped": True},
    ]
    labels = {"": "Home", **{page["slug"]: page["label"] for page in listed}}
    grouped_pages = {page["slug"] for page in listed if page.get("grouped")}
    navigation = [page["slug"] for page in listed if page.get("nav", True)]
    if config.get("css"):
        with (assets / "site.css").open("a", encoding="utf-8") as css:
            css.write((source / config["css"]).read_text(encoding="utf-8"))
    name = escape(config["name"])
    url = config["url"].rstrip("/") + "/"
    icon = escape(config["icon"]) if config.get("icon") else ""
    favicon = f'  <link rel="icon" href="@ROOT@assets/{icon}">' if icon else ""
    mark = f'<img src="@ROOT@assets/{icon}" width="31" height="31" alt="">' if icon else (
        f'<span class="brand-icon" aria-hidden="true">{escape(config["name"][0])}</span>'
    )
    social = config.get("social_image")
    metadata = f'  <meta property="og:image" content="{escape(url + "assets/" + social)}">' if social else ""
    pages = {}
    retained_home = output / "index.html" if "index.html" in retained else None
    for slug, label in labels.items():
        if not slug and retained_home:
            pages[retained_home] = Markup(retained_home.read_text(encoding="utf-8"))
            continue
        root = "../" if slug else "./"
        links = []
        for route in navigation:
            current = ' aria-current="page"' if slug == route else ""
            links.append(f'<a href="{root}{route}/"{current}>{labels[route]}</a>')
        if config.get("repository"):
            links.append(f'<a href="{escape(config["repository"])}">GitHub</a>')
        body = (source / f"{slug or 'home'}.html").read_text(encoding="utf-8")
        legacy = ""
        if not slug and config.get("old_fragments"):
            redirects = json.dumps(config["old_fragments"]).replace("<", "\\u003c")
            legacy = f'  <script>const to = ({redirects})[location.hash]; if (to) location.replace(to);</script>'
        html = SHELL.substitute(
            name=name, root=root, mark=mark, icon=favicon, social_image=metadata,
            description=escape(config["description"]), title=f"{label} · {name}" if slug else name,
            canonical=escape(url + (slug + "/" if slug else "")), legacy=legacy,
            navigation="".join(links), content=docs_layout(body, label, slug in grouped_pages) if slug else body,
        ).replace("@ROOT@", root)
        path = output / slug / "index.html"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(html, encoding="utf-8")
        pages[path] = Markup(html)
    verify_links(output, pages, retained_home)
    print(f"Built {config['name']} in {output}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--retain", type=Path, help="current Pages output containing compatibility files")
    args = parser.parse_args()
    build(args.source.resolve(strict=True), args.output, args.retain)
