"""Build cribprotocol.com into site/dist.

    python -I site/build.py

Copies the hand-written page, renders docs/SPEC.md to spec.html, and packs the test vectors
into a zip whose bytes depend only on the files, so its SHA-256 is the same on every build.
Needs the `markdown` package.
"""

import hashlib
import html
import io
import os
import re
import shutil
import sys
import zipfile

import markdown

SITE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(SITE)
DIST = os.path.join(SITE, "dist")
VERSION = "v0.1"
ZIP_NAME = f"crib-test-vectors-{VERSION}.zip"
ZIP_TIME = (2026, 12, 12, 0, 0, 0)  # fixed, so the zip does not change with the clock


def vectors_zip():
    buf = io.BytesIO()
    root = os.path.join(REPO, "testdata", "vectors")
    paths = []
    for dirpath, _, names in os.walk(root):
        for n in names:
            paths.append(os.path.join(dirpath, n))
    paths.append(os.path.join(REPO, "LICENSE"))
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for p in sorted(paths, key=lambda p: os.path.relpath(p, REPO).replace(os.sep, "/")):
            name = os.path.relpath(p, REPO).replace(os.sep, "/")
            info = zipfile.ZipInfo(name, ZIP_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            with open(p, "rb") as f:
                z.writestr(info, f.read())
    return buf.getvalue()


def md_page(index_html, source, page, title, description, note):
    """A page rendered from a Markdown file in the repo, in the index page's head, header and footer."""
    with open(os.path.join(REPO, *source.split("/")), encoding="utf-8") as f:
        body = markdown.markdown(f.read(), extensions=["fenced_code", "tables", "toc", "sane_lists"],
                                 output_format="html")
    head, _, rest = index_html.partition("<body>")
    head = head.replace("<title>Crib Protocol: signed notes on what was checked</title>", f"<title>{title}</title>")
    head = head.replace('"https://cribprotocol.com/"', f'"https://cribprotocol.com/{page}"')
    head = head.replace('<meta property="og:title" content="Crib Protocol">',
                        f'<meta property="og:title" content="{title}">')
    head = head.replace(
        head[head.index('<meta name="description"'):head.index(">", head.index('<meta name="description"')) + 1],
        f'<meta name="description" content="{description}">')
    header = rest[:rest.index("<main")]
    for part in ("how", "compare", "limits"):
        header = header.replace(f'href="#{part}"', f'href="./#{part}"')
    footer = rest[rest.index('<footer class="site">'):]
    note = (f'<p class="note">{note}Source: '
            f'<a href="https://github.com/RunTimeAdmin/cribprotocol/blob/main/{source}">{source}</a>.</p>')
    return f'{head}<body class="spec">\n{header}<main id="main">\n{body}\n{note}\n</main>\n\n{footer}'


def spec_page(index_html):
    return md_page(index_html, "docs/SPEC.md", "spec.html", f"Crib Protocol {VERSION} specification (draft)",
                   f"The Crib Protocol {VERSION} draft specification: sidecar format, verification, policy, witness log and withdrawals.",
                   "Licensed under CC BY 4.0. ")


def keys_page(index_html):
    return md_page(index_html, "KEYS.md", "keys.html", "Crib keys",
                   "The public keys the Crib project signs with, and how they are kept and replaced.", "")


def mascot():
    """The tag drawing, inlined so the page's stylesheet colours it (light and dark)."""
    with open(os.path.join(SITE, "crib-tag.svg"), encoding="utf-8") as f:
        return f.read().strip()


def readme_mascot():
    """docs/crib-tag.svg: the tag drawing with the site's colours (light and dark) inside it, for
    the README, where no page stylesheet reaches it. Built from crib-tag.svg and style.css, so it
    cannot drift from the site; CI fails if the committed copy is not what this writes."""
    with open(os.path.join(SITE, "style.css"), encoding="utf-8") as f:
        css = f.read()
    names = ("paper", "paper-deep", "ink", "ink-soft", "accent", "card", "mono")
    light, dark = {}, {}
    for name, value in re.findall(r"--([a-z-]+):\s*([^;]+);", css):
        if name in names:
            (dark if name in light else light)[name] = value.strip()
    rules = re.findall(r"^\.crib-tag (\.t-[a-z]+ \{[^}]*\})", css, re.M)
    if set(light) != set(names) or set(dark) != set(names) - {"mono"} or not rules:
        sys.exit("style.css no longer has the colours or .crib-tag rules readme_mascot expects")
    var = lambda d: " ".join(f"--{k}: {v};" for k, v in d.items())
    style = (f"<style>svg {{ {var(light)} }} @media (prefers-color-scheme: dark) {{ svg {{ {var(dark)} }} }} "
             + " ".join(rules) + "</style>")
    svg = mascot().replace(' class="crib-tag"', "", 1)
    head, _, body = svg.partition(">")
    return f"{head}>\n  {style}{body}\n"


def size_label(n):
    return f"{n / 1024:.0f} KB" if n < 1024 * 1024 else f"{n / 1024 / 1024:.1f} MB"


def main():
    if os.path.isdir(DIST):
        shutil.rmtree(DIST)
    os.makedirs(DIST)
    for name in ("style.css", "favicon.svg", "og.png", ".htaccess"):
        shutil.copyfile(os.path.join(SITE, name), os.path.join(DIST, name))

    data = vectors_zip()
    with open(os.path.join(DIST, ZIP_NAME), "wb") as f:
        f.write(data)
    digest = hashlib.sha256(data).hexdigest()

    with open(os.path.join(SITE, "index.html"), encoding="utf-8") as f:
        index = f.read()
    page = (index.replace("{{MASCOT}}", mascot())
                 .replace("{{VECTORS_ZIP}}", html.escape(ZIP_NAME))
                 .replace("{{VECTORS_SIZE}}", size_label(len(data)))
                 .replace("{{VECTORS_SHA256}}", digest))
    if "{{" in page:
        sys.exit("index.html has a placeholder build.py does not fill")
    with open(os.path.join(DIST, "index.html"), "w", encoding="utf-8", newline="\n") as f:
        f.write(page)
    with open(os.path.join(DIST, "spec.html"), "w", encoding="utf-8", newline="\n") as f:
        f.write(spec_page(index))
    with open(os.path.join(DIST, "keys.html"), "w", encoding="utf-8", newline="\n") as f:
        f.write(keys_page(index))
    with open(os.path.join(REPO, "docs", "crib-tag.svg"), "w", encoding="utf-8", newline="\n") as f:
        f.write(readme_mascot())
    print(f"built {DIST}\n{ZIP_NAME} {len(data)} bytes sha256 {digest}")


if __name__ == "__main__":
    main()
