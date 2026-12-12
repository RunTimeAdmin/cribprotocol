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


def spec_page(index_html):
    with open(os.path.join(REPO, "docs", "SPEC.md"), encoding="utf-8") as f:
        body = markdown.markdown(f.read(), extensions=["fenced_code", "tables", "toc", "sane_lists"],
                                 output_format="html")
    head, _, rest = index_html.partition("<body>")
    head = head.replace(
        "<title>Crib Protocol: signed notes on what was checked</title>",
        f"<title>Crib Protocol {VERSION} specification (draft)</title>")
    head = head.replace('"https://cribprotocol.com/"', '"https://cribprotocol.com/spec.html"')
    head = head.replace('<meta property="og:title" content="Crib Protocol">',
                        f'<meta property="og:title" content="Crib Protocol {VERSION} specification (draft)">')
    head = head.replace(
        head[head.index('<meta name="description"'):head.index(">", head.index('<meta name="description"')) + 1],
        f'<meta name="description" content="The Crib Protocol {VERSION} draft specification: sidecar format, verification, policy, witness log and withdrawals.">')
    header = rest[:rest.index("<main")]
    header = header.replace('href="#how"', 'href="./#how"').replace('href="#limits"', 'href="./#limits"')
    footer = rest[rest.index('<footer class="site">'):]
    note = ('<p class="note">Licensed under CC BY 4.0. Source: '
            '<a href="https://github.com/RunTimeAdmin/cribprotocol/blob/main/docs/SPEC.md">docs/SPEC.md</a>.</p>')
    return f'{head}<body class="spec">\n{header}<main id="main">\n{body}\n{note}\n</main>\n\n{footer}'


def mascot():
    """The tag drawing, inlined so the page's stylesheet colours it (light and dark)."""
    with open(os.path.join(SITE, "crib-tag.svg"), encoding="utf-8") as f:
        return f.read().strip()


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
    print(f"built {DIST}\n{ZIP_NAME} {len(data)} bytes sha256 {digest}")


if __name__ == "__main__":
    main()
