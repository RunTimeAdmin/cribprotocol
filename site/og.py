"""Render site/og.png, the 1200x630 link-preview image, from site/og.html.

    python -I site/build.py
    python -I site/og.py --chrome /path/to/chrome

Needs a built site/dist (for style.css) and a Chrome or Chromium binary. The PNG is
committed, so the site build itself does not need a browser.
"""

import argparse
import os
import pathlib
import subprocess

SITE = os.path.dirname(os.path.abspath(__file__))
DIST = os.path.join(SITE, "dist")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--chrome", default=os.environ.get("CHROME"), help="Chrome binary (or set CHROME)")
    args = ap.parse_args()
    if not args.chrome:
        ap.error("give --chrome or set CHROME")
    if not os.path.isfile(os.path.join(DIST, "style.css")):
        ap.error("build the site first: python -I site/build.py")

    with open(os.path.join(SITE, "og.html"), encoding="utf-8") as f:
        page = f.read()
    with open(os.path.join(SITE, "crib-tag.svg"), encoding="utf-8") as f:
        page = page.replace("{{MASCOT}}", f.read().strip())
    tmp = os.path.join(DIST, "_og.html")
    out = os.path.join(SITE, "og.png")
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(page)
    try:
        subprocess.run([args.chrome, "--headless=new", "--disable-gpu", "--hide-scrollbars",
                        "--force-device-scale-factor=1", "--window-size=1200,630",
                        "--default-background-color=f5f1e8ff", f"--screenshot={out}",
                        pathlib.Path(tmp).as_uri()], check=True, capture_output=True, timeout=60)
    finally:
        os.remove(tmp)
    print(f"wrote {out} ({os.path.getsize(out)} bytes)")


if __name__ == "__main__":
    main()
