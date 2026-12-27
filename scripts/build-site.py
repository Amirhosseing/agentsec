#!/usr/bin/env python3
"""Render the static stack landing page from docs/stack.md into _site/index.html."""
import html
import pathlib
import re


def inline(text):
    text = re.sub(r"`([^`]+)`", r"<code>\1</code>", text)
    text = re.sub(r"\[([^\]]+)\]\((https?://[^)]+)\)", r'<a href="\2">\1</a>', text)
    text = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", text)
    return text


def render(source, destination):
    src = pathlib.Path(source).read_text(encoding="utf-8")
    title = "Agent Security Stack"
    out = []
    for line in src.splitlines():
        if line.startswith("# "):
            out.append(f"<h1>{html.escape(line[2:])}</h1>")
        elif line.startswith("## "):
            out.append(f"<h2>{html.escape(line[3:])}</h2>")
        elif line.strip().startswith("|"):
            out.append(f"<pre>{html.escape(line)}</pre>")
        elif line.startswith("- "):
            out.append(f"<p>• {inline(line[2:])}</p>")
        elif line.strip().startswith(("1.", "2.", "3.", "4.", "5.", "6.", "7.", "8.")):
            out.append(f"<p>{inline(line)}</p>")
        elif line.strip().startswith("```"):
            out.append("<pre><code>")
        elif line.strip() == "":
            continue
        else:
            out.append(f"<p>{inline(line)}</p>")
    body = "\n".join(out)
    page = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
body {{ font-family: -apple-system, Segoe UI, Roboto, sans-serif; max-width: 1080px; margin: 2rem auto; padding: 0 1rem; line-height: 1.6; color: #1a1a1a; }}
h1, h2 {{ line-height: 1.25; }}
a {{ color: #0366d6; }}
pre {{ background: #f6f8fa; padding: .75rem; border-radius: 6px; overflow-x: auto; font-size: .9em; }}
code {{ background: #f6f8fa; padding: .1em .3em; border-radius: 4px; }}
table {{ border-collapse: collapse; width: 100%; font-size: .92em; }}
</style></head><body>
{body}
<hr><p><small>Generated from <a href="https://github.com/Amirhosseing/agentsec/blob/main/docs/stack.md">docs/stack.md</a>. Every tool is Apache-2.0, offline-first, with SBOM + cosign + provenance releases.</small></p>
</body></html>"""
    dest = pathlib.Path(destination)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(page, encoding="utf-8")
    print("rendered", dest)


if __name__ == "__main__":
    import sys
    render(sys.argv[1] if len(sys.argv) > 1 else "docs/stack.md", sys.argv[2] if len(sys.argv) > 2 else "_site/index.html")
