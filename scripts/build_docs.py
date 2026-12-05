#!/usr/bin/env python3
"""Render the two Markdown documents to PDF (WeasyPrint, or Playwright Chrome fallback).

Usage: python scripts/build_docs.py
Requires: pip install markdown weasyprint (or playwright on Windows).
"""
import pathlib
import tempfile

import markdown

try:
    from weasyprint import HTML as WeasyHTML
except OSError:
    WeasyHTML = None

ROOT = pathlib.Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"

CSS = """
@page {
  size: A4;
  margin: 22mm 18mm 20mm 18mm;
  @bottom-center { content: counter(page); font-size: 9pt; color: #555; }
  @top-center { content: string(doctitle); font-size: 8pt; color: #777; }
}
body { font-family: "DejaVu Serif", Georgia, serif; font-size: 10.5pt;
       line-height: 1.55; color: #1a1a1a; }
body.rtl { font-family: "Noto Sans Arabic", "DejaVu Sans", sans-serif;
           direction: rtl; text-align: right; }
h1 { string-set: doctitle content(); font-size: 22pt; line-height: 1.3;
     margin: 0 0 18pt; }
h2 { font-size: 15pt; margin: 22pt 0 8pt; border-bottom: 1px solid #bbb;
     padding-bottom: 4pt; page-break-after: avoid; }
h3 { font-size: 12pt; margin: 16pt 0 6pt; page-break-after: avoid; }
h4 { font-size: 10.5pt; margin: 12pt 0 4pt; }
p { margin: 0 0 8pt; }
code { font-family: "DejaVu Sans Mono", monospace; font-size: 8.5pt;
       background: #f0f0f0; padding: 1pt 3pt; direction: ltr;
       unicode-bidi: embed; }
pre { background: #f6f6f6; border: 1px solid #ddd; padding: 8pt;
      font-size: 8.5pt; line-height: 1.4; overflow-x: auto;
      direction: ltr; text-align: left; page-break-inside: avoid; }
pre code { background: none; padding: 0; }
table { border-collapse: collapse; width: 100%; margin: 8pt 0 14pt;
        font-size: 9pt; }
th, td { border: 1px solid #bbb; padding: 4pt 6pt; text-align: left;
         vertical-align: top; }
body.rtl th, body.rtl td { text-align: right; }
th { background: #ececec; }
img { max-width: 100%; border: 1px solid #ccc; }
blockquote { border-left: 3px solid #999; margin: 8pt 0; padding: 2pt 12pt;
             color: #333; }
body.rtl blockquote { border-left: none; border-right: 3px solid #999; }
a { color: #2456a6; text-decoration: none; }
.cover { text-align: center; margin-top: 120pt; page-break-after: always; }
body.rtl .cover { text-align: center; }
.cover .subtitle { font-size: 13pt; color: #444; }
.toc { page-break-after: always; }
"""


def render(md_name: str, pdf_name: str, rtl: bool) -> None:
    source = (DOCS / md_name).read_text(encoding="utf-8")
    body = markdown.markdown(
        source, extensions=["tables", "fenced_code", "toc", "sane_lists"])
    html = (f"<!doctype html><html lang=\"{'ar' if rtl else 'en'}\""
            f" dir=\"{'rtl' if rtl else 'ltr'}\"><head><meta charset=\"utf-8\">"
            f"<style>{CSS}</style></head>"
            f"<body class=\"{'rtl' if rtl else ''}\">{body}</body></html>")
    out_pdf = DOCS / pdf_name
    if WeasyHTML is not None:
        WeasyHTML(string=html, base_url=str(DOCS)).write_pdf(out_pdf)
    else:
        from playwright.sync_api import sync_playwright
        with tempfile.NamedTemporaryFile(
            "w", suffix=".html", dir=DOCS, encoding="utf-8", delete=False
        ) as tmp:
            tmp.write(html)
            tmp_path = pathlib.Path(tmp.name)
        try:
            with sync_playwright() as p:
                browser = None
                for kwargs in ({}, {"channel": "chrome"}, {"channel": "msedge"}):
                    try:
                        browser = p.chromium.launch(**kwargs)
                        break
                    except Exception:
                        pass
                if browser is None:
                    raise RuntimeError("No Chromium/Chrome/Edge browser found for PDF export.")
                page = browser.new_page()
                page.goto(tmp_path.as_uri(), wait_until="load")
                page.pdf(
                    path=str(out_pdf),
                    format="A4",
                    print_background=True,
                    margin={"top": "20mm", "bottom": "20mm",
                            "left": "16mm", "right": "16mm"},
                )
                browser.close()
        finally:
            tmp_path.unlink(missing_ok=True)
    print(f"{pdf_name} written")


if __name__ == "__main__":
    render("NTA_Project_Documentation_EN.md",
           "NTA_Project_Documentation_EN.pdf", rtl=False)
    render("NTA_Personal_Guide_AR.md",
           "NTA_Personal_Guide_AR.pdf", rtl=True)
