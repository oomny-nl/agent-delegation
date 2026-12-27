#!/usr/bin/env bash
# Builds the one-pagers (A4 PDF) from the Markdown sources. Requires pandoc and weasyprint.
set -euo pipefail
cd "$(dirname "$0")"
for language in nl en; do
  pandoc "one-pager.$language.md" --standalone --css stijl.css -o "one-pager.$language.html"
  weasyprint --base-url . "one-pager.$language.html" "one-pager.$language.pdf"
  rm "one-pager.$language.html"
done
