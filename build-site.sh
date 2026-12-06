#!/bin/sh
# Copies the app files into _site/env-manager/ for `wrangler deploy` and GitHub Pages.
# Keep the file list in step with serve.py and APP_ASSETS in sw.js.
set -eu
cd "$(dirname "$0")"
rm -rf _site
mkdir -p _site/env-manager
cp index.html app.css app.mjs env-data.mjs vault-data.mjs vault.mjs sync.mjs \
  manifest.webmanifest icon.svg sw.js env.example _site/env-manager/
