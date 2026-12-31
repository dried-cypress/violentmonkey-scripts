#!/usr/bin/env bash
# Joins core, modules and UI into one userscript. No dependencies.
set -euo pipefail
cd "$(dirname "$0")"
{
  cat src/header.js
  echo "(() => {"
  echo "'use strict';"
  cat src/core.js src/modules/*.js src/ui.js
  echo "})();"
} > dist/webtest.user.js
echo "Built dist/webtest.user.js"
