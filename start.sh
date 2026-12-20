#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")"
if ! command -v node >/dev/null 2>&1; then
  echo "Потрібен Node.js 18 або новіший: https://nodejs.org/" >&2
  exit 1
fi
npm install
npm start
