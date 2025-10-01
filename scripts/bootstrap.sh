#!/usr/bin/env bash
set -e
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

# create venv
if [ ! -d "venv" ]; then
  python3 -m venv venv
fi
source venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt

echo "Install system packages (ffuf, sqlmap, nmap) via apt if on Debian/Ubuntu:"
echo "  sudo apt update && sudo apt install -y ffuf sqlmap nmap"
echo "Install playwright browsers:"
python -m playwright install chromium

echo "Bootstrap done."
