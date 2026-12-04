#!/usr/bin/env bash
set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo "=== NetSentinel Prerequisite Check ==="

missing=0

# 1. Docker
if command -v docker >/dev/null 2>&1; then
  echo -e "${GREEN}[OK]${NC} Docker: $(docker --version)"
else
  echo -e "${RED}[MISSING]${NC} Docker is not installed. Install Docker Desktop (macOS/Windows WSL2) or Docker Engine (Linux)."
  missing=1
fi

# 2. Node.js 20+
if command -v node >/dev/null 2>&1; then
  NODE_MAJOR=$(node -v | sed 's/v//' | cut -d. -f1)
  if [ "$NODE_MAJOR" -ge 20 ]; then
    echo -e "${GREEN}[OK]${NC} Node.js: $(node -v)"
  else
    echo -e "${RED}[ERROR]${NC} Node.js >= 20 required (found $(node -v))."
    missing=1
  fi
else
  echo -e "${RED}[MISSING]${NC} Node.js 20+ is not installed."
  missing=1
fi

# 3. Python 3.12+
if command -v python3 >/dev/null 2>&1; then
  PY_VER=$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
  PY_MAJOR=$(echo "$PY_VER" | cut -d. -f1)
  PY_MINOR=$(echo "$PY_VER" | cut -d. -f2)
  if [ "$PY_MAJOR" -ge 3 ] && [ "$PY_MINOR" -ge 12 ]; then
    echo -e "${GREEN}[OK]${NC} Python: $PY_VER"
  else
    echo -e "${YELLOW}[WARN]${NC} Python 3.12+ recommended locally (found $PY_VER). Docker uses Python 3.12."
  fi
else
  echo -e "${RED}[MISSING]${NC} Python 3 is not installed."
  missing=1
fi

# 4. libpcap
if [ "$(uname -s)" = "Darwin" ]; then
  if [ -f /usr/lib/libpcap.A.dylib ] || [ -f /usr/include/pcap.h ] || xcrun --show-sdk-path >/dev/null 2>&1; then
    echo -e "${GREEN}[OK]${NC} macOS libpcap / BPF available"
  else
    echo -e "${YELLOW}[WARN]${NC} macOS Xcode CLT / libpcap not found. Run: xcode-select --install"
  fi
else
  if ldconfig -p 2>/dev/null | grep -q libpcap || [ -f /usr/include/pcap.h ]; then
    echo -e "${GREEN}[OK]${NC} libpcap available"
  else
    echo -e "${YELLOW}[WARN]${NC} libpcap not found locally. Install libpcap-dev for native capture."
  fi
fi

# 5. .env check
if [ ! -f .env ] && [ -f .env.example ]; then
  cp .env.example .env
  echo -e "${YELLOW}[INFO]${NC} Created .env from .env.example"
fi

if [ "$missing" -ne 0 ]; then
  echo -e "${RED}Prerequisite check failed. Please install the missing tools above.${NC}"
  exit 1
fi

echo -e "${GREEN}All prerequisites satisfied!${NC}"
