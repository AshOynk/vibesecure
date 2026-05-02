#!/bin/bash
# VibeSecure Installer
# Usage: curl -fsSL https://raw.githubusercontent.com/AshOynk/vibesecure/main/install.sh | bash

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m'

REPO="AshOynk/vibesecure"
INSTALL_DIR="${VIBESECURE_INSTALL_DIR:-$HOME/.vibesecure-app}"

print_banner() {
  echo ""
  echo -e "${CYAN}  VibeSecure${NC} — security scanner for vibe-coded apps"
  echo "  Hardcoded secrets, SQLi, XSS, OWASP Top 10"
  echo ""
}

check_node() {
  if ! command -v node &> /dev/null; then
    echo -e "${RED}Error: Node.js is required but not installed.${NC}"
    echo "Install Node.js 18+ from: https://nodejs.org"
    exit 1
  fi

  NODE_VERSION=$(node -v | sed 's/v//' | cut -d. -f1)
  if [ "$NODE_VERSION" -lt 18 ]; then
    echo -e "${RED}Error: Node.js 18+ required. Found: $(node -v)${NC}"
    exit 1
  fi

  echo -e "${GREEN}✓ Node.js $(node -v)${NC}"
}

install_vibesecure() {
  echo ""
  echo -e "${BLUE}Installing VibeSecure...${NC}"
  echo ""

  if [ -d "$INSTALL_DIR" ]; then
    echo -e "  Removing previous installation..."
    rm -rf "$INSTALL_DIR"
  fi

  echo -e "  Cloning from GitHub..."
  git clone --depth 1 "https://github.com/${REPO}.git" "$INSTALL_DIR" 2>&1 | while read -r line; do
    echo -e "    ${line}"
  done

  echo -e "  Installing dependencies..."
  cd "$INSTALL_DIR"
  npm install --production 2>&1 | tail -3 | while read -r line; do
    echo -e "    ${line}"
  done

  echo ""
  echo -e "${GREEN}✓ VibeSecure installed to ${INSTALL_DIR}${NC}"
}

setup_path() {
  WRAPPER_DIR="$HOME/.local/bin"
  mkdir -p "$WRAPPER_DIR"

  cat > "$WRAPPER_DIR/vibesecure" << EOF
#!/bin/bash
exec node "$INSTALL_DIR/bin/vibesecure" "\$@"
EOF
  chmod +x "$WRAPPER_DIR/vibesecure"

  PATH_LINE='export PATH="$HOME/.local/bin:$PATH"'

  for RC_FILE in "$HOME/.bashrc" "$HOME/.zshrc"; do
    if [ -f "$RC_FILE" ]; then
      if ! grep -q '.local/bin' "$RC_FILE" 2>/dev/null; then
        echo '' >> "$RC_FILE"
        echo '# VibeSecure' >> "$RC_FILE"
        echo "$PATH_LINE" >> "$RC_FILE"
      fi
    fi
  done

  export PATH="$WRAPPER_DIR:$PATH"
  echo -e "${GREEN}✓ PATH configured${NC}"
}

print_success() {
  echo ""
  echo -e "${GREEN}════════════════════════════════════════════${NC}"
  echo -e "${GREEN}  VibeSecure is ready!${NC}"
  echo -e "${GREEN}════════════════════════════════════════════${NC}"
  echo ""
  echo "  CLI commands:"
  echo -e "    ${CYAN}vibesecure scan .${NC}         # Scan current directory"
  echo -e "    ${CYAN}vibesecure --help${NC}         # Show all commands"
  echo ""
  echo -e "  Docs: ${BLUE}https://github.com/${REPO}${NC}"
  echo ""
  echo -e "  ${YELLOW}Note: open a new shell or run 'source ~/.bashrc' to use the 'vibesecure' command${NC}"
  echo ""
}

print_banner
check_node
install_vibesecure
setup_path
print_success
