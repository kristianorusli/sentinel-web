#!/usr/bin/env sh
set -eu
PREFIX="${HOME}/.local/bin"
INSTALL_DIR="${HOME}/.local/share/sentinel-web"
mkdir -p "$PREFIX"
rm -rf "$INSTALL_DIR"
git clone --depth 1 https://github.com/kristianorusli/sentinel-web.git "$INSTALL_DIR"
chmod 755 "$INSTALL_DIR/sentinel.py"
ln -sf "$INSTALL_DIR/sentinel.py" "$PREFIX/sentinel"
printf "[+] sentinel berhasil dipasang di /sentinel
" "$PREFIX"
