#!/bin/bash
# Собирает программу и ставит её туда, где её ищет динамическая папка Royal.
set -euo pipefail
cd "$(dirname "$0")"
dest="$HOME/Library/Application Support/passbolt4royal/bin"
mkdir -p "$dest"
chmod 700 "$(dirname "$dest")"
go build -trimpath -o "$dest/passbolt4royal.new" .
if [ -x "$dest/passbolt4royal" ]; then
	"$dest/passbolt4royal" lock || true
fi
mv -f "$dest/passbolt4royal.new" "$dest/passbolt4royal"
echo "Установлено: $dest/passbolt4royal"
