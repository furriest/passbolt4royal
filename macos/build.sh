#!/bin/bash
# Собирает dist/Passbolt4Royal-<версия>.dmg для Apple Silicon и Intel.
#
# SIGN_IDENTITY   сертификат Developer ID Application; без него подпись локальная
# NOTARY_PROFILE  профиль notarytool; нужен для запуска без предупреждений macOS
set -euo pipefail
cd "$(dirname "$0")"
version="${1:?Использование: ./build.sh 0.1.0}"
identity="${SIGN_IDENTITY:--}"
app="dist/root/Passbolt4Royal.app"
dmg="dist/Passbolt4Royal-$version.dmg"

rm -rf dist
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
export CGO_ENABLED=1 MACOSX_DEPLOYMENT_TARGET=13.0
GOARCH=arm64 CC="clang -arch arm64" go build -trimpath -ldflags="-s -w" -o dist/arm64 . &
arm=$!
GOARCH=amd64 CC="clang -arch x86_64" go build -trimpath -ldflags="-s -w" -o dist/amd64 .
wait "$arm"
lipo -create -output "$app/Contents/MacOS/passbolt4royal" dist/arm64 dist/amd64
cp royal/Passbolt.rjson "$app/Contents/Resources/"
cp icon/AppIcon.icns "$app/Contents/Resources/"
textutil -convert rtf -inputencoding UTF-8 -output "dist/root/README.rtf" dmg/README.html
cp ../LICENSE "$app/Contents/Resources/LICENSE.txt"
# Лицензии Go и библиотек, вошедших в программу. Без файла лицензии сборка падает.
licenses="$app/Contents/Resources/THIRD-PARTY-LICENSES.txt"
golicense="$(go env GOROOT)/LICENSE"
[ -f "$golicense" ] || golicense="$(go env GOROOT)/../LICENSE" # так раскладывает Homebrew
{ echo "=== Go"; cat "$golicense"; } > "$licenses"
go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}}|{{.Dir}}{{end}}{{end}}' . | sort -u |
	while IFS='|' read -r name path; do
		printf '\n=== %s\n' "$name"
		cat "$path"/LICENSE*
	done >> "$licenses"
sed "s/@VERSION@/$version/g" Info.plist > "$app/Contents/Info.plist"
plutil -lint "$app/Contents/Info.plist"

timestamp=--timestamp
[ "$identity" = - ] && timestamp=--timestamp=none
codesign --force --options runtime "$timestamp" --sign "$identity" "$app"
codesign --verify --strict "$app"
hdiutil create -quiet -volname Passbolt4Royal -srcfolder dist/root -format UDZO "$dmg"
if [ -n "${NOTARY_PROFILE:-}" ]; then
	codesign --sign "$identity" --timestamp "$dmg"
	xcrun notarytool submit "$dmg" --keychain-profile "$NOTARY_PROFILE" --wait
	xcrun stapler staple "$dmg"
fi
shasum -a 256 "$dmg"
