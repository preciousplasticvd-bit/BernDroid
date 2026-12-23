#!/bin/sh
# Construit le paquet .deb de BernDroid à partir d'un commit git (HEAD par défaut).
# Seuls les fichiers versionnés du commit entrent dans le paquet : ni var/, ni données locales, ni modifications
# non commitées. Usage : packaging/deb/build.sh [COMMIT]     Résultat : packaging/deb/out/
# Besoin : git et dpkg-deb seulement. Contact du paquet : variable DEB_MAINTAINER.
# DEB_REVISION (1 par défaut) : à augmenter si seuls les fichiers de packaging/ ont changé.
set -eu
umask 022
here=$(cd "$(dirname "$0")" && pwd)
repo=$(git -C "$here" rev-parse --show-toplevel)
rev=$(git -C "$repo" rev-parse --short=7 "${1:-HEAD}^{commit}")
SOURCE_DATE_EPOCH=$(git -C "$repo" log -1 --format=%ct "$rev"); export SOURCE_DATE_EPOCH
base=$(git -C "$repo" show "$rev:src/berndroid/__init__.py" | sed -n 's/^__version__ = "\(.*\)"$/\1/p')
[ -n "$base" ] || { echo "version introuvable" >&2; exit 1; }
if [ "$(git -C "$repo" tag --points-at "$rev" --list "v$base")" ]; then
    version="$base-${DEB_REVISION:-1}"
else
    version="$base+git$(date -u -d "@$SOURCE_DATE_EPOCH" +%Y%m%d.%H%M).$rev-${DEB_REVISION:-1}"
fi

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
src=$work/src; root=$work/root
mkdir -p "$src" "$root/DEBIAN" "$here/out"
printf '*\n' > "$here/out/.gitignore"
git -C "$repo" archive "$rev" src/berndroid README.md CHANGELOG.md docs/SECURITY_MODEL.md \
    docs/DEPENDENCIES.md docs/limites-connues.md docs/compatibilite.md docs/modules | tar -x -C "$src"
# argon2-cffi de Debian 13 (21.1.0) ne connaît que l'ancien nom InvalidHash, encore valable dans les versions
# récentes. Sans effet le jour où le code source utilisera ce nom.
find "$src/src/berndroid" -name '*.py' -exec sed -i 's/\bInvalidHashError\b/InvalidHash/g' {} +

doc=$root/usr/share/doc/berndroid
mkdir -p "$root/usr/bin" "$root/usr/lib/python3/dist-packages" "$root/usr/lib/berndroid" \
    "$root/usr/share/applications" "$doc"
cp -R "$src/src/berndroid" "$root/usr/lib/python3/dist-packages/"
cp "$src/README.md" "$here/files/README.Debian" "$here/files/copyright" "$doc/"
cp -R "$src/docs" "$doc/docs"
cp "$src/CHANGELOG.md" "$doc/"
maint=${DEB_MAINTAINER:-BernDroid <noreply@berndroid.invalid>}
printf 'berndroid (%s) unstable; urgency=medium\n\n  * Paquet construit depuis le commit %s ; nouveautés : CHANGELOG.md.\n\n -- %s  %s\n' \
    "$version" "$rev" "$maint" "$(LC_ALL=C date -u -R -d "@$SOURCE_DATE_EPOCH")" | gzip -9n > "$doc/changelog.Debian.gz"
cp "$here/files/berndroid.desktop" "$root/usr/share/applications/"
find "$root" -type d -exec chmod 755 {} +
find "$root" -type f -exec chmod 644 {} +
install -m 755 "$here/files/berndroid" "$root/usr/bin/berndroid"
install -m 755 "$here/files/berndroid-launcher" "$root/usr/lib/berndroid/berndroid-launcher"
install -m 755 "$here/files/postinst" "$here/files/prerm" "$root/DEBIAN/"

cat > "$root/DEBIAN/control" <<EOF
Package: berndroid
Version: $version
Section: utils
Priority: optional
Architecture: all
Maintainer: $maint
Installed-Size: $(du -sk --apparent-size "$root/usr" | cut -f1)
Depends: python3 (>= 3.11), adb, fastboot, android-sdk-platform-tools-common, python3-argon2, python3-fastapi (>= 0.115), python3-uvicorn (>= 0.30), python3-jinja2 (>= 3.1), python3-python-multipart (>= 0.0.9)
Recommends: apksigner, git, xdg-utils
Suggests: bernscan, scrcpy
Description: gestion, diagnostic et réparation d'appareils Android
 BernDroid identifie, diagnostique, nettoie et répare des appareils Android
 en USB (adb et fastboot), en ligne de commande ou par une interface web
 locale (127.0.0.1 seulement). Chaque action passe par un moteur qui vérifie
 l'enrôlement, le niveau de privilège et une confirmation, puis la note dans
 un journal d'audit.
EOF
(cd "$root" && find usr -type f -print0 | sort -z | xargs -0 md5sum > DEBIAN/md5sums)
chmod 644 "$root/DEBIAN/control" "$root/DEBIAN/md5sums"
find "$root" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
out=$here/out/berndroid_${version}_all.deb
dpkg-deb --root-owner-group --build "$root" "$out"
echo "$out"
