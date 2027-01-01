#!/bin/sh
# Builds serverqalqon_VERSION_ARCH.deb and its SBOM. Two people building the same
# tag must get the same bytes: the release is signed only if their hashes match.
# Needs go, git, dpkg-deb, gzip, jq.
set -eu

die() {
	echo "build-deb: $*" >&2
	exit 1
}

[ $# -eq 3 ] || die "usage: build-deb.sh VERSION amd64|arm64 OUTDIR"
version=$1
arch=$2
case $version in
[0-9]*) ;;
*) die "VERSION must start with a digit: $version" ;;
esac
case $version in
*[!0-9A-Za-z.+~]*) die "VERSION has characters that are not allowed: $version" ;;
esac
case $arch in
amd64 | arm64) ;;
*) die "ARCH must be amd64 or arm64" ;;
esac

umask 022
mkdir -p "$3"
out=$(cd "$3" && pwd)
cd "$(dirname "$0")/.."

dirty=$(git status --porcelain)
if [ -n "$dirty" ] && [ "${ALLOW_DIRTY:-}" != 1 ]; then
	die "the tree has uncommitted changes (ALLOW_DIRTY=1 builds anyway, never for a release)"
fi

export LC_ALL=C TZ=UTC
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}
export SOURCE_DATE_EPOCH
# Nothing from the builder's Go setup may change the binary. GOENV=off also
# ignores what "go env -w" has saved.
goversion=$(awk '$1 == "go" { print $2 }' go.mod)
export GOTOOLCHAIN="go$goversion" GOENV=off GOFLAGS= GOEXPERIMENT= GOWORK=off
export GOAMD64=v1 GOARM64=v8.0

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
root=$work/root
doc=$root/usr/share/doc/serverqalqon
mkdir -p "$root/DEBIAN" "$root/usr/bin" "$root/usr/lib/systemd/system" "$root/usr/share/man/man8" "$doc"

binary=$root/usr/bin/serverqalqon
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -buildvcs=true \
	-ldflags "-s -w -buildid= -X main.version=$version" -o "$binary" ./cmd/serverqalqon
# Go silently leaves the commit out when it does not find the repository.
go version -m "$binary" | grep -q 'vcs\.revision=' || die "the binary has no commit in it"

cp packaging/systemd/* "$root/usr/lib/systemd/system/"
gzip -9n <packaging/serverqalqon.8 >"$root/usr/share/man/man8/serverqalqon.8.gz"

# The example is the template that setup writes, so the two cannot differ.
awk '/^const configTemplate = `/ { on = 1; sub(/^[^`]*`/, "") }
	on && /^`/ { exit }
	on' internal/setup/configfile.go >"$doc/config.toml.example"
[ -s "$doc/config.toml.example" ] || die "configTemplate not found in internal/setup/configfile.go"
GOOS= GOARCH= go run ./packaging/checkconfig "$doc/config.toml.example"

{
	cat <<'END'
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: ServerQalqon
Source: https://github.com/Yescrypt/ServerQalqon

Files: *
Copyright: 2026/2027 Omadbek Xusanboyev (oultris) and ServerQalqon contributors
License: Expat
END
	sed 's/^[[:space:]]*$/./; s/^/ /' LICENSE
} >"$doc/copyright"

# BSD and MIT ask for their text beside a binary that contains their code.
licenses=$doc/third-party-licenses
echo "ServerQalqon contains these Go modules. It also contains the Go standard library,
which has the same licence as golang.org/x/sys." >"$licenses"
for module in $(go version -m "$binary" | awk '$1 == "dep" { print $2 "@" $3 }'); do
	folder=$(go mod download -json "$module" | jq -er .Dir)
	[ -f "$folder/LICENSE" ] || [ -f "$folder/COPYING" ] || die "no licence in $module"
	printf '\n==== %s\n\n' "$module" >>"$licenses"
	find "$folder" -maxdepth 1 \( -name 'LICENSE*' -o -name COPYING \) | sort | while read -r file; do cat "$file"; done >>"$licenses"
done
grep -q '==== golang.org/x/sys' "$licenses" || die "the licence of Go is missing"
gzip -9n "$licenses"

maintainer='Yescrypt <175825781+Yescrypt@users.noreply.github.com>'
gzip -9n >"$doc/changelog.gz" <<END
serverqalqon ($version) unstable; urgency=medium

  * See https://github.com/Yescrypt/ServerQalqon/releases/tag/v$version

 -- $maintainer  $(date -u -R -d "@$SOURCE_DATE_EPOCH")
END

# The user check must be the same before unpacking and after it.
for script in preinst postinst prerm postrm; do
	sed -e '/^#CHECK_USER#$/{
r packaging/debian/check-user.sh
d
}' "packaging/debian/$script" >"$root/DEBIAN/$script"
done

# The modes do not depend on the umask of whoever cloned the repository.
find "$root" -type d -exec chmod 0755 {} +
find "$root" -type f -exec chmod 0644 {} +
chmod 0755 "$binary" "$root/DEBIAN/preinst" "$root/DEBIAN/postinst" "$root/DEBIAN/prerm" "$root/DEBIAN/postrm"

# Counted from file sizes: "du" differs between filesystems.
size=$(find "$root/usr" -type f -exec wc -c {} \; | awk '{ kib += int(($1 + 1023) / 1024) } END { print kib }')
cat >"$root/DEBIAN/control" <<END
Package: serverqalqon
Version: $version
Architecture: $arch
Maintainer: $maintainer
Installed-Size: $size
Depends: systemd, passwd, ca-certificates
Suggests: nftables
Section: admin
Priority: optional
Homepage: https://github.com/Yescrypt/ServerQalqon
Description: tells you what is outdated or exposed on your server
 ServerQalqon looks for outdated packages and exposed settings and explains them
 to the owner in Telegram. It changes nothing on the server, except that the
 owner can switch on the blocking of addresses, which needs nftables.
END

# One thread and a fixed level: the result must not depend on the CPU count.
name=serverqalqon_${version}_$arch
dpkg-deb --root-owner-group -Zxz -z6 --threads-max=1 --build "$root" "$out/$name.deb" >/dev/null

# The list of what is inside the binary, read from the binary itself.
go version -m -json "$binary" | jq --arg version "$version" '
	def lib(n; v): {type: "library", "bom-ref": "pkg:golang/\(n)@\(v)", name: n, version: v, purl: "pkg:golang/\(n)@\(v)"};
	{
		bomFormat: "CycloneDX",
		specVersion: "1.6",
		version: 1,
		metadata: {
			timestamp: (env.SOURCE_DATE_EPOCH | tonumber | todate),
			component: {type: "application", name: "serverqalqon", version: $version,
				purl: "pkg:golang/\(.Main.Path)@v\($version)"}
		},
		components: ([lib("stdlib"; .GoVersion | ltrimstr("go"))] + [.Deps[] | lib(.Path; .Version)])
	}' >"$out/$name.sbom.json"

echo "$out/$name.deb"
