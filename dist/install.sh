#!/bin/sh
# Interactive installer for ours: curl -fsSL https://janeblower.github.io/ours/install.sh | sh
set -eu

REPO=janeblower/ours
RELEASES=${OURS_BASE_URL:-https://github.com/$REPO/releases}
RAW=${OURS_RAW_URL:-https://raw.githubusercontent.com/$REPO}

die() { echo "error: $*" >&2; exit 1; }

usage() {
	cat <<USAGE
Usage: install.sh [options]
  --yes             accept all defaults without asking
  --arch ARCH       x86_64 or aarch64
  --upx | --plain   UPX-compressed or plain binary
  --version TAG     release tag (default: latest)
  --bin PATH        binary path
  --conf-dir DIR    configuration directory (default /etc/ours)
  --no-service      do not install the service
  --uninstall       remove the binary and the service (keeps the configuration)
  --purge           with --uninstall: remove the configuration directory too
  --help
USAGE
}

YES=0 UNINSTALL=0 PURGE=0
ARCH='' BUILD='' VERSION='' BIN='' CONFDIR='' SERVICE=''
while [ $# -gt 0 ]; do
	case $1 in
	--yes|-y) YES=1 ;;
	--arch) ARCH=${2:?}; shift ;;
	--upx) BUILD=upx ;;
	--plain) BUILD=plain ;;
	--version) VERSION=${2:?}; shift ;;
	--bin) BIN=${2:?}; shift ;;
	--conf-dir) CONFDIR=${2:?}; shift ;;
	--no-service) SERVICE=n ;;
	--uninstall) UNINSTALL=1 ;;
	--purge) PURGE=1 ;;
	--help|-h) usage; exit 0 ;;
	*) usage >&2; exit 2 ;;
	esac
	shift
done

[ "$(id -u)" = 0 ] || die "run as root (sudo sh, or log in as root)"

# Piped into sh, stdin is the script itself: ask on the terminal instead.
if [ "$YES" = 0 ]; then
	if ! (exec </dev/tty) 2>/dev/null; then YES=1; fi
fi

# ask VAR PROMPT DEFAULT: keeps a value set by a flag, else asks.
ask() {
	eval "cur=\${$1}"
	if [ -n "$cur" ]; then return; fi
	if [ "$YES" = 1 ]; then eval "$1=\$3"; return; fi
	printf '%s [%s]: ' "$2" "$3" >/dev/tty
	read -r ans </dev/tty || ans=
	eval "$1=\${ans:-\$3}"
}

OS=debian
if [ -f /etc/openwrt_release ]; then
	OS=openwrt
elif [ -r /etc/os-release ]; then
	# A subshell: os-release defines VERSION, which is ours.
	# shellcheck disable=SC1091
	ids=$(. /etc/os-release && echo " ${ID:-} ${ID_LIKE:-} ")
	case $ids in
	*" debian "*|*" ubuntu "*) ;;
	*) echo "warning: this system is not Debian-based or OpenWrt; assuming systemd" >&2 ;;
	esac
fi
case $OS in
openwrt) DEF_BIN=/usr/bin/ours; INIT=procd ;;
*) DEF_BIN=/usr/local/bin/ours; INIT=systemd ;;
esac

if [ "$UNINSTALL" = 1 ]; then
	BIN=${BIN:-$DEF_BIN}
	CONFDIR=${CONFDIR:-/etc/ours}
	if [ "$INIT" = procd ]; then
		if [ -x /etc/init.d/ours ]; then
			/etc/init.d/ours stop || true
			/etc/init.d/ours disable || true
			rm -f /etc/init.d/ours
		fi
	else
		if command -v systemctl >/dev/null 2>&1; then
			systemctl disable --now ours 2>/dev/null || true
		fi
		rm -f /etc/systemd/system/ours.service
		if command -v systemctl >/dev/null 2>&1; then systemctl daemon-reload 2>/dev/null || true; fi
	fi
	rm -f "$BIN"
	if [ "$PURGE" = 1 ]; then
		rm -rf "$CONFDIR"
		echo "ours and $CONFDIR removed"
	else
		echo "ours removed; $CONFDIR kept (--purge removes it)"
	fi
	exit 0
fi

case $(uname -m) in
x86_64|amd64) DEF_ARCH=x86_64 ;;
aarch64|arm64) DEF_ARCH=aarch64 ;;
*) die "unsupported architecture $(uname -m): only x86_64 and aarch64 are built" ;;
esac

ask ARCH "Architecture (x86_64/aarch64)" "$DEF_ARCH"
case $ARCH in x86_64|aarch64) ;; *) die "unsupported architecture $ARCH" ;; esac

ask VERSION "Version (latest or a tag like v0.1.0)" latest
ask BIN "Binary path" "$DEF_BIN"
ask CONFDIR "Configuration directory" /etc/ours

# Free space where the binary goes: a router's overlay is often a few MB.
bindir=$(dirname "$BIN")
mkdir -p "$bindir"
free_kb=$(df -Pk "$bindir" | awk 'NR==2 {print $4}')
if [ "${free_kb:-0}" -lt 32768 ]; then DEF_BUILD=upx; else DEF_BUILD=plain; fi
ask BUILD "Build (plain/upx), ${free_kb:-?} KB free" "$DEF_BUILD"
case $BUILD in plain|upx) ;; *) die "build must be plain or upx" ;; esac

ask SERVICE "Install and enable the $INIT service at boot (y/n)" y
case $SERVICE in y|Y|yes) SERVICE=y ;; *) SERVICE=n ;; esac

ASSET=ours-$ARCH-linux
if [ "$BUILD" = upx ]; then ASSET=$ASSET-upx; fi
if [ "$VERSION" = latest ]; then
	URL=$RELEASES/latest/download
	REF=master
else
	URL=$RELEASES/download/$VERSION
	REF=$VERSION
fi

cat <<SUMMARY

System:    $OS ($INIT)
Asset:     $ASSET ($VERSION)
Binary:    $BIN
Config:    $CONFDIR/config.yaml
Service:   $SERVICE

SUMMARY
if [ "$YES" = 0 ]; then
	printf 'Install? [Y/n] ' >/dev/tty
	read -r ans </dev/tty || ans=
	case $ans in n|N|no|No) echo aborted; exit 1 ;; esac
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

fetch() {
	if command -v curl >/dev/null 2>&1; then curl -fsSL -o "$2" "$1"
	elif command -v wget >/dev/null 2>&1; then wget -qO "$2" "$1"
	elif command -v uclient-fetch >/dev/null 2>&1; then uclient-fetch -qO "$2" "$1"
	else die "need curl, wget or uclient-fetch"
	fi
}
get() {
	fetch "$1" "$2" || die "cannot download $1 (on OpenWrt https needs: opkg install ca-bundle libustream-mbedtls)"
}

# unit FILE DIR: the service file of the release, or of its tag for a release made before they
# were assets.
unit() {
	fetch "$URL/$1" "$tmp/$1" 2>/dev/null || get "$RAW/$REF/dist/$2/$1" "$tmp/$1"
}

echo "Downloading $ASSET"
get "$URL/$ASSET" "$tmp/$ASSET"
get "$URL/SHA256SUMS" "$tmp/SHA256SUMS"
want=$(awk -v f="$ASSET" '$2 == f || $2 == "*" f {print $1}' "$tmp/SHA256SUMS")
[ -n "$want" ] || die "$ASSET is not in SHA256SUMS"
have=$(sha256sum "$tmp/$ASSET" | awk '{print $1}')
[ "$want" = "$have" ] || die "checksum mismatch for $ASSET"

chmod 755 "$tmp/$ASSET"
# A running binary cannot be overwritten in place (ETXTBSY); rename replaces it.
mv "$tmp/$ASSET" "$BIN.new" 2>/dev/null || cp "$tmp/$ASSET" "$BIN.new"
mv "$BIN.new" "$BIN"

mkdir -p "$CONFDIR"
CONF=$CONFDIR/config.yaml
if [ ! -e "$CONF" ]; then
	cat >"$CONF" <<'CONFIG'
inbounds:
  local:
    mixed:
      listen: 127.0.0.1:1080

outbounds:
  direct:
    direct:

route:
  final:
    outbound: direct
CONFIG
	echo "Created $CONF"
else
	echo "Kept existing $CONF"
fi
"$BIN" check -c "$CONF" || echo "warning: ours check failed for $CONF" >&2

if [ "$SERVICE" = y ]; then
	if [ "$INIT" = procd ]; then
		unit ours.init openwrt
		sed -e "s|^PROG=.*|PROG=$BIN|" -e "s|^CONF=.*|CONF=$CONF|" "$tmp/ours.init" >/etc/init.d/ours
		chmod 755 /etc/init.d/ours
		/etc/init.d/ours enable
		/etc/init.d/ours restart
	else
		unit ours.service systemd
		sed -e "s|/usr/local/bin/ours|$BIN|g" -e "s|/etc/ours/config.yaml|$CONF|g" \
			"$tmp/ours.service" >/etc/systemd/system/ours.service
		systemctl daemon-reload
		systemctl enable ours
		systemctl restart ours
	fi
fi

echo "Done. Installed $("$BIN" version 2>/dev/null | head -n 1)"
