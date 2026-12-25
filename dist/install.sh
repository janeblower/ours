#!/bin/sh
# Interactive installer for ours: curl -fsSL https://janeblower.github.io/ours/install.sh | sh
# The body is a function called on the last line: a download cut short runs nothing.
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
  --force           install even if the new binary rejects the existing configuration
  --uninstall       remove the binary and the service (keeps the configuration)
  --purge           with --uninstall: remove the configuration directory too
  --help
USAGE
}

main() {
YES=0 UNINSTALL=0 PURGE=0 FORCE=0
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
	--force) FORCE=1 ;;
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
		rm -f /etc/systemd/system/ours.service /etc/systemd/system/ours.service.d/netns.conf
		rmdir /etc/systemd/system/ours.service.d 2>/dev/null || true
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
# The paths go into the service files through sed and onto a command line.
for path in "$BIN" "$CONFDIR"; do
	case $path in
	/*) ;;
	*) die "$path: give an absolute path" ;;
	esac
	case $path in
	*[!A-Za-z0-9/._-]*) die "$path: use letters, digits and / . _ - only" ;;
	esac
done
CONF=$CONFDIR/config.yaml

# Free space where the binary goes: a router's overlay is often a few MB. UPX only when the plain
# binary (16 MB) does not fit: unpacked, it holds 6-7 MB of memory the kernel cannot reclaim.
bindir=$(dirname "$BIN")
mkdir -p "$bindir"
free_kb=$(df -Pk "$bindir" | awk 'NR==2 {print $4}')
if [ "${free_kb:-0}" -lt 20480 ]; then DEF_BUILD=upx; else DEF_BUILD=plain; fi
ask BUILD "Build (plain: 16 MB of disk; upx: 6 MB, but 7 MB more memory), ${free_kb:-?} KB free" "$DEF_BUILD"
case $BUILD in plain|upx) ;; *) die "build must be plain or upx" ;; esac

ask SERVICE "Install and enable the $INIT service at boot (y/n)" y
case $SERVICE in y|Y|yes) SERVICE=y ;; *) SERVICE=n ;; esac
if [ "$SERVICE" = y ] && [ "$INIT" = systemd ] && ! command -v systemctl >/dev/null 2>&1; then
	die "no systemctl here: install with --no-service and start ours by the system's own means"
fi

ASSET=ours-$ARCH-linux
if [ "$BUILD" = upx ]; then ASSET=$ASSET-upx; fi
if [ "$VERSION" = latest ]; then
	URL=$RELEASES/latest/download
	# Only for a release that does not carry the service files yet.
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

if [ "$INIT" = procd ]; then UNIT=/etc/init.d/ours; else UNIT=/etc/systemd/system/ours.service; fi
tmp=$(mktemp -d)
new="$BIN.new $UNIT.new" script=$UNIT # $new: written first, removed unless all of it is
trap 'rm -rf "$tmp"; if [ -n "$new" ]; then rm -f $new; echo "error: nothing was installed" >&2; fi' EXIT
# Exit, not go on: the name in /tmp is free for anyone once the directory is removed.
trap 'exit 1' HUP INT PIPE TERM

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

echo "Downloading $ASSET"
get "$URL/$ASSET" "$tmp/$ASSET"
get "$URL/SHA256SUMS" "$tmp/SHA256SUMS"
want=$(awk -v f="$ASSET" '$2 == f || $2 == "*" f {print $1}' "$tmp/SHA256SUMS")
[ -n "$want" ] || die "$ASSET is not in SHA256SUMS"
have=$(sha256sum "$tmp/$ASSET" | awk '{print $1}')
[ "$want" = "$have" ] || die "checksum mismatch for $ASSET"

chmod 755 "$tmp/$ASSET"
if [ "$SERVICE" = y ] && grep -Eq "^[^#]*procd_[a-z]*_param[[:space:]\"']+(command[^#]*[[:space:]\"'/])?env[[:space:]\"']|^[[:space:]]*[A-Za-z]*Environment[A-Za-z]*[[:space:]]*=" "$UNIT" 2>/dev/null; then
	[ "$FORCE" = 1 ] || die "$UNIT sets variables for the service, and the update writes it anew: move them to $CONFDIR/env (OpenWrt) or a drop-in (systemctl edit ours) (--force goes on without them)"
	mkdir -p "$CONFDIR"
	old=$(mktemp "$CONFDIR/${UNIT##*/}.old.XXXXXX")
	new="$new $old"
	cat "$UNIT" >"$old"
	echo "warning: the service loses the variables set in $UNIT, kept as $old" >&2
fi
if [ "$SERVICE$INIT" = yprocd ]; then
	service_file ours.init dist/openwrt
	script=$UNIT.new
	sed -e "s|^PROG=.*|PROG=$BIN|" -e "s|^CONF=.*|CONF=$CONF|" "$tmp/ours.init" >"$script"
	chmod 755 "$script"
	[ "$FORCE" = 1 ] || [ ! -e "$CONFDIR/env" ] || reads_env || die "the init script of $VERSION does not read $CONFDIR/env (--force installs it anyway)"
fi
# An update is checked before it replaces anything: a binary that refuses the configuration
# would only restart and fail, with the old one gone.
# Asked once: with $BIN a symbolic link, the service does not run what replaces it.
if service_environ; then seen=1; else seen=0; fi
if [ -e "$CONF" ] && ! check_as_service "$tmp/$ASSET"; then
	if [ "$seen" = 0 ] && ! reads_env; then
		echo "note: the ours service is not running $BIN as root: the \${NAME} values it is given were not seen" >&2
	fi
	[ "$FORCE" = 1 ] || die "the new binary rejects $CONF; nothing was changed (--force installs it anyway)"
	echo "warning: installing a binary that rejects $CONF (--force)" >&2
fi
# A running binary cannot be overwritten in place (ETXTBSY); rename replaces it.
mv "$tmp/$ASSET" "$BIN.new" 2>/dev/null || cp -p "$tmp/$ASSET" "$BIN.new"
# SELinux keeps the label of /tmp on what is moved from there, and would not run it as a service.
restorecon "$BIN.new" 2>/dev/null || true

# The configuration will hold passwords and keys: readable by root only.
umask 077
mkdir -p "$CONFDIR"
if [ ! -e "$CONF" ]; then
	new="$new $CONF"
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
check_as_service "$BIN.new" || echo "warning: ours check failed for $CONF" >&2
umask 022

if [ "$SERVICE" = y ]; then
	if [ "$INIT" = procd ]; then
		replace
		/etc/init.d/ours enable
		/etc/init.d/ours restart
		service_stays || die "installed, but the service does not keep running: see logread -e ours"
	else
		[ "$(readlink "$UNIT")" != /dev/null ] || die "the service is masked: systemctl unmask ours"
		service_file ours.service dist/systemd
		# netns needs CAP_SYS_ADMIN, which the unit leaves out; a drop-in outlives updates.
		dropin=/etc/systemd/system/ours.service.d/netns.conf
		if [ ! -e "$dropin" ] && grep -q netns "$CONF"; then
			mkdir -p "${dropin%/*}"
			new="$new $dropin"
			printf '[Service]\nCapabilityBoundingSet=CAP_SYS_ADMIN\n' >"$dropin"
			echo "Added $dropin: the configuration uses netns, which needs CAP_SYS_ADMIN"
		fi
		sed -e "s|/usr/local/bin/ours|$BIN|g" -e "s|/etc/ours/config.yaml|$CONF|g" \
			-e "s|^ReadWritePaths=/etc/ours\$|ReadWritePaths=$CONFDIR|" \
			"$tmp/ours.service" >"$UNIT.new"
		replace
		systemctl daemon-reload
		systemctl enable ours
		systemctl restart ours
	fi
else
	replace
fi

echo "Done. Installed $("$BIN" version 2>/dev/null | head -n 1)"
echo "License: GPL-3.0-or-later, $URL/LICENSE; the third-party code in it: $URL/THIRD-PARTY-LICENSES-$ARCH.txt"
if ! grep -Eq "^[\"']?admin[\"']?[[:space:]]*:" "$CONF"; then
	case $SERVICE$INIT in
	yprocd) again='/etc/init.d/ours restart' ;;
	y*) again='systemctl restart ours' ;;
	*) again='start ours again' ;;
	esac
	echo "Dashboard is off. To turn it on:"
	echo "1. ours generate password-hash"
	echo "2. add admin.listen and admin.users to $CONF, then $again"
fi
}

# service_pid: the PID the service manager has for the service, empty when it does not run.
service_pid() {
	if [ "$INIT" = procd ]; then
		ubus call service list '{"name":"ours"}' 2>/dev/null |
			jsonfilter -e '@.ours.instances.*.pid' 2>/dev/null | head -n 1
	else
		systemctl show -p MainPID --value ours 2>/dev/null | grep -vx 0
	fi
}

# service_stays: whether one process of procd's service lasts 4 s, within 12 s: procd does not tell.
service_stays() {
	for _ in 1 2 3; do
		was=$(service_pid)
		sleep 4
		if [ -n "$was" ] && [ "$(service_pid)" = "$was" ]; then return 0; fi
	done
	return 1
}

# replace: puts what is written in its place. From here on the installer goes on to the end.
replace() {
	trap '' HUP INT PIPE TERM
	mv "$BIN.new" "$BIN"
	new=''
	[ "$SERVICE" = y ] || return 0
	mv "$UNIT.new" "$UNIT" || {
		rm -f "$UNIT.new"
		die "the update is half done: $BIN is replaced, $UNIT is not, and the service was not restarted. Run the installer again to finish it, once $UNIT can be replaced"
	}
}

# reads_env: whether there is an env file and the init script of the service reads it.
reads_env() { [ -e "$CONFDIR/env" ] && grep -qs '^env_run()' "$script"; }

# service_environ: the environment of the running service to $tmp/environ. Only of the process the
# service manager names, of root and running $BIN: anyone can start a process called ours.
service_environ() {
	pid=$(service_pid) || return 1
	[ -n "$pid" ] || return 1
	cat "/proc/$pid/environ" >"$tmp/environ" 2>/dev/null || return 1
	# Not the owner of /proc/PID: that is root for any process that is not dumpable.
	grep -q '^Uid:[[:space:]]*0[[:space:]]*0[[:space:]]' "/proc/$pid/status" 2>/dev/null || return 1
	exe=$(readlink "/proc/$pid/exe") || return 1
	[ "${exe% (deleted)}" = "$(readlink -f "$BIN")" ] || return 1
	# Still the service's: the PID was not another process's meanwhile.
	[ "$(service_pid)" = "$pid" ]
}

# check_as_service BIN: BIN's check of the configuration with the environment of the running
# service, when seen, added, so that the ${NAME} values the service is given count, not this
# shell's.
check_as_service() {
	if [ "$seen" = 1 ]; then
		# An entry without = would be a command to env. -s: by default xargs splits what is over
		# 128 KiB between several runs.
		# ENV and PS4 pass, a configuration may use them: only an interactive or tracing shell
		# reads them, and SHELLOPTS, which could make one trace, does not pass.
		# shellcheck disable=SC2016 # expanded by the inner shell
		xargs -0 -s 1000000 sh -c '
			bin=$1 conf=$2
			shift 2
			for var; do
				shift
				case $var in [A-Za-z_]*=*) ;; *) continue ;; esac
				case ${var%%=*} in
				*[!A-Za-z0-9_]* | LD_* | GLIBC_TUNABLES | GCONV_PATH | PATH | IFS | BASH_ENV | SHELLOPTS | BASHOPTS) ;;
				*) set -- "$@" "$var" ;;
				esac
			done
			exec env "$@" "$bin" check -c "$conf"' sh "$1" "$CONF" <"$tmp/environ"
	elif reads_env; then
		# shellcheck disable=SC1090
		(. "$script" && env_run "$1" check -c "$CONF")
	else
		"$1" check -c "$CONF"
	fi
}

# service_file NAME DIR: the service file of the release, checked against its SHA256SUMS; from the
# repository at that tag for a release that does not carry it yet.
service_file() {
	want=$(awk -v f="$1" '$2 == f || $2 == "*" f {print $1}' "$tmp/SHA256SUMS")
	if [ -z "$want" ]; then
		echo "warning: the release has no $1; taking it from $REF" >&2
		get "$RAW/$REF/$2/$1" "$tmp/$1"
		return
	fi
	get "$URL/$1" "$tmp/$1"
	[ "$want" = "$(sha256sum "$tmp/$1" | awk '{print $1}')" ] || die "checksum mismatch for $1"
}

main "$@"
