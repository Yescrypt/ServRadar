#!/bin/sh
# ServerQalqon: https://github.com/Yescrypt/ServerQalqon
# Copyright (c) 2026/2027 Omadbek Xusanboyev (oultris). MIT License.
#
# One-line installer for Ubuntu 22.04+ and Debian 12+:
#
#   curl -fsSL https://raw.githubusercontent.com/Yescrypt/ServerQalqon/main/install.sh | sh
#
# It downloads one fixed release, checks the signature of SHA256SUMS and then the
# hash of the package, and gives the package to apt. It has no options, and no
# check can be skipped. Running it again updates: settings, token and data stay.
#
# This file works alone, so its texts are here and not in locales/.

set -eu

# Everything is inside functions and the last line starts it, so a download that
# was cut in the middle does nothing.

# The version is fixed here and never asked from the network: otherwise somebody
# could offer an old release, with a correct signature, as the newest one.
# Both values are changed by hand at a release, see docs/RELEASE.md.
release() {
	VERSION=''
	PUBLIC_KEY=''
}

# t prints the text in the chosen language, or in both before the choice.
t() {
	case $UI in
	uz) printf '%s' "$1" ;;
	en) printf '%s' "$2" ;;
	*) printf '%s / %s' "$1" "$2" ;;
	esac
}

say() { printf '%s\n' "$(t "$1" "$2")"; }
step() { printf '\n%s[%s/3]%s %s\n' "$CYAN" "$1" "$RESET" "$(t "$2" "$3")"; }
ok() { printf '      %s✓%s %s\n' "$GREEN" "$RESET" "$(t "$1" "$2")"; }

die() {
	spin_stop
	printf '\n%s%s%s %s\n\n' "$RED" "$(t "ServerQalqon o'rnatilmadi:" 'ServerQalqon was NOT installed:')" "$RESET" "$(t "$1" "$2")" >&2
	exit 1
}

need() {
	command -v "$1" >/dev/null 2>&1 || die "'$1' dasturi topilmadi." "'$1' is required but not installed."
}

colors() {
	BOLD='' DIM='' RESET='' CYAN='' GREEN='' RED=''
	if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
		BOLD=$(printf '\033[1m') DIM=$(printf '\033[2m') RESET=$(printf '\033[0m')
		CYAN=$(printf '\033[1;96m') GREEN=$(printf '\033[1;92m') RED=$(printf '\033[1;91m')
	fi
}

banner() {
	# Without UTF-8 the blocks would be a mess.
	case ${LC_ALL:-${LC_CTYPE:-${LANG:-}}} in
	*[Uu][Tt][Ff]*)
		printf '\n%s' "$CYAN"
		cat <<'ART'
  ███████╗███████╗██████╗ ██╗   ██╗███████╗██████╗
  ██╔════╝██╔════╝██╔══██╗██║   ██║██╔════╝██╔══██╗
  ███████╗█████╗  ██████╔╝██║   ██║█████╗  ██████╔╝
  ╚════██║██╔══╝  ██╔══██╗╚██╗ ██╔╝██╔══╝  ██╔══██╗
  ███████║███████╗██║  ██║ ╚████╔╝ ███████╗██║  ██║
  ╚══════╝╚══════╝╚═╝  ╚═╝  ╚═══╝  ╚══════╝╚═╝  ╚═╝
ART
		printf '%s' "$GREEN"
		cat <<'ART'
   ██████╗  █████╗ ██╗      ██████╗  ██████╗ ███╗   ██╗
  ██╔═══██╗██╔══██╗██║     ██╔═══██╗██╔═══██╗████╗  ██║
  ██║   ██║███████║██║     ██║   ██║██║   ██║██╔██╗ ██║
  ██║▄▄ ██║██╔══██║██║     ██║▄▄ ██║██║   ██║██║╚██╗██║
  ╚██████╔╝██║  ██║███████╗╚██████╔╝╚██████╔╝██║ ╚████║
   ╚══▀▀═╝ ╚═╝  ╚═╝╚══════╝ ╚══▀▀═╝  ╚═════╝ ╚═╝  ╚═══╝
ART
		;;
	*) printf '\n  %s=== ServerQalqon ===\n' "$CYAN" ;;
	esac
	printf '%s\n  %s%s%s\n' "$RESET" "$BOLD" 'Eskirmasin, begona bexabar kirmasin. / Never outdated, never unwatched.' "$RESET"
	printf '  %sby Omadbek Xusanboyev (oultris) | MIT | https://github.com/%s%s\n\n' "$DIM" "$REPO" "$RESET"
}

# With "curl | sh" the standard input is the script, so answers come from the terminal.
ask() {
	printf '%s\n%sSQ>%s ' "$1" "$CYAN" "$RESET"
	IFS= read -r ANSWER </dev/tty || ANSWER=''
}

# A command runs in front and the sign that it runs turns behind it, so Ctrl+C
# still reaches the command.
spin() {
	[ -n "$CYAN" ] || {
		printf '      %s\n' "$(t "$1" "$2")"
		return 0
	}
	text=$(t "$1" "$2")
	(
		trap 'exit 0' TERM
		while kill -0 $$ 2>/dev/null; do
			for sign in "|" "/" "-" "\\"; do
				printf '\r      %s%s%s %s' "$CYAN" "$sign" "$RESET" "$text"
				sleep 0.1
			done
		done
	) &
	SPIN=$!
}

spin_stop() {
	[ -n "$SPIN" ] || return 0
	kill "$SPIN" 2>/dev/null || :
	wait "$SPIN" 2>/dev/null || :
	SPIN=''
	printf '\r\033[K'
}

clean_up() {
	spin_stop
	[ -z "$WORK" ] || rm -rf "$WORK"
}

choose_language() {
	tries=0
	while [ -z "$UI" ]; do
		[ "$tries" -lt 5 ] || die "juda ko'p xato javob." 'too many wrong answers.'
		tries=$((tries + 1))
		printf "%sTilni tanlang / Choose a language%s\n  1) O'zbekcha\n  2) English\n" "$BOLD" "$RESET"
		ask '1 yoki/or 2:'
		case $ANSWER in
		1) UI=uz ;;
		2) UI=en ;;
		esac
	done
}

os_value() { (
	# shellcheck source=/dev/null
	. /etc/os-release
	eval "printf '%s' \"\${$1:-}\""
); }

check_system() {
	[ -r /etc/os-release ] || die "bu Ubuntu yoki Debian emas." 'this is not Ubuntu or Debian.'
	os=$(os_value ID)
	major=$(os_value VERSION_ID)
	major=${major%%.*}
	case $os in
	ubuntu) oldest=22 ;;
	debian) oldest=12 ;;
	*) die "ServerQalqon faqat Ubuntu va Debian'da ishlaydi, bu yerda: $os." "ServerQalqon works only on Ubuntu and Debian, this is: $os." ;;
	esac
	case $major in
	'') ;; # Debian testing has no number and is newer than what we need
	*[!0-9]*) die "tizim versiyasi tushunarsiz: $major." "cannot read the version of the system: $major." ;;
	*) [ "$major" -ge "$oldest" ] || die "tizim juda eski. Ubuntu 22.04 yoki Debian 12 dan yangisi kerak." 'the system is too old. Ubuntu 22.04 or Debian 12 or newer is needed.' ;;
	esac
	[ -d /run/systemd/system ] || die "systemd topilmadi, ServerQalqon unsiz ishlamaydi." 'systemd is not running, ServerQalqon needs it.'

	for program in curl openssl awk sha256sum mktemp dpkg apt-get systemctl; do need "$program"; done
	ARCH=$(dpkg --print-architecture)
	case $ARCH in
	amd64 | arm64) ;;
	*) die "bu protsessor qo'llanmaydi: $ARCH (amd64 yoki arm64 kerak)." "this CPU is not supported: $ARCH (amd64 or arm64 is needed)." ;;
	esac
	case $(openssl version) in
	'OpenSSL '[012].*) die "OpenSSL juda eski, 3.0 yoki yangisi kerak." 'OpenSSL is too old, 3.0 or newer is needed.' ;;
	'OpenSSL '*) ;;
	*) die "OpenSSL topilmadi, uning o'rnida boshqa dastur bor." 'this is not OpenSSL but another program with its name.' ;;
	esac

	SUDO=''
	if [ "$(id -u)" -ne 0 ]; then
		command -v sudo >/dev/null 2>&1 || die "sudo topilmadi. root bo'lib kiring va qaytadan boshlang." 'sudo is not installed. Log in as root and start again.'
		SUDO=sudo
	fi
}

# setup enables the bot at its very end, so this is false after a broken setup.
is_set_up() { systemctl is-enabled --quiet serverqalqon-bot.service 2>/dev/null; }

show_plan() {
	printf '\n%s%s %s (%s, %s)%s\n\n' "$BOLD" "$(t "O'rnatiladi: ServerQalqon" 'To be installed: ServerQalqon')" "$VERSION" "$os" "$ARCH" "$RESET"
	if [ "$UI" = uz ]; then
		cat <<'PLAN'
  /usr/bin/serverqalqon        dastur
  /usr/lib/systemd/system/     5 ta servis fayli (serverqalqon-*)
  /etc/serverqalqon/           sozlama va bot tokeni (token faylini faqat root o'qiydi)
  /var/lib/serverqalqon/       baza
  /run/serverqalqon/           ikki qism orasidagi aloqa

  Internetga chiqadigan qism root emas: unga "serverqalqon" degan alohida,
  parolsiz user ochiladi. Kichik ikkinchi qism root bo'lib ishlaydi, faqat
  o'qiydi va internetga chiqmaydi.
  Serveringizdagi boshqa dastur va sozlamalar o'zgarmaydi. IP bloklash o'chiq
  turadi, uni keyin faqat o'zingiz yoqasiz.

PLAN
	else
		cat <<'PLAN'
  /usr/bin/serverqalqon        the program
  /usr/lib/systemd/system/     5 service files (serverqalqon-*)
  /etc/serverqalqon/           settings and the bot token (only root can read its file)
  /var/lib/serverqalqon/       database
  /run/serverqalqon/           how the two parts talk

  The part that uses the internet is not root: it gets a user of its own,
  "serverqalqon", without a password. A small second part runs as root, only reads
  and does not use the internet.
  Other programs and settings of your server stay as they are. Blocking of IP
  addresses is off, only you can switch it on later.

PLAN
	fi
	if is_set_up; then
		say "ServerQalqon bu serverda bor. U yangilanadi, sozlama, token va baza saqlanadi." \
			'ServerQalqon is already here. It will be updated, settings, token and database stay.'
	fi
	ask "$(t 'Davom etamizmi? [y/N]' 'Continue? [y/N]')"
	case $ANSWER in
	y | Y | yes | ha | Ha) ;;
	*)
		say "To'xtatildi. Hech narsa o'zgarmadi." 'Stopped. Nothing was changed.'
		exit 0
		;;
	esac
}

download() {
	curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 300 --retry 2 \
		--max-filesize 104857600 -o "$WORK/$1" "https://github.com/$REPO/releases/download/v$VERSION/$1" ||
		die "$1 yuklab olinmadi. Serverning internetini tekshiring." "could not download $1. Check the internet connection of the server."
}

download_and_check() {
	step 1 'Yuklab olish va tekshirish' 'Downloading and checking'
	PACKAGE=serverqalqon_${VERSION}_$ARCH.deb
	WORK=$(mktemp -d "${TMPDIR:-/tmp}/serverqalqon-install.XXXXXXXXXX")
	spin 'Imzo yuklanmoqda...' 'Downloading the signature...'
	download SHA256SUMS
	download SHA256SUMS.sig
	spin_stop
	PEM=$(printf -- '-----BEGIN PUBLIC KEY-----\n%s\n-----END PUBLIC KEY-----' "$PUBLIC_KEY")
	printf '%s\n' "$PEM" >"$WORK/pub.pem"
	openssl pkeyutl -verify -pubin -inkey "$WORK/pub.pem" -rawin \
		-in "$WORK/SHA256SUMS" -sigfile "$WORK/SHA256SUMS.sig" >/dev/null 2>&1 ||
		die "SHA256SUMS imzosi noto'g'ri. Fayllar almashtirilgan bo'lishi mumkin." 'the signature of SHA256SUMS is wrong. Somebody may have changed the files.'
	ok "imzo to'g'ri" 'the signature is correct'

	HASH=$(awk -v name="$PACKAGE" '$2 == name { print $1 }' "$WORK/SHA256SUMS")
	case $HASH in
	'' | *[!0-9a-f]*) die "imzolangan ro'yxatda $PACKAGE yo'q." "the signed list does not have $PACKAGE." ;;
	esac
	spin 'Paket yuklanmoqda...' 'Downloading the package...'
	download "$PACKAGE"
	spin_stop
	printf '%s  %s\n' "$HASH" "$WORK/$PACKAGE" | sha256sum -c --status ||
		die "$PACKAGE fayli buzilgan yoki almashtirilgan." "$PACKAGE is damaged or was changed."
	ok "$PACKAGE: hash to'g'ri" "$PACKAGE: the hash is correct"
}

# Root trusts nothing from the folder of the user: every program of that user can
# change it after our check. So root copies the three files, checks the signature
# and the hash of its own copies and installs only those. The key and the name come
# as arguments. The package is opened for reading at the very end, because apt
# reads it as the user _apt.
# needrestart is switched off, or it may restart other services of the server.
# shellcheck disable=SC2016 # the inner shell expands the variables
AS_ROOT='
set -eu
umask 077
copy=$(mktemp -d /tmp/serverqalqon-root.XXXXXXXXXX)
trap "rm -rf \"$copy\"" EXIT
trap "exit 130" INT TERM HUP
for file in SHA256SUMS SHA256SUMS.sig "$2"; do cp -- "$1/$file" "$copy/$file"; done
cd "$copy"
printf "%s\n" "$3" >pub.pem
openssl pkeyutl -verify -pubin -inkey pub.pem -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig >/dev/null 2>&1 || exit 42
awk -v name="$2" "\$2 == name" SHA256SUMS >wanted
[ "$(wc -l <wanted)" -eq 1 ] || exit 42
sha256sum -c --status wanted || exit 42
chmod 0644 "$2"
chmod 0755 "$copy"
DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 apt-get install -y -o DPkg::Lock::Timeout=300 "$copy/$2" </dev/null
'

install_package() {
	step 2 "O'rnatish" 'Installing'
	if [ -n "$SUDO" ]; then
		say "      Endi sudo parol so'rashi mumkin: paketni o'rnatish va servislarni yoqish uchun root kerak." \
			'      sudo may ask for your password now: root is needed to install the package and start the services.'
	fi
	# The password is asked before the sign turns. Where sudo asks every time,
	# nothing turns, or its question could not be read.
	hidden=yes
	if [ -n "$SUDO" ] && ! sudo -n true 2>/dev/null; then
		sudo -v || die "sudo ruxsat bermadi." 'sudo did not allow it.'
		sudo -n true 2>/dev/null || hidden=''
	fi
	status=0
	if [ -n "$hidden" ]; then
		spin "Paket o'rnatilmoqda, bir daqiqacha..." 'Installing the package, about a minute...'
		$SUDO sh -c "$AS_ROOT" sh "$WORK" "$PACKAGE" "$PEM" </dev/null >"$WORK/log" 2>&1 || status=$?
		spin_stop
		[ "$status" = 0 ] || tail -n 40 "$WORK/log" >&2
	else
		$SUDO sh -c "$AS_ROOT" sh "$WORK" "$PACKAGE" "$PEM" </dev/null || status=$?
	fi
	case $status in
	0) ;;
	42) die "fayllar tekshiruvdan keyin almashtirilgan." 'the files were changed after the check.' ;;
	*) die "apt paketni o'rnatmadi, sababi yuqorida." 'apt did not install the package, the reason is above.' ;;
	esac
	ok "ServerQalqon $VERSION o'rnatildi" "ServerQalqon $VERSION is installed"
}

set_up() {
	if is_set_up; then
		step 3 "Sozlama saqlandi, hech narsa so'ralmaydi" 'The settings were kept, there is nothing to ask'
		return
	fi
	step 3 'Sozlash' 'Setting up'
	$SUDO serverqalqon setup --lang "$UI" </dev/tty ||
		unfinished "Dastur o'rnatildi, lekin sozlanmadi. Davom ettirish:" 'The program is installed but not set up. To go on:' 'sudo serverqalqon setup'
}

unfinished() {
	printf '\n%s%s%s %s\n\n' "$RED" "$(t "$1" "$2")" "$RESET" "$3" >&2
	exit 1
}

# "Ready" would be a lie if the bot does not run: nobody would watch the server.
check_running() {
	spin 'Bot tekshirilmoqda...' 'Checking that the bot runs...'
	sleep 3 # a bot that fails does it at once
	spin_stop
	for unit in serverqalqon-bot.service serverqalqon-collector.socket; do
		systemctl is-active --quiet "$unit" || unfinished "ServerQalqon o'rnatildi, lekin ishlamayapti. Yoqish:" 'ServerQalqon is installed but does not run. Start it:' \
			'sudo systemctl restart serverqalqon-collector.socket serverqalqon-bot; systemctl status serverqalqon-bot'
	done
}

finish() {
	line="${DIM}────────────────────────────────────────────────────────────${RESET}"
	printf '\n%s\n  %s✔ %s%s\n\n' "$line" "$GREEN" "$(t 'ServerQalqon tayyor.' 'ServerQalqon is ready.')" "$RESET"
	row 'Telegram:' 'Telegram:' "$(t "/yordam - hamma buyruqlar" '/help - all commands')"
	row 'Holat:' 'Status:' 'systemctl status serverqalqon-bot'
	row 'Loglar:' 'Logs:' 'sudo journalctl -u serverqalqon-bot'
	row 'Yangi kod:' 'New code:' 'sudo serverqalqon setup --new-code'
	row 'IP bloklash:' 'Block IPs:' 'sudo serverqalqon setup --blocking on'
	row 'Yangilash:' 'Update:' "$(t "shu o'rnatish buyrug'ini qayta ishga tushiring" 'run the same install command again')"
	row "O'chirish:" 'Remove:' 'sudo apt purge serverqalqon'
	printf '\n  %s\n%s\n\n' "$(t "O'chirgandan keyin @BotFather'da /revoke qiling: token Telegram'da ishlayveradi." \
		'After removing, use /revoke in @BotFather: the token still works in Telegram.')" "$line"
}

row() { printf '  %s%-12s%s %s\n' "$BOLD" "$(t "$1" "$2")" "$RESET" "$3"; }

main() {
	# After "su" the path of root has no sbin. And no program of ours may come
	# from a folder of the user.
	PATH=/usr/sbin:/usr/bin:/sbin:/bin
	export PATH
	umask 077
	REPO=Yescrypt/ServerQalqon
	UI='' WORK='' SPIN=''
	trap clean_up EXIT
	trap 'exit 130' INT TERM HUP
	colors
	release
	banner
	# A subshell: in some shells a failed redirection ends the whole script.
	(: </dev/tty) 2>/dev/null || die "terminal topilmadi, savol berib bo'lmaydi." 'there is no terminal to ask questions in.'
	choose_language
	if [ -z "$VERSION" ] || [ -z "$PUBLIC_KEY" ]; then
		die "birinchi reliz hali chiqmagan." 'there is no release yet.'
	fi
	check_system
	show_plan
	download_and_check
	install_package
	set_up
	check_running
	finish
}

main "$@"
