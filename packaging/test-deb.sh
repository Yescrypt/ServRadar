#!/bin/sh
# Installs, removes and purges the package on THIS machine. For CI and
# throw-away VMs only: it creates and deletes users and folders.
set -eu

die() {
	echo "test-deb: $*" >&2
	exit 1
}

[ $# -eq 1 ] || die "usage: test-deb.sh DEB"
[ "$(id -u)" = 0 ] || die "run as root"
[ "${CI:-}" = true ] || [ "${I_KNOW_THIS_CHANGES_THE_SYSTEM:-}" = 1 ] ||
	die "this changes the system; set I_KNOW_THIS_CHANGES_THE_SYSTEM=1 in a throw-away VM"
# The test purges, so it must never meet a real installation.
for path in /etc/servradar /var/lib/servradar /usr/bin/servradar; do
	[ ! -e "$path" ] || die "$path exists, use a clean machine"
done
! getent passwd servradar >/dev/null || die "the user servradar exists, use a clean machine"
! getent group servradar >/dev/null || die "the group servradar exists, use a clean machine"

deb=$(realpath "$1")
export DEBIAN_FRONTEND=noninteractive

step() { echo "=== $*"; }
install_deb() { apt-get install -y "$@" "$deb" </dev/null; }
purge() { apt-get purge -y servradar </dev/null; }
is() { # is "owner:group mode" path
	[ "$(stat -c '%U:%G %a' "$2")" = "$1" ] || die "$2 is $(stat -c '%U:%G %a' "$2"), want $1"
}

step "a foreign user stops the installation"
useradd --system --user-group servradar
! install_deb || die "installed over a foreign user"
[ ! -e /usr/bin/servradar ] && [ ! -e /etc/servradar ] || die "something was installed"
purge || true
getent passwd servradar >/dev/null || die "the foreign user was deleted"
userdel servradar

step "a foreign group stops the installation"
groupadd --system servradar
! install_deb || die "installed over a foreign group"
getent group servradar >/dev/null || die "the foreign group was deleted"
groupdel servradar

step "a foreign folder stops the installation and survives a purge"
mkdir /var/lib/servradar
echo data >/var/lib/servradar/foreign
! install_deb || die "installed over a foreign folder"
[ ! -e /usr/bin/servradar ] || die "something was unpacked"
purge || true
[ -e /var/lib/servradar/foreign ] || die "the foreign folder was deleted"
rm -r /var/lib/servradar

step "first installation"
install_deb
servradar version
is "root:root 755" /usr/bin/servradar
is "root:servradar 750" /etc/servradar
is "servradar:servradar 700" /var/lib/servradar
[ "$(getent passwd servradar | cut -d: -f5-7)" = "ServRadar service:/nonexistent:/usr/sbin/nologin" ] ||
	die "wrong user: $(getent passwd servradar)"
[ "$(id -Gn servradar)" = servradar ] || die "the user has other groups"
[ ! -e /nonexistent ] || die "a home folder was created"
for file in /usr/lib/systemd/system/servradar-bot.service /usr/lib/systemd/system/servradar-collector.service \
	/usr/lib/systemd/system/servradar-collector.socket /usr/share/man/man8/servradar.8.gz \
	/usr/share/doc/servradar/config.toml.example /usr/share/doc/servradar/copyright; do
	is "root:root 644" "$file"
done
for unit in servradar-bot.service servradar-collector.socket servradar-collector.service; do
	# The collector is "static": only the socket starts it.
	[ "$(systemctl is-enabled "$unit")" != enabled ] || die "$unit is enabled before setup"
	! systemctl is-active --quiet "$unit" || die "$unit is running before setup"
done

step "reinstall after setup keeps settings and restarts the services"
echo 'server_name = "test-1"' >/etc/servradar/config.toml
echo '1:not-a-real-token' >/etc/servradar/token
chmod 600 /etc/servradar/token
echo data >/var/lib/servradar/keep
systemctl enable --now servradar-collector.socket servradar-bot.service
install_deb --reinstall
grep -q test-1 /etc/servradar/config.toml || die "the settings changed"
systemctl is-enabled --quiet servradar-bot.service || die "the bot is no longer enabled"
systemctl is-active --quiet servradar-collector.socket || die "the socket is not running"

step "remove keeps the data"
apt-get remove -y servradar </dev/null
[ ! -e /usr/bin/servradar ] || die "the program is still there"
[ -e /etc/servradar/config.toml ] && [ -e /var/lib/servradar/keep ] || die "data was deleted"
getent passwd servradar >/dev/null || die "the user was deleted"
! systemctl is-active --quiet servradar-collector.socket || die "the socket is still running"

step "purge deletes everything, twice is fine"
install_deb
purge
dpkg --purge servradar # apt does not know it any more
[ ! -e /etc/servradar ] && [ ! -e /var/lib/servradar ] || die "folders are left"
! getent passwd servradar >/dev/null || die "the user is left"
! getent group servradar >/dev/null || die "the group is left"
[ ! -L /etc/systemd/system/multi-user.target.wants/servradar-bot.service ] || die "an enable link is left"

step "purge keeps a user that is not ours"
install_deb
usermod --comment "somebody else" servradar
purge
getent passwd servradar >/dev/null || die "a foreign user was deleted"
userdel servradar

echo "test-deb: all passed"
