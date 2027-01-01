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
for path in /etc/serverqalqon /var/lib/serverqalqon /usr/bin/serverqalqon; do
	[ ! -e "$path" ] || die "$path exists, use a clean machine"
done
! getent passwd serverqalqon >/dev/null || die "the user serverqalqon exists, use a clean machine"
! getent group serverqalqon >/dev/null || die "the group serverqalqon exists, use a clean machine"

deb=$(realpath "$1")
export DEBIAN_FRONTEND=noninteractive

step() { echo "=== $*"; }
install_deb() { apt-get install -y "$@" "$deb" </dev/null; }
purge() { apt-get purge -y serverqalqon </dev/null; }
is() { # is "owner:group mode" path
	[ "$(stat -c '%U:%G %a' "$2")" = "$1" ] || die "$2 is $(stat -c '%U:%G %a' "$2"), want $1"
}

step "a foreign user stops the installation"
useradd --system --user-group serverqalqon
! install_deb || die "installed over a foreign user"
[ ! -e /usr/bin/serverqalqon ] && [ ! -e /etc/serverqalqon ] || die "something was installed"
purge || true
getent passwd serverqalqon >/dev/null || die "the foreign user was deleted"
userdel serverqalqon

step "a foreign group stops the installation"
groupadd --system serverqalqon
! install_deb || die "installed over a foreign group"
getent group serverqalqon >/dev/null || die "the foreign group was deleted"
groupdel serverqalqon

step "a foreign folder stops the installation and survives a purge"
mkdir /var/lib/serverqalqon
echo data >/var/lib/serverqalqon/foreign
! install_deb || die "installed over a foreign folder"
[ ! -e /usr/bin/serverqalqon ] || die "something was unpacked"
purge || true
[ -e /var/lib/serverqalqon/foreign ] || die "the foreign folder was deleted"
rm -r /var/lib/serverqalqon

step "first installation"
install_deb
serverqalqon version
is "root:root 755" /usr/bin/serverqalqon
is "root:serverqalqon 750" /etc/serverqalqon
is "serverqalqon:serverqalqon 700" /var/lib/serverqalqon
[ "$(getent passwd serverqalqon | cut -d: -f5-7)" = "ServerQalqon service:/nonexistent:/usr/sbin/nologin" ] ||
	die "wrong user: $(getent passwd serverqalqon)"
[ "$(id -Gn serverqalqon)" = serverqalqon ] || die "the user has other groups"
[ ! -e /nonexistent ] || die "a home folder was created"
for file in /usr/lib/systemd/system/serverqalqon-bot.service /usr/lib/systemd/system/serverqalqon-collector.service \
	/usr/lib/systemd/system/serverqalqon-collector.socket /usr/share/man/man8/serverqalqon.8.gz \
	/usr/share/doc/serverqalqon/config.toml.example /usr/share/doc/serverqalqon/copyright; do
	is "root:root 644" "$file"
done
for unit in serverqalqon-bot.service serverqalqon-collector.socket serverqalqon-collector.service; do
	# The collector is "static": only the socket starts it.
	[ "$(systemctl is-enabled "$unit")" != enabled ] || die "$unit is enabled before setup"
	! systemctl is-active --quiet "$unit" || die "$unit is running before setup"
done

step "reinstall after setup keeps settings and restarts the services"
echo 'server_name = "test-1"' >/etc/serverqalqon/config.toml
echo '1:not-a-real-token' >/etc/serverqalqon/token
chmod 600 /etc/serverqalqon/token
echo data >/var/lib/serverqalqon/keep
systemctl enable --now serverqalqon-collector.socket serverqalqon-bot.service
install_deb --reinstall
grep -q test-1 /etc/serverqalqon/config.toml || die "the settings changed"
systemctl is-enabled --quiet serverqalqon-bot.service || die "the bot is no longer enabled"
systemctl is-active --quiet serverqalqon-collector.socket || die "the socket is not running"

step "remove keeps the data"
apt-get remove -y serverqalqon </dev/null
[ ! -e /usr/bin/serverqalqon ] || die "the program is still there"
[ -e /etc/serverqalqon/config.toml ] && [ -e /var/lib/serverqalqon/keep ] || die "data was deleted"
getent passwd serverqalqon >/dev/null || die "the user was deleted"
! systemctl is-active --quiet serverqalqon-collector.socket || die "the socket is still running"

step "purge deletes everything, twice is fine"
install_deb
purge
dpkg --purge serverqalqon # apt does not know it any more
[ ! -e /etc/serverqalqon ] && [ ! -e /var/lib/serverqalqon ] || die "folders are left"
! getent passwd serverqalqon >/dev/null || die "the user is left"
! getent group serverqalqon >/dev/null || die "the group is left"
[ ! -L /etc/systemd/system/multi-user.target.wants/serverqalqon-bot.service ] || die "an enable link is left"

step "purge keeps a user that is not ours"
install_deb
usermod --comment "somebody else" serverqalqon
purge
getent passwd serverqalqon >/dev/null || die "a foreign user was deleted"
userdel serverqalqon

echo "test-deb: all passed"
