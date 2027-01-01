# Inserted into preinst, postinst and postrm by build-deb.sh.
comment='ServRadar service'

user_is_ours() {
	[ "$(getent passwd servradar | cut -d: -f5)" = "$comment" ]
}

refuse() {
	echo "servradar: $*" >&2
	echo "servradar: installation stopped." >&2
	exit 1
}

# The group servradar opens the collector socket, so nobody else may be in it.
check_user() {
	group=$(getent group servradar || true)
	if ! getent passwd servradar >/dev/null; then
		[ -z "$group" ] || refuse "a group 'servradar' already exists without the user of this package."
		return 0
	fi
	user_is_ours || refuse "a user 'servradar' already exists and was not created by this package."
	[ "$(id -u servradar)" != 0 ] || refuse "the user 'servradar' has UID 0."
	[ "$(id -gn servradar)" = servradar ] && [ "$(id -Gn servradar)" = servradar ] ||
		refuse "the user 'servradar' must be in the group 'servradar' and in no other."
	members=$(echo "$group" | cut -d: -f4)
	[ -z "$members" ] || [ "$members" = servradar ] || refuse "other users are in the group 'servradar': $members"
	gid=$(id -g servradar)
	others=$(getent passwd | awk -F: -v gid="$gid" '$4 == gid && $1 != "servradar" { print $1 }')
	[ -z "$others" ] || refuse "other users have 'servradar' as their group: $others"
}

# Never follows a link: root would change whatever the link points to.
check_folder() {
	[ ! -L "$1" ] || refuse "$1 is a symbolic link."
	[ ! -e "$1" ] || [ -d "$1" ] || refuse "$1 is not a folder."
}

check_folders() {
	# The same rule as "servradar setup": owned by root, writable by nobody else.
	dir=/etc/servradar
	check_folder "$dir"
	if [ -d "$dir" ]; then
		[ "$(stat -c %u "$dir")" = 0 ] || refuse "$dir does not belong to root."
		[ -z "$(find "$dir" -maxdepth 0 -perm /022)" ] || refuse "others can write into $dir."
	fi
	dir=/var/lib/servradar
	check_folder "$dir"
	if [ -d "$dir" ]; then
		[ "$(stat -c %U "$dir")" = servradar ] || refuse "$dir does not belong to the user 'servradar'."
	fi
}
