# Inserted into preinst, postinst and postrm by build-deb.sh.
comment='ServerQalqon service'

user_is_ours() {
	[ "$(getent passwd serverqalqon | cut -d: -f5)" = "$comment" ]
}

refuse() {
	echo "serverqalqon: $*" >&2
	echo "serverqalqon: installation stopped." >&2
	exit 1
}

# The group serverqalqon opens the collector socket, so nobody else may be in it.
check_user() {
	group=$(getent group serverqalqon || true)
	if ! getent passwd serverqalqon >/dev/null; then
		[ -z "$group" ] || refuse "a group 'serverqalqon' already exists without the user of this package."
		return 0
	fi
	user_is_ours || refuse "a user 'serverqalqon' already exists and was not created by this package."
	[ "$(id -u serverqalqon)" != 0 ] || refuse "the user 'serverqalqon' has UID 0."
	[ "$(id -gn serverqalqon)" = serverqalqon ] && [ "$(id -Gn serverqalqon)" = serverqalqon ] ||
		refuse "the user 'serverqalqon' must be in the group 'serverqalqon' and in no other."
	members=$(echo "$group" | cut -d: -f4)
	[ -z "$members" ] || [ "$members" = serverqalqon ] || refuse "other users are in the group 'serverqalqon': $members"
	gid=$(id -g serverqalqon)
	others=$(getent passwd | awk -F: -v gid="$gid" '$4 == gid && $1 != "serverqalqon" { print $1 }')
	[ -z "$others" ] || refuse "other users have 'serverqalqon' as their group: $others"
}

# Never follows a link: root would change whatever the link points to.
check_folder() {
	[ ! -L "$1" ] || refuse "$1 is a symbolic link."
	[ ! -e "$1" ] || [ -d "$1" ] || refuse "$1 is not a folder."
}

check_folders() {
	# The same rule as "serverqalqon setup": owned by root, writable by nobody else.
	dir=/etc/serverqalqon
	check_folder "$dir"
	if [ -d "$dir" ]; then
		[ "$(stat -c %u "$dir")" = 0 ] || refuse "$dir does not belong to root."
		[ -z "$(find "$dir" -maxdepth 0 -perm /022)" ] || refuse "others can write into $dir."
	fi
	dir=/var/lib/serverqalqon
	check_folder "$dir"
	if [ -d "$dir" ]; then
		[ "$(stat -c %U "$dir")" = serverqalqon ] || refuse "$dir does not belong to the user 'serverqalqon'."
	fi
}
