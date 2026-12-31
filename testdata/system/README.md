# Output of the system programs

Real output of `ubuntu:22.04`, `ubuntu:24.04` and `debian:13`; nginx is installed from the
nginx.org repository in 22.04 and Debian 13.

- `os-release`: `/etc/os-release`
- `dpkg-query.txt`: `dpkg-query -W -f '${Package}\t${Version}\t${source:Package}\t${source:Version}\t${db:Status-Status}\n'`
- `apt-get-s.txt`, `apt-get-s.err`: stdout and stderr of `apt-get -s dist-upgrade`
- `apt-cache-policy.txt`: `apt-cache policy` of some packages
- `apt-cache-policy-all.txt` (24.04 only): `apt-cache policy` without arguments
- `apt-config.txt`: `apt-config dump`
- `periodic.txt` (24.04 only): the folder `/var/lib/apt/periodic`
