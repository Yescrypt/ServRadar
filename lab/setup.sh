#!/bin/bash
# Makes a server full of problems on purpose, to see what ServerQalqon finds.
# For a throw-away virtual machine only (Ubuntu 24.04 or Debian 13, 3 GB RAM,
# 12 GB disk) that NOBODY can reach from the internet. See lab/README.md.
set -euo pipefail

[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
case $(hostname) in
serverqalqon-lab*) ;;
*) echo "The name of this machine does not begin with serverqalqon-lab. Nothing was done." >&2; exit 1 ;;
esac

export HOME=/root DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 COMPOSER_ALLOW_SUPERUSER=1 NEXT_TELEMETRY_DISABLED=1
step() { echo "=== $*"; }
service() { # service NAME FOLDER COMMAND...: a small unit that survives a reboot
	local name=$1 folder=$2
	shift 2
	printf '[Service]\nWorkingDirectory=%s\nExecStart=%s\nDynamicUser=yes\n[Install]\nWantedBy=multi-user.target\n' "$folder" "$*" >"/etc/systemd/system/$name.service"
	systemctl daemon-reload
	systemctl enable -q "$name"
	systemctl restart "$name"
}

step "programs of the system"
apt-get update -qq
# Without recommended packages: npm alone would bring hundreds.
apt-get install -y -qq --no-install-recommends nodejs npm composer php-cli php-xml php-curl php-mbstring unzip \
	python3-venv redis-server postgresql docker.io nginx ufw unattended-upgrades curl git >/dev/null
# On Debian 13 the command "docker" is a package of its own.
command -v docker >/dev/null || apt-get install -y -qq --no-install-recommends docker-cli >/dev/null

step "firewall: only SSH, the sites, the apps and Redis are open. 5432 is closed"
for port in 22 80 3000 8000 8001 6379; do ufw allow "$port/tcp" >/dev/null; done
ufw --force enable >/dev/null

step "1: a Next.js with a known critical hole"
mkdir -p /srv/lab-next/app
cd /srv/lab-next
cat >package.json <<'J'
{"name":"lab-next","private":true,"scripts":{"build":"next build"},"dependencies":{"next":"15.0.4","react":"19.0.0","react-dom":"19.0.0"}}
J
echo 'module.exports = { output: "standalone" }' >next.config.js
echo 'export default function Layout({ children }) { return <html><body>{children}</body></html> }' >app/layout.js
echo 'export default function Page() { return <p>lab</p> }' >app/page.js
npm install --no-audit --no-fund --loglevel=error
npm run build >/dev/null
chmod -R a+rX /srv/lab-next
service lab-next /srv/lab-next /usr/bin/node node_modules/next/dist/bin/next start -H 0.0.0.0 -p 3000

step "2: the same in Docker, standalone"
docker rm -f lab-next-docker >/dev/null 2>&1 || true
work=$(mktemp -d)
cp -R .next/standalone "$work/app"
printf 'FROM node:22-alpine\nWORKDIR /app\nCOPY app .\nENV HOSTNAME=0.0.0.0 PORT=3000\nCMD ["node","server.js"]\n' >"$work/Dockerfile"
docker build -q -t lab-next "$work" >/dev/null
rm -r "$work"
docker run -d --restart=always --name lab-next-docker -p 3001:3000 lab-next >/dev/null

step "3: an old Laravel"
if [ ! -d /srv/lab-laravel ]; then
	composer config -g audit.block-insecure false 2>/dev/null || true
	composer create-project -q --no-interaction --no-scripts --no-dev --ignore-platform-reqs laravel/laravel:8.6.12 /srv/lab-laravel
fi
chmod -R a+rX /srv/lab-laravel
service lab-laravel /srv/lab-laravel /usr/bin/php -S 0.0.0.0:8000 -t public

step "4: a Django without support"
mkdir -p /srv/lab-django
cd /srv/lab-django
[ -d venv ] || python3 -m venv venv
venv/bin/pip install -q Django==5.0.14 gunicorn
echo 'Django==5.0.14' >requirements.txt
[ -f manage.py ] || venv/bin/django-admin startproject shop .
chmod -R a+rX /srv/lab-django
service lab-django /srv/lab-django /srv/lab-django/venv/bin/gunicorn -b 0.0.0.0:8001 shop.wsgi

step "5: Redis for everybody"
sed -i 's/^bind .*/bind 0.0.0.0/; s/^protected-mode .*/protected-mode no/' /etc/redis/redis.conf
systemctl restart redis-server

step "6: PostgreSQL in Docker, closed in UFW but still open. And one on 127.0.0.1, which is fine"
sed -i 's/^port = .*/port = 5433/' /etc/postgresql/*/main/postgresql.conf
systemctl restart postgresql
docker rm -f lab-postgres >/dev/null 2>&1 || true
docker run -d --restart=always --name lab-postgres -p 5432:5432 -e POSTGRES_PASSWORD=lab postgres:17-alpine >/dev/null

step "7: SSH says no password in one file and yes in another"
echo 'PasswordAuthentication yes' >/etc/ssh/sshd_config.d/10-lab.conf
echo 'PasswordAuthentication no' >/etc/ssh/sshd_config.d/90-lab.conf
sshd -t
systemctl reload ssh

step "8: a site with open secret files, and one that answers 200 to everything"
mkdir -p /var/www/lab-shop/.git /var/www/lab-spa
echo 'ref: refs/heads/main' >/var/www/lab-shop/.git/HEAD
printf 'APP_KEY=LAB-SECRET-MARKER-1\nDB_PASSWORD=LAB-SECRET-MARKER-2\n' >/var/www/lab-shop/.env
echo '<p>lab</p>' | tee /var/www/lab-shop/index.html >/var/www/lab-spa/index.html
cat >/etc/nginx/sites-enabled/lab <<'N'
server { listen 80; server_name shop.lab; root /var/www/lab-shop; }
server { listen 80; server_name spa.lab; root /var/www/lab-spa; location / { try_files /index.html =404; } }
N
nginx -t 2>/dev/null
systemctl restart nginx

step "9: automatic updates are off"
echo 'APT::Periodic::Unattended-Upgrade "0";' >/etc/apt/apt.conf.d/99lab

step "a hole in a package that is only for development"
mkdir -p /srv/lab-dev
cd /srv/lab-dev
echo '{"name":"lab-dev","private":true,"devDependencies":{"lodash":"4.17.15"}}' >package.json
npm install --no-audit --no-fund --loglevel=error

step "10: nginx gets new files but is not restarted"
printf '#!/bin/sh\nexit 101\n' >/usr/sbin/policy-rc.d
chmod 0755 /usr/sbin/policy-rc.d
apt-get install -y -qq --reinstall "$(dpkg -S /usr/sbin/nginx | cut -d: -f1)" >/dev/null 2>&1
rm /usr/sbin/policy-rc.d

sleep 5
systemctl is-active lab-next lab-laravel lab-django redis-server nginx postgresql docker
docker ps --format '{{.Names}} {{.Status}}'
echo "Ready. Now install ServerQalqon and run: sudo lab/check.py"
