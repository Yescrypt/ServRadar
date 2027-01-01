# ServerQalqon

[O'zbekcha](README.uz.md)

ServerQalqon finds what is outdated or left open on your Linux server and explains
it to you in Telegram, in plain words (Uzbek or English). You fix it, press
"done", and ServerQalqon checks again.

It looks at the packages of your projects and of the system, software that is no
longer supported, open ports, SSH settings and secret files that others can read.

A message looks like this:

> 🟡 **server-1**, score: **95** / 100
>
> 6 projects checked. **1 job** for you:
>
> 🟡 1. 63 security updates are waiting

## What it checks

- **Projects** in Node.js, PHP (Composer) and Python, also inside running Docker
  containers: packages with known holes, and versions without support.
- **The system** (Ubuntu, Debian): waiting security updates, automatic updates that
  are off, programs and the kernel that need a restart.
- **Open ports:** databases, panels and AI servers that everybody can reach, also
  the ones that Docker opens behind the back of UFW.
- **SSH settings** that allow passwords.
- **Secret files** such as `/.env` and `/.git` that your sites give to everybody.
- **Who got in**: a message at once when somebody logs in with SSH from a new place, in
  red after many wrong tries, and when a shell is connected to an address outside. One
  press shows the country, the provider and the whois data of the address.

## What it does not do

- It changes nothing: no updates, no edits of your settings or services. The one
  exception is off until you switch it on at the server: [blocking](#blocking-an-address).
- No cloud and no central server: your own bot, on your own server.
- No telemetry and no open port.
- Commands sent in Telegram are never run.
- It blocks nobody by itself. For that, use fail2ban beside it.

## Blocking an address

Off at first. To switch it on, at the server (it needs `nftables`):

```sh
sudo serverqalqon setup --blocking on
```

It asks for the addresses that you work from; those can never be blocked. Then the card
of an address in Telegram has buttons: block it for an hour, a day or a week, unblock
it, never block it. `/blocks` shows both lists, `/ip 203.0.113.5` opens any address.

- A block closes all ports, also those of Docker, for new connections from there. Who is
  already inside stays inside; the message says how to throw them out.
- It uses a table of its own in nftables and does not touch UFW, Docker or fail2ban.
- If you locked somebody out by mistake: `sudo serverqalqon blocking clear`, or
  `--blocking off`. Without SSH, use the console of your provider.

## Limits

- It will sometimes warn for nothing and sometimes miss something. We can make that
  rarer, not zero.
- Mistakes in your own code, such as an SQL injection, are not found. This does not
  replace a pentest.
- A score of 100 does not mean "the server is secure". It means "nothing was found
  where we looked".
- An attacker who is root can switch the bot off or lie to it. Logins that do not use
  OpenSSH, and shells that are hidden behind a pipe or a tunnel, are not seen.
- Bot chats in Telegram are not end-to-end encrypted.
- Not checked: Go, Ruby and Java projects, stopped containers, Podman, and Apache or
  Caddy sites for secret files. The full list is in
  [the security model](docs/SECURITY-MODEL.md#what-the-collector-may-miss).
- ServerQalqon has no certificate. In Uzbekistan, state bodies and critical information
  infrastructure must use certified protection tools (law O'RQ-764, article 19), so
  it is not meant for them.

## What leaves your server

| Where | What is sent |
|---|---|
| Your Telegram bot | the name you gave the server, names of projects, packages and containers, folders, port numbers, user names and addresses of those who logged in or tried to |
| OSV (osv.dev) | package names and versions |
| npm, PyPI, Packagist | the name of a package that needs an update, PyPI also its new version |
| EPSS (first.org) | CVE numbers |
| RIPEstat (ripe.net) | an address, only when you press its button |
| CISA KEV, endoflife.date, GitHub | nothing, a list is downloaded |

Names of private packages can be kept at home with `private_scopes` in the settings.
Never written into a message or a request: passwords, file contents, the server's
address. But like every website, these services see where a request comes from, and
if a project folder is named like your domain, that name goes to your Telegram.

## Security

Two processes: the one that uses the internet is not root, and the one that is root
does not use the internet, takes no parameters and only reads. Blocking, when you switch
it on, is a third one that is not root either. What an attacker gets
from each of them is written in [the security model](docs/SECURITY-MODEL.md).
Found a hole? See [SECURITY.md](SECURITY.md).

## Requirements

- Ubuntu 22.04+ or Debian 12+
- amd64 or arm64
- systemd
- A Telegram bot token from [@BotFather](https://t.me/BotFather)

## Installation

**There is no release yet**, so neither way works today. Until then, build from
source.

1. In Telegram, write `/newbot` to [@BotFather](https://t.me/BotFather) and keep the token.
2. Run the installer (below). It shows what it will install and asks first.
3. Paste the token when it asks. You do not see it while typing.
4. Send the code from the screen to your bot. The first report comes in a few minutes.

### One line

```sh
curl -fsSL https://raw.githubusercontent.com/Yescrypt/ServerQalqon/main/install.sh | sh
```

Better: read it first, then run it.

```sh
curl -fsSLO https://raw.githubusercontent.com/Yescrypt/ServerQalqon/main/install.sh
less install.sh
sh install.sh
```

The script shows what it will install and asks before it changes anything. It
checks the signature and the hash of the package, installs it with apt and starts
`serverqalqon setup`. It asks for `sudo` only for that. The public key is in the
script itself, so the signature protects you from a changed release file, but
not from somebody who has taken over this repository.

### By hand

From a [release](https://github.com/Yescrypt/ServerQalqon/releases), download
`serverqalqon_VERSION_ARCH.deb`, `SHA256SUMS` and `SHA256SUMS.sig`, and take
`serverqalqon-release.pub` from this repository. Check the signature first, then the
file:

```sh
openssl pkeyutl -verify -pubin -inkey serverqalqon-release.pub -rawin \
  -in SHA256SUMS -sigfile SHA256SUMS.sig
sha256sum -c --ignore-missing SHA256SUMS
```

Go on only if both say it is fine. Write the exact name that got the "OK":

```sh
sudo apt install ./serverqalqon_VERSION_ARCH.deb
sudo serverqalqon setup
```

## Update

Run the one line again, or download the new version, check it the same way and
install it with apt. Settings, token and data are kept.

## Removal

```sh
sudo apt remove serverqalqon   # stops the services, keeps settings and data
sudo apt purge serverqalqon    # deletes settings, token, database and the user
```

The token still works in Telegram after a purge: revoke it in @BotFather with
`/revoke`.

## Build from source

You need git, jq, dpkg-deb and Go (the version in `go.mod`).

```sh
git clone https://github.com/Yescrypt/ServerQalqon.git
cd ServerQalqon
packaging/build-deb.sh 0.0.0 amd64 dist   # or arm64
sudo apt install ./dist/serverqalqon_0.0.0_amd64.deb
sudo serverqalqon setup
```

## More

[Roadmap](ROADMAP.md), [how to contribute](CONTRIBUTING.md), [the test lab](lab/README.md).

## License

[Apache 2.0](LICENSE)
