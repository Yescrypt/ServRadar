<!--
  ServerQalqon: https://github.com/Yescrypt/ServerQalqon
  Copyright (c) 2026/2027 Omadbek Xusanboyev (oultris). MIT License.
-->
<img src="assets/banner.png" alt="ServerQalqon: a shield for your Linux server, in Telegram" width="100%">

<h1 align="center">ServerQalqon: a shield for your Linux server</h1>

<p align="center"><b>English</b> · <a href="README.uz.md">O&#39;zbekcha</a></p>

<p align="center">
  <b>Your server is getting old, and nobody tells you.</b><br>
  ServerQalqon finds what is outdated, left open or broken into,<br>and explains it in Telegram in plain words, in Uzbek or English.
</p>

<p align="center">
  <a href="https://github.com/Yescrypt/ServerQalqon/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/Yescrypt/ServerQalqon/ci.yml?branch=main&style=for-the-badge&label=CI&labelColor=0B1220"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-38BDF8?style=for-the-badge&labelColor=0B1220"></a>
  <img alt="Ubuntu 22.04+, Debian 12+" src="https://img.shields.io/badge/Ubuntu%2022.04%2B%20·%20Debian%2012%2B-supported-22C55E?style=for-the-badge&labelColor=0B1220">
  <a href="https://github.com/Yescrypt/ServerQalqon/stargazers"><img alt="Stars" src="https://img.shields.io/github/stars/Yescrypt/ServerQalqon?style=for-the-badge&color=10B981&labelColor=0B1220"></a>
</p>

<p align="center">
  <img alt="Go" src="https://img.shields.io/badge/Go-00ADD8?style=flat-square&logo=go&logoColor=white">
  <img alt="SQLite" src="https://img.shields.io/badge/SQLite-003B57?style=flat-square&logo=sqlite&logoColor=white">
  <img alt="Telegram" src="https://img.shields.io/badge/Telegram%20bot-26A5E4?style=flat-square&logo=telegram&logoColor=white">
  <img alt="systemd" src="https://img.shields.io/badge/systemd-30D475?style=flat-square&logo=systemd&logoColor=white">
  <img alt="No telemetry" src="https://img.shields.io/badge/telemetry-none-111A2E?style=flat-square">
</p>

<p align="center">
  <a href="#features">Features</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#commands">Commands</a> ·
  <a href="#blocking">Blocking</a> ·
  <a href="#security">Security</a> ·
  <a href="#faq">FAQ</a>
</p>

---

**ServerQalqon** is a small Go program for your own server and your own Telegram bot. It looks at your projects, the system, open ports, SSH and logins. Each problem comes with what it is, why it matters and the exact command that fixes it. You fix it, press **Done**, and it checks again.

<p align="center">
  <img src="assets/demo.gif" alt="Installing ServerQalqon and its first messages in Telegram" width="100%">
</p>
<p align="center"><sub>The pictures are drawn from the texts of the program, with example data.</sub></p>

> [!NOTE]
> ServerQalqon is in its last tests and **has no release yet**, so the one-line installer does not work today. Until then, [build it from source](#build-from-source).

## Features

- **Projects.** Packages with known holes and versions without support in Node.js, PHP (Composer) and Python, also inside running Docker containers.
- **The system.** Waiting security updates, automatic updates that are off, programs and the kernel that need a restart.
- **Open ports.** Databases, panels and AI servers that everybody can reach, also those that Docker opens behind the back of UFW. A new port is told at once.
- **SSH and secret files.** Logins with a password, and `/.env` or `/.git` that your sites give to everybody.
- **Who got in.** A message at once about a login from a new place, in red after many wrong tries, and about a reverse or bind shell that is connected to an address outside.
- **Who is that?** One press shows country, city, provider, network and whois data of an address.
- **Blocking**, if you want it: an hour, a day or a week, with one button. Off until you switch it on at the server.
- **Exact commands.** The safe version, the risk of breaking something, and a command to copy. ServerQalqon never runs it for you.
- **Honest.** What could not be checked is called unknown, never fine.

<p>
  <img src="assets/screenshots/login.png" alt="Login after many wrong tries" width="49%">
  <img src="assets/screenshots/address.png" alt="What is known about an address" width="49%">
  <img src="assets/screenshots/report.png" alt="The report" width="49%">
  <img src="assets/screenshots/block.png" alt="Blocking an address" width="49%">
</p>

<a id="quick-start"></a>

## Quick start

You need Ubuntu 22.04+ or Debian 12+ with systemd, on amd64 or arm64.

1. In Telegram, write `/newbot` to [@BotFather](https://t.me/BotFather) and keep the token.
2. Run the installer on the server. It shows what it will install and asks first.

   ```sh
   curl -fsSL https://raw.githubusercontent.com/Yescrypt/ServerQalqon/main/install.sh | sh
   ```

3. Paste the token when it asks. You see only stars:

   ```text
   Bot token
   SQ> **********************************************
   ```

4. Send the code from the screen to your bot. The first report comes in a few minutes.

To read the script first, to install by hand or to build it yourself, see [Installation in detail](#installation-in-detail).

## Commands

| In Telegram | What it does |
|---|---|
| `/status` | score and open jobs |
| `/scan` | check now |
| `/ports` | open ports and who opened them |
| `/who` | who logged in with SSH, and who tried |
| `/ip 203.0.113.5` | all about one address |
| `/blocks` | blocked addresses, and those that never will be |
| `/hidden` | findings that you have hidden |
| `/language` | Uzbek or English |

| On the server | What it does |
|---|---|
| `sudo serverqalqon scan` | one check, shown in the terminal |
| `sudo serverqalqon setup --new-code` | a new code to link the owner |
| `sudo serverqalqon setup --new-token` | another bot token |
| `sudo serverqalqon setup --blocking on` | switch blocking on, or `off` |
| `sudo serverqalqon blocking clear` | unblock everybody |

<a id="blocking"></a>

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

## What it does not see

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

## What it does not do

- It changes nothing: no updates, no edits of your settings or services. Blocking is the one exception, and it is off at first.
- No cloud and no central server: your own bot, on your own server.
- No telemetry and no open port.
- Commands sent in Telegram are never run.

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

## FAQ

**Does it replace fail2ban?** No. ServerQalqon blocks nobody by itself. fail2ban stops the noise, ServerQalqon tells you who got in and what is open.

**Does it update my packages?** No. It shows the command and you decide: an update can break a site.

**Is it heavy?** In our test it used about 22 MB of memory between checks. systemd keeps each part below 300 MB and the bot below a quarter of one CPU.

**Can several people use one bot?** One bot belongs to one owner and one server. Strangers get no answer.

**What if somebody steals my Telegram?** They see your findings and, if blocking is on, can block addresses that you have not pinned. They cannot run anything. Switch on two-step verification in Telegram.

## Installation in detail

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

### Update

Run the one line again, or download the new version, check it the same way and
install it with apt. Settings, token and data are kept.

### Removal

```sh
sudo apt remove serverqalqon   # stops the services, keeps settings and data
sudo apt purge serverqalqon    # deletes settings, token, database and the user
```

The token still works in Telegram after a purge: revoke it in @BotFather with
`/revoke`.

<a id="build-from-source"></a>

### Build from source

You need git, jq, dpkg-deb and Go (the version in `go.mod`).

```sh
git clone https://github.com/Yescrypt/ServerQalqon.git
cd ServerQalqon
packaging/build-deb.sh 0.0.0 amd64 dist   # or arm64
sudo apt install ./dist/serverqalqon_0.0.0_amd64.deb
sudo serverqalqon setup
```

## Contributing

[How to contribute](CONTRIBUTING.md) · [Roadmap](ROADMAP.md) · [Changelog](CHANGELOG.md) · [The test lab](lab/README.md) · [Security policy](SECURITY.md)

## License

[MIT](LICENSE) © 2026/2027 Omadbek Xusanboyev (oultris)

---

Author: **oultris** · [GitHub](https://github.com/Yescrypt) · [LinkedIn](https://www.linkedin.com/in/oultris) · [Telegram](https://t.me/oultris_agent) · [Telegram channel](https://t.me/CyberSecurityVakansiya)
