# ServRadar

ServRadar finds what is outdated or left open on your Linux server and explains
it to you in Telegram, in plain words (Uzbek or English). You fix it, press
"done", and ServRadar checks again.

It looks at the packages of your projects and of the system, software that is no
longer supported, open ports, SSH settings and secret files that others can read.

## What it does not do

- It changes nothing: no updates, no edits of your settings or services.
- No cloud and no central server: your own bot, on your own server.
- No telemetry and no open port.
- Commands sent in Telegram are never run.

To find vulnerabilities it sends package names and versions to public databases.
See [the security model](docs/SECURITY-MODEL.md) for what runs with which rights.

## Requirements

- Ubuntu 22.04+ or Debian 12+
- amd64 or arm64
- systemd
- A Telegram bot token from [@BotFather](https://t.me/BotFather)

## Installation

**There is no release yet**, so neither way works today. Until then, build from
source.

### One line

```sh
curl -fsSL https://raw.githubusercontent.com/Yescrypt/ServRadar/main/install.sh | sh
```

Better: read it first, then run it.

```sh
curl -fsSLO https://raw.githubusercontent.com/Yescrypt/ServRadar/main/install.sh
less install.sh
sh install.sh
```

The script shows what it will install and asks before it changes anything. It
checks the signature and the hash of the package, installs it with apt and starts
`servradar setup`. It asks for `sudo` only for that. The public key is in the
script itself, so the signature protects you from a changed release file, but
not from somebody who has taken over this repository.

### By hand

From a [release](https://github.com/Yescrypt/ServRadar/releases), download
`servradar_VERSION_ARCH.deb`, `SHA256SUMS` and `SHA256SUMS.sig`, and take
`servradar-release.pub` from this repository. Check the signature first, then the
file:

```sh
openssl pkeyutl -verify -pubin -inkey servradar-release.pub -rawin \
  -in SHA256SUMS -sigfile SHA256SUMS.sig
sha256sum -c --ignore-missing SHA256SUMS
```

Go on only if both say it is fine. Write the exact name that got the "OK":

```sh
sudo apt install ./servradar_VERSION_ARCH.deb
sudo servradar setup
```

## Update

Run the one line again, or download the new version, check it the same way and
install it with apt. Settings, token and data are kept.

## Removal

```sh
sudo apt remove servradar   # stops the services, keeps settings and data
sudo apt purge servradar    # deletes settings, token, database and the user
```

The token still works in Telegram after a purge: revoke it in @BotFather with
`/revoke`.

## Build from source

You need git, jq, dpkg-deb and Go (the version in `go.mod`).

```sh
git clone https://github.com/Yescrypt/ServRadar.git
cd ServRadar
packaging/build-deb.sh 0.0.0 amd64 dist   # or arm64
sudo apt install ./dist/servradar_0.0.0_amd64.deb
sudo servradar setup
```

## License

[Apache 2.0](LICENSE)
