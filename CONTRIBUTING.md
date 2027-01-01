# Contributing to ServerQalqon

## Read first

Read [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md) before you change any code. It says what runs with which rights, and what we do not protect against.

## Rules that never change

If a change breaks one of these, it is not accepted.

1. ServerQalqon changes nothing on the server. It does not touch projects, packages, containers, settings or services. It writes only to its own `/var/lib/serverqalqon` folder. The one exception is blocking an IP address, which the owner must switch on at the server (see [the security model](docs/SECURITY-MODEL.md#blocking-addresses)).
2. No way to gain root. A normal user or a broken bot process must not become root through ServerQalqon.
3. No cron. The schedule lives inside the program, and systemd starts it.
4. No central server. Every person runs their own bot, on their own server, with their own token.
5. No AI. We use ready databases, rules and templates.
6. Telegram commands are never run. The bot only shows a command as text. A button can ask the blocker for seven fixed things, never for a command.
7. No open port, and nothing is sent to us.
8. A red alert is never lost silently. If it cannot be sent, it stays in the queue. If a translation is missing, the English text is sent.
9. If we cannot check something, we say so. We never show "safe" for something we did not check.
10. Nothing from a project folder is run. Do not call `npm`, `composer`, `pip`, `php` or `node`. Only read files.

## Before you add something

Ask in an issue first, before you write code, if your change needs:

- A new dependency.
- A new privilege for the collector.
- A new request type for the collector or the blocker.

## Tests

Every change comes with a test. A change without a test is not finished.

## Checks

Run these before you open a pull request:

```sh
gofmt -l .
go vet ./...
go test -race ./...
govulncheck ./...
shellcheck install.sh
```

`gofmt -l .` must print nothing.

## Text for users

Text that users see goes only in `locales/`. Add every new text to both `locales/uz.toml` and `locales/en.toml`. Do not write user text in Go code.

## Test data and secrets

- Never put a real token, password or server address in the code, in tests or in docs.
- Save real answers from outside APIs in `testdata/`, so tests can run offline. Remove anything private from them first.
