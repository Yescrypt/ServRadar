# Security policy

## Supported versions

Only the newest release gets security fixes. Older releases are not fixed.

## How to report a vulnerability

Do not open a public issue for a security problem.

1. Open https://github.com/Yescrypt/ServerQalqon
2. Go to the **Security** tab.
3. Click **Report a vulnerability**. This is private vulnerability reporting: only the maintainers see it.

Please include:

- The version, from `serverqalqon version`.
- The steps to reproduce the problem.
- What an attacker can do, and what you saw.

Please do NOT include:

- Your bot token.
- Your server address.
- The contents of your `.env` file or any other secret.

If you need to show a file or a log, remove the secrets first.

## What to expect

- First answer within 7 days.
- A fix or a plan within 30 days.
- If you want, we credit you in the release notes. Tell us how you want to be named.

## What counts as a vulnerability

- Becoming root through ServerQalqon.
- File contents or the bot token leaking.
- Another local user hiding or faking a red alert.
- The checks in `install.sh` being bypassed.

## What does not count

The limits that are already written in [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md) are known and are not bugs. Read that file first. Examples: a user who is already root, other members of the `docker` group, and Telegram chats that are not end-to-end encrypted.
