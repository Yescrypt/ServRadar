# Roadmap

This plan may change. Later versions depend on feedback from users.

## v0.1 (current)

- Finds outdated packages in your projects and on the system.
- Finds software that is no longer supported.
- Finds open ports, unsafe SSH settings and secret files that others can read.
- Tells about SSH logins from new places, logins after many wrong tries, password guessing and reverse shells.
- Tells about new users, admins, services and cron files, full disks and certificates that end.
- Shows the country, provider and whois data of an address, and can block it or close a port when the owner has switched that on.
- Explains each problem in Telegram, in Uzbek or English.
- You fix the problem, press "done", and ServerQalqon checks again.
- Changes nothing else on your server. No open port, no Telegram commands run.

## Planned

### v0.2: Server health

- FTP checks (vsftpd first, then proftpd).
- Report new SSH keys, crontabs of users, `sudoers` files and `sudo` use. Only root can read them.
- Heartbeat: an outside service is told the server is alive.
- Health checks: backup freshness, certificates of Apache and Caddy.
- fail2ban, read only: show its state and daily blocks. ServerQalqon does not change it.

### v0.3: Wider coverage

- WordPress plugins and themes.
- Ready apps: n8n, Coolify, Ollama, cPanel, aaPanel.
- Node versions installed with nvm.
- Secret file checks for Apache and Caddy.
- Go, Ruby and Java projects.
- PDF report, protected with a password, made only when the owner asks.
- Email as a second channel.
- Link to a news post about a CVE, when one exists.

### v0.4: Signs of attack

- Web shell: a web user starts a shell.
- Processes started from `/tmp` or `/dev/shm`.
- Web or database user connects to a new outside address.
- New `.php` files in upload folders.
- Suricata alerts from `eve.json`, only if the owner installed Suricata.

## Not planned

- Automatic updates.
- Running commands from Telegram.
- Blocking IP addresses by itself. fail2ban does that.
- Our own IDS or IPS engine.
- A web panel.
- Managing fail2ban or Suricata.

## Open question

Should the "This was not me" button end the session? That would break the rule that ServerQalqon changes nothing. For now the button only shows what to do.
