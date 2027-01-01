# The lab

A server that is wrong on purpose, to see what ServerQalqon finds and what it does
not. Used for [the pentest of v0.1](../docs/PENTEST-v0.1.md).

**Never run this on a real server.** It installs programs with known holes, opens
them and allows SSH passwords. The scripts stop if the name of the machine does
not begin with `serverqalqon-lab`.

1. Make a virtual machine with Ubuntu 24.04 or Debian 13, 3 GB RAM and 12 GB disk.
   Nobody may reach it from the internet: use NAT, without a public address. It
   needs outgoing HTTPS. Give it a name: `sudo hostnamectl set-hostname serverqalqon-lab-1`
2. Copy this repository into it and run `sudo lab/setup.sh`. It takes 5 to 15 minutes.
3. Install ServerQalqon (see the main README) and run `sudo serverqalqon setup`. If you install the
   package by hand, use `sudo NEEDRESTART_SUSPEND=1 apt-get install ./serverqalqon_*.deb`: otherwise
   Ubuntu itself restarts nginx and row 10 is gone.
4. Run `sudo lab/check.py`. It compares a scan with what must be found and what
   must stay silent, and prints every row.

The test of the "Done" button, by hand:

    cd /srv/lab-next && sudo npm install next@15 react@19 react-dom@19 && sudo npm run build

Press "Done" in Telegram **without** restarting. The bot must say that the program
still runs with the old version. Then run `sudo systemctl restart lab-next` and press
it again: now it is solved. Without the build the new version does not start.

The attacks are in [HUJUM.md](HUJUM.md) (in Uzbek).

| File | What it does |
|---|---|
| `setup.sh` | makes the problems |
| `check.py` | compares a scan with the table |
| `attack-files.sh` | plants hostile files as an ordinary user |
| `ask.py` | talks to the collector's socket, also with broken requests |
