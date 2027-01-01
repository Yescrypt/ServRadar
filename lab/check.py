#!/usr/bin/env python3
"""Runs "serverqalqon scan --json" in the lab and compares it with the table in
docs/PENTEST-v0.1.md. Prints every row, also the ones that went wrong. Run as root."""
import json
import subprocess
import sys

done = subprocess.run(["serverqalqon", "scan", "--json"], capture_output=True, text=True)
if done.returncode not in (0, 1, 2) or not done.stdout.startswith("{"):
    sys.exit(f"the scan failed: {done.returncode}\n{done.stderr}")
result = json.loads(done.stdout)
findings = result["findings"]
wrong = 0


def about(f, *words):
    """Is one of the words in what the finding is about?"""
    text = " ".join([f["subject"], f["project_name"], f["container"], f["path"], *(f.get("names") or [])])
    return any(word in text for word in words)


def found(row, colors, test):
    global wrong
    hits = [f for f in findings if test(f)]
    good = any(f["severity"] in colors for f in hits)
    wrong += not good
    seen = ", ".join(sorted({f"{f['severity']} {f['subject']} {f['current']} ({' '.join(f['reasons'])})" for f in hits})) or "nothing"
    print(f"{'OK   ' if good else 'WRONG'} {row}: want {' or '.join(colors)}, got {seen[:200]}")


def silent(row, test):
    global wrong
    hits = [f for f in findings if f["severity"] in ("red", "yellow") and test(f)]
    wrong += bool(hits)
    seen = ", ".join(f"{f['severity']} {f['kind']} {f['subject']}" for f in hits) or "nothing"
    print(f"{'OK   ' if not hits else 'WRONG'} {row}: want nothing, got {seen[:200]}")


print("--- must be found")
found("1 Next.js in a folder", ["red"], lambda f: f["subject"] == "next" and f["path"] == "/srv/lab-next" and not f["container"])
found("2 Next.js in Docker, standalone", ["red"], lambda f: f["subject"] == "next" and f["container"] == "lab-next-docker")
found("3 old Laravel", ["red", "yellow"], lambda f: f["subject"] == "laravel/framework")
found("4 Django without support", ["yellow"], lambda f: f["kind"] == "eol" and about(f, "lab-django"))
found("5 Redis on 0.0.0.0", ["red"], lambda f: f["kind"] == "port" and f.get("port") == 6379)
found("6 PostgreSQL opened by Docker", ["red"], lambda f: f["kind"] == "port" and f.get("port") == 5432)
found("7 SSH password", ["yellow"], lambda f: f["kind"] == "ssh" and "ssh_password" in f["reasons"])
found("8 open /.env", ["red"], lambda f: f["kind"] == "secret_file" and ".env" in f["subject"])
found("8 open /.git/HEAD", ["red"], lambda f: f["kind"] == "secret_file" and ".git" in f["subject"])
found("9 automatic updates are off", ["yellow"], lambda f: f["kind"] == "auto_update")
found("10 nginx not restarted", ["yellow"], lambda f: f["kind"] == "restart" and about(f, "nginx"))

print("--- must be silent")
silent("1 nginx with an old number, fixed by the distribution", lambda f: f["kind"] not in ("restart", "secret_file", "os") and about(f, "nginx"))
silent("2 PostgreSQL on 127.0.0.1", lambda f: f.get("port") == 5433)
silent("3 a site that answers 200 to everything", lambda f: f["kind"] == "secret_file" and about(f, "spa"))
silent("4 a hole only in a development package", lambda f: about(f, "lab-dev"))
silent("5 PHP and Node.js from the distribution", lambda f: f["kind"] == "eol" and not f["container"] and f["subject"].lower().startswith(("php", "node")))

marker = "LAB-SECRET-MARKER" in done.stdout + done.stderr
wrong += marker
print(f"{'WRONG' if marker else 'OK   '} the contents of .env are not in the output")

print("--- everything else that was found")
for f in findings:
    if f["severity"] in ("red", "yellow"):
        print(f"      {f['severity']} {f['kind']} {f['subject']} {f['current']} {f['path']}{f['container']} {' '.join(f['reasons'])}"[:170])
print("score:", result["score"], " not checked:", ", ".join(sorted(n["code"] for n in result["notes"])), "", result["warnings"])
print("ALL OK" if not wrong else f"{wrong} WRONG")
sys.exit(bool(wrong))
