#!/usr/bin/env python3
"""Runs install.sh on THIS machine against stand-ins for GitHub and Telegram.

For CI and throw-away VMs only: it installs and purges the package, creates a
user with sudo, changes /etc/hosts and trusts a certificate of its own.
Usage: test-install.py serverqalqon_VERSION_ARCH.deb
"""
import glob, hashlib, json, os, pty, re, select, shutil, signal, ssl, subprocess, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USER = "installtester"
TOKEN = "123456789:" + "Zq" * 18
HERE = os.path.dirname(os.path.abspath(__file__))
CA = "/usr/local/share/ca-certificates/serverqalqon-test.crt"
LEFT = ["/usr/bin/serverqalqon", "/etc/serverqalqon", "/var/lib/serverqalqon", "/usr/lib/systemd/system/serverqalqon-bot.service"]


def run(*args, ok=True, **kw):
    done = subprocess.run(args, capture_output=True, text=True, **kw)
    if ok and done.returncode != 0:
        sys.exit(f"{args}: {done.stdout}{done.stderr}")
    return done


def check(what, good, details=""):
    print(("ok    " if good else "WRONG ") + what, flush=True)
    if not good:
        sys.exit(details or 1)


# --- the stand-in for github.com and api.telegram.org ---

FILES = {}  # name in the release -> content


class Web(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def answer(self, status, body):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        folder, _, name = self.path.rpartition("/")
        known = folder == f"/Yescrypt/ServerQalqon/releases/download/v{VERSION}" and name in FILES
        self.answer(200, FILES[name]) if known else self.answer(404, b"")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        method = self.path.rpartition("/")[2]
        if not self.path.startswith(f"/bot{TOKEN}/"):
            return self.answer(401, b'{"ok":false,"error_code":401,"description":"Unauthorized"}')
        result = True
        if method == "getMe":
            result = {"id": 1, "is_bot": True, "username": "stand_in_bot"}
        if method == "getUpdates":
            time.sleep(5)
            result = []
        self.answer(200, json.dumps({"ok": True, "result": result}).encode())


def start_web():
    run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2",
        "-subj", "/CN=serverqalqon test", "-keyout", "ca.key", "-out", "ca.pem",
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign")
    run("openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
        "-subj", "/CN=github.com", "-keyout", "web.key", "-out", "web.csr")
    with open("ext", "w") as f:
        f.write("subjectAltName=DNS:github.com,DNS:api.telegram.org\nauthorityKeyIdentifier=keyid\n")
    run("openssl", "x509", "-req", "-in", "web.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
        "-days", "2", "-extfile", "ext", "-out", "web.pem")
    shutil.copy("ca.pem", CA)
    run("update-ca-certificates")
    with open("/etc/hosts", "a") as f:
        f.write("127.0.0.1 github.com api.telegram.org # serverqalqon-test\n")
    web = ThreadingHTTPServer(("127.0.0.1", 443), Web)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain("web.pem", "web.key")
    web.handle_error = lambda *args: None  # a restarted bot leaves its request
    web.socket = context.wrap_socket(web.socket, server_side=True)
    threading.Thread(target=web.serve_forever, daemon=True).start()


def sign(text, key="sign.key"):
    with open("list", "w") as f:
        f.write(text)
    run("openssl", "pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", "list", "-out", "list.sig")
    with open("list.sig", "rb") as f:
        FILES.update({"SHA256SUMS": text.encode(), "SHA256SUMS.sig": f.read()})


def good_release():
    with open(DEB, "rb") as f:
        FILES[NAME] = f.read()
    sign(f"{hashlib.sha256(FILES[NAME]).hexdigest()}  {NAME}\n")


# --- running the script the way a person does ---

def install(answers=(), user=USER, before="true"):
    """Runs "cat install.sh | sh" in a terminal. before runs first, as root, in
    mounts of its own, so a changed system file is back at the end."""
    who = f"runuser -u {user} -- " if user != "root" else ""
    command = f"{before} && exec {who}sh -c 'cat {WORK}/install.sh | sh'"
    pid, terminal = pty.fork()
    if pid == 0:
        os.chdir("/")
        os.execvp("unshare", ["unshare", "-m", "sh", "-c", command])
    shown, seen, answers, end = "", 0, list(answers), time.time() + 240
    while True:
        if time.time() > end:
            os.kill(pid, signal.SIGKILL)
            sys.exit("no end after 240 s, the screen was:\n" + shown)
        if select.select([terminal], [], [], 0.2)[0]:
            try:
                data = os.read(terminal, 65536)
            except OSError:
                break
            if not data:
                break
            shown += data.decode(errors="replace")
        if answers and answers[0][0] in shown[seen:]:
            seen = len(shown)
            time.sleep(0.3)  # setup switches the echo off after the question
            os.write(terminal, (answers.pop(0)[1] + "\n").encode())
    status = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    os.close(terminal)
    return status, shown


def nothing_left():
    user = run("getent", "passwd", "serverqalqon", ok=False).returncode == 0
    return not user and not any(os.path.exists(p) for p in LEFT) and not glob.glob("/tmp/serverqalqon-*")


def refused(what, text, answers=(), **kw):
    status, shown = install(answers, **kw)
    check(what, status == 1 and text in shown and "NOT installed" in shown and nothing_left(), f"status {status}:\n{shown}")


LANGUAGE = ("yoki/or 2:", "2")
YES = [LANGUAGE, ("Continue? [y/N]", "y")]
SETUP = [("stars are shown", TOKEN), ("short name", "my server")]


def test_cut_script():
    with open("install.sh", "rb") as f:
        script = f.read()
    last = script.rindex(b'main "$@"')
    cuts = [m.end() for m in re.finditer(rb"\n", script[:last])] + list(range(last, last + 4))
    for cut in cuts:
        done = subprocess.run(["sh"], input=script[:cut], capture_output=True, start_new_session=True)
        if done.stdout or b"installed" in done.stderr:
            check(f"cut after {cut} bytes", False, (done.stdout + done.stderr).decode())
    check(f"a script cut at {len(cuts)} places does nothing", nothing_left())


def test_refusals():
    done = run("sh", "install.sh", ok=False, start_new_session=True, stdin=subprocess.DEVNULL)
    check("no terminal", done.returncode == 1 and "there is no terminal" in done.stderr and nothing_left(), done.stderr)

    def instead(path, text, mode="0755"):
        return f"printf '{text}' >{WORK}/fake && chmod {mode} {WORK}/fake && mount --bind {WORK}/fake $(realpath {path})"

    # /usr/bin with everything but sudo. A file without the x bit is not enough:
    # "command -v" of the dash in Ubuntu 22.04 finds that too.
    without_sudo = (f"mkdir -p {WORK}/bin {WORK}/real && mount --bind /usr/bin {WORK}/real && ln -sf {WORK}/real/* {WORK}/bin/ && "
                    f"rm -f {WORK}/bin/sudo && mount --bind {WORK}/bin /usr/bin")
    refused("another system", "only on Ubuntu and Debian", [LANGUAGE], before=instead("/etc/os-release", "ID=fedora\\nVERSION_ID=42\\n"))
    refused("an old Ubuntu", "too old", [LANGUAGE], before=instead("/etc/os-release", "ID=ubuntu\\nVERSION_ID=\"20.04\"\\n"))
    refused("another CPU", "riscv64", [LANGUAGE], before=instead("/usr/bin/dpkg", "#!/bin/sh\\necho riscv64\\n"))
    refused("old OpenSSL", "OpenSSL is too old", [LANGUAGE], before=instead("/usr/bin/openssl", "#!/bin/sh\\necho OpenSSL 1.1.1w\\n"))
    refused("no sudo", "sudo is not installed", [LANGUAGE], before=without_sudo)

    for answer in ("n", ""):
        status, shown = install([LANGUAGE, ("Continue? [y/N]", answer)])
        check(f"the answer {answer!r}", status == 0 and "Nothing was changed" in shown and nothing_left(), shown)

    FILES[NAME] = FILES[NAME][:-1] + b"?"
    refused("a damaged package", "is damaged or was changed", YES)
    good_release()
    FILES["SHA256SUMS"] = FILES["SHA256SUMS"].replace(b"  ", b"  x")
    refused("a changed SHA256SUMS", "signature of SHA256SUMS is wrong", YES)
    sign(f"{'0' * 64}  {NAME}\n", key="other.key")
    refused("a signature of somebody else", "signature of SHA256SUMS is wrong", YES)
    sign(f"{'0' * 64}  serverqalqon_0.0.0~old_{ARCH}.deb\n")
    refused("an old release with a correct signature", "the signed list does not have", YES)
    good_release()

    # The package is swapped at the last moment: when sudo is called.
    def at_sudo(what, command):
        fake = f"#!/bin/sh\\ncd /tmp/serverqalqon-install.*\\n{command}\\ncd /\\nexec {WORK}/sudo \"$@\"\\n"
        refused(what, "changed after the check", YES,
                before=f"touch {WORK}/sudo && mount --bind /usr/bin/sudo {WORK}/sudo && " + instead("/usr/bin/sudo", fake))

    at_sudo("a package swapped after the check", "echo bad >>" + NAME)
    at_sudo("a package and its list swapped after the check", f"echo bad >>{NAME}; sha256sum {NAME} >SHA256SUMS")
    # The attacker signs with a key of their own and swaps the key file too.
    at_sudo("everything swapped after the check", f"echo bad >>{NAME}; sha256sum {NAME} >SHA256SUMS; "
            f"openssl pkeyutl -sign -rawin -inkey {WORK}/other.key -in SHA256SUMS -out SHA256SUMS.sig; "
            f"openssl pkey -in {WORK}/other.key -pubout >pub.pem")


def watch_token(stop, found):
    """Nobody may see the token in the arguments or the environment of a process."""
    while not stop.is_set():
        for path in glob.glob("/proc/[0-9]*/cmdline") + glob.glob("/proc/[0-9]*/environ"):
            try:
                with open(path, "rb") as f:
                    if TOKEN.encode() in f.read():
                        found.append(path)
            except OSError:
                pass
        time.sleep(0.02)


def read(path):
    with open(path, "rb") as f:
        return f.read()


def test_install(user):
    stop, found = threading.Event(), []
    watcher = threading.Thread(target=watch_token, args=(stop, found))
    watcher.start()
    begin = time.time()
    # As root there is no sudo at all, like on a small Debian.
    before = "true" if user != "root" else f"touch {WORK}/none && chmod 0644 {WORK}/none && if [ -e /usr/bin/sudo ]; then mount --bind {WORK}/none /usr/bin/sudo; fi"
    status, shown = install(YES + SETUP, user=user, before=before)
    took = time.time() - begin
    time.sleep(3)
    stop.set()
    watcher.join()
    check(f"installed by {user} in {took:.0f} s", status == 0 and "ServerQalqon is ready" in shown, f"status {status}:\n{shown}")
    check("the token is not on the screen, but a star for each character", TOKEN not in shown and "*" * len(TOKEN) in shown, shown)
    check("the token is in no argument or environment", not found, str(found))
    check("the token is not in the journal", TOKEN not in run("journalctl", "-b", "--no-pager").stdout)
    check("the bot runs", run("systemctl", "is-active", "serverqalqon-bot", ok=False).stdout.strip() == "active")
    check("no temporary files", not glob.glob("/tmp/serverqalqon-*"))

    kept = ["/etc/serverqalqon/config.toml", "/etc/serverqalqon/token", "/etc/serverqalqon/claim"]
    old, database = [read(p) for p in kept], os.stat("/var/lib/serverqalqon/serverqalqon.db").st_ino
    status, shown = install(YES, user=user, before=before)
    check("the second run asks nothing about the setup", status == 0 and "settings were kept" in shown, shown)
    check("settings, token and database are kept",
          old == [read(p) for p in kept] and database == os.stat("/var/lib/serverqalqon/serverqalqon.db").st_ino)
    check("the bot runs again", run("systemctl", "is-active", "serverqalqon-bot", ok=False).stdout.strip() == "active")

    run("systemctl", "stop", "serverqalqon-bot")
    status, shown = install(YES, user=user, before=before)
    check("a bot that does not run is not called ready", status == 1 and "does not run" in shown and "is ready" not in shown, shown)

    run("apt-get", "purge", "-y", "serverqalqon", stdin=subprocess.DEVNULL)
    check("purge leaves nothing", nothing_left())


def test_broken_setup():
    status, shown = install(YES + [("stars are shown", "\x03")])
    check("a stopped setup says how to go on", status != 0 and "sudo serverqalqon setup" in shown, f"status {status}:\n{shown}")
    status, shown = install(YES + SETUP)
    check("the next run goes on with the setup", status == 0 and "ServerQalqon is ready" in shown, f"status {status}:\n{shown}")
    run("apt-get", "purge", "-y", "serverqalqon", stdin=subprocess.DEVNULL)


def clean_up():
    run("apt-get", "purge", "-y", "serverqalqon", ok=False, stdin=subprocess.DEVNULL)
    hosts = open("/etc/hosts").read().splitlines(keepends=True)
    with open("/etc/hosts", "w") as f:
        f.writelines(line for line in hosts if "# serverqalqon-test" not in line)
    for path in (CA, f"/etc/sudoers.d/{USER}"):
        if os.path.exists(path):
            os.remove(path)
    run("update-ca-certificates", "--fresh", ok=False)
    run("userdel", "-r", USER, ok=False)
    shutil.rmtree(WORK)


if len(sys.argv) != 2 or os.getuid() != 0:
    sys.exit("usage, as root: test-install.py DEB")
if os.environ.get("CI") != "true" and os.environ.get("I_KNOW_THIS_CHANGES_THE_SYSTEM") != "1":
    sys.exit("this changes the system; set I_KNOW_THIS_CHANGES_THE_SYSTEM=1 in a throw-away VM")
if not nothing_left():
    sys.exit("ServerQalqon is or was here, use a clean machine")

DEB = os.path.abspath(sys.argv[1])
NAME = os.path.basename(DEB)
_, VERSION, ARCH = NAME.removesuffix(".deb").split("_")
with open(f"{HERE}/../install.sh") as f:
    script = f.read()
WORK = tempfile.mkdtemp(prefix="install-test.", dir="/var/tmp")
os.chmod(WORK, 0o755)
os.chdir(WORK)
try:
    for key in ("sign.key", "other.key"):
        run("openssl", "genpkey", "-algorithm", "ed25519", "-out", key)
        os.chmod(key, 0o644)  # the swap test signs as the user
    public = run("openssl", "pkey", "-in", "sign.key", "-pubout").stdout.splitlines()[1]
    # Only the two values of a release are filled in, everything else is the real script.
    script, n = re.subn(r"(?m)^\tVERSION='.*'$", f"\tVERSION='{VERSION}'", script)
    script, m = re.subn(r"(?m)^\tPUBLIC_KEY='.*'$", f"\tPUBLIC_KEY='{public}'", script)
    check("install.sh has one version and one key", n == m == 1)
    with open("install.sh", "w") as f:
        f.write(script)
    run("useradd", "-m", USER)
    if shutil.which("sudo"):
        with open(f"/etc/sudoers.d/{USER}", "w") as f:
            f.write(f"{USER} ALL=(ALL) NOPASSWD: ALL\n")
    start_web()
    good_release()
    test_cut_script()
    test_refusals()
    test_install(USER)
    test_install("root")
    test_broken_setup()
    print("all passed")
finally:
    clean_up()
