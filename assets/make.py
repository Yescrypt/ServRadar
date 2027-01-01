#!/usr/bin/env python3
"""Draws the pictures of the README: run it in this folder, it needs chromium and ffmpeg.

The messages are copies of what the bot sends (locales/en.toml), with example data.
"""
import os, subprocess, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
LOGO = open(f"{HERE}/logo.svg").read()
CSS = """*{box-sizing:border-box;margin:0}body{background:#070C18;color:#E6EDF7;font-family:'Noto Sans',sans-serif;overflow:hidden}
code,.term{font-family:'Fira Code',monospace}code{color:#7DD3FC}.em{font-family:'Noto Color Emoji'}
.msg{background:#17233A;border:1px solid #24344F;border-radius:16px 16px 16px 4px;padding:18px 22px;font-size:19px;line-height:1.5;white-space:pre-wrap}
.row{display:flex;gap:8px;margin-top:8px}.btn{flex:1;text-align:center;background:#1E2F4D;border:1px solid #2F4870;border-radius:10px;padding:11px;font-size:18px;font-weight:600}
.term{background:#0B1322;border:1px solid #22314B;border-radius:14px;padding:0 0 18px;font-size:17px;line-height:1.45;white-space:pre;overflow:hidden}
.bar{background:#111C30;height:38px;display:flex;align-items:center;gap:8px;padding-left:16px;margin-bottom:14px}.bar i{width:12px;height:12px;border-radius:50%;background:#33445F}
.in{padding:0 22px}.c{color:#67E8F9}.g{color:#34D399}.d{color:#7C8CA5}"""

REPORT = """🟡 <b>server-1</b>, score: <b>95</b> / 100

Projects checked: 6. Things you need to do: <b>1</b>

🟡 1. 63 security updates are waiting"""
LOGIN = """🔴 <b>server-1</b>: a login after many wrong tries

This address failed 214 times within a day, and it did get in. Somebody may have guessed a password.

User: <code>root</code>
IP: <code>203.0.113.5</code>
Method: password"""
CARD = """🔎 <b>About the address</b> <code>203.0.113.5</code>

Country: 🇳🇱 NL
City: Amsterdam
Provider: EXAMPLE-NET
Network: EXAMPLE (203.0.113.0/24)
Where to complain: <code>abuse@example.net</code>

On this server: logins in 3 days: 1, failed tries in a day: 214."""
BLOCK = """⛔ Block <code>203.0.113.5</code>? For how long?

It closes all ports of this server for new connections from there. It does not cut connections that are open, and it does not stop this server from connecting to that address."""


def message(text, *rows):
    return f'<div><div class="msg">{text}</div>' + "".join(
        '<div class="row">' + "".join(f'<div class="btn">{b}</div>' for b in row) + "</div>" for row in rows) + "</div>"


def terminal(text):
    return f'<div class="term"><div class="bar"><i></i><i></i><i></i></div><div class="in">{text}</div></div>'


def shot(name, size, body, scale=1):
    with tempfile.TemporaryDirectory() as tmp:
        page = f"{tmp}/p.html"
        with open(page, "w") as f:
            f.write(f'<!doctype html><meta charset="utf-8"><style>{CSS}</style>{body}')
        subprocess.run(["chromium", "--headless", "--no-sandbox", "--disable-gpu", "--hide-scrollbars", f"--user-data-dir={tmp}/u",
                        f"--force-device-scale-factor={scale}", f"--window-size={size[0]},{size[1]}", f"--screenshot={name}", page],
                       check=True, capture_output=True)


def banner(name, size):
    chips = "".join(f'<span style="border:1px solid #24405A;background:#0D192B;border-radius:99px;padding:9px 20px;font-size:20px">{c}</span>'
                    for c in ("<b class=g>No</b> cloud", "<b class=g>No</b> telemetry", "<b class=g>No</b> open port", "UZ · EN"))
    shot(name, size, f"""<div style="position:relative;width:{size[0]}px;height:{size[1]}px;background:
      radial-gradient(700px 500px at 12% 15%,#0E4A4A88,transparent),radial-gradient(700px 600px at 95% 95%,#0B4A6B88,transparent),
      radial-gradient(#FFFFFF0D 1px,transparent 1px) 0 0/32px 32px,#070C18">
      <div style="position:absolute;left:84px;top:50%;transform:translateY(-50%);width:720px">
        <div style="display:flex;align-items:center;gap:26px"><div style="width:112px;height:112px;filter:drop-shadow(0 0 36px #10B98155)">{LOGO}</div>
        <div style="font-size:82px;font-weight:800;letter-spacing:-2px">Server<span class=g>Qalqon</span></div></div>
        <div class="term" style="all:unset;display:block;margin-top:34px;letter-spacing:5px;font-weight:700;color:#67E8F9;font-family:'Fira Code'">A SHIELD FOR YOUR LINUX SERVER</div>
        <div style="font-size:33px;line-height:1.4;margin-top:16px;color:#C7D3E6">Finds what is <b style="color:#fff">outdated</b>, <b style="color:#fff">open</b> or <b style="color:#fff">broken into</b><br>and explains it in Telegram.</div>
        <div style="display:flex;gap:12px;margin-top:38px">{chips}</div></div>
      <div style="position:absolute;right:64px;top:50%;transform:translateY(-50%) perspective(1600px) rotateY(-7deg);width:590px;display:grid;gap:22px">
        {message(REPORT)}{message(LOGIN, ["🔎 About 203.0.113.5"])}</div></div>""")


ART = subprocess.run(["sh", "-c", f"sed -n '/^ART$/d; /ART.$/,/^ART$/p' {HERE}/../install.sh"], capture_output=True, text=True).stdout
ART = [l for l in ART.splitlines() if "█" in l or "╚" in l]
LOGOTEXT = f'<span class=c>{chr(10).join(ART[:6])}</span>\n<span class=g>{chr(10).join(ART[6:])}</span>\n\n  <b>A shield for your server</b>\n\n'
SQ = "<b class=c>SQ&gt;</b> "
STARS = 46


def install(step):
    """The screen after some steps of the installation."""
    lines = [
        ("<b>Choose a language</b>\n  1) O'zbekcha\n  2) English\n", "2"),
        ("\nTo be installed: <b>ServerQalqon</b>\nContinue? [y/N]\n", "y"),
    ]
    text = ""
    for question, answer in lines:
        if step <= 0:
            return text
        text += question + SQ + (answer if step > 1 else "▌") + "\n"
        step -= 2
    for title, done in (("[1/3] Downloading and checking", "the signature and the hash are correct"), ("[2/3] Installing", "ServerQalqon is installed")):
        if step <= 0:
            return text
        text += f"\n<b class=c>{title[:5]}</b>{title[5:]}\n" + (f"      <span class=g>✓</span> {done}\n" if step > 3 else f"      <b class=c>{'|/-'[step - 1]}</b> ...\n")
        step -= 4
    if step <= 0:
        return text
    stars = min(STARS, step * 6)
    text += f"\n<b class=c>[3/3]</b> Setting up\nBot token\nPaste the token from @BotFather and press Enter.\n{SQ}{'*' * stars}" + ("▌\n" if stars < STARS else "\n")
    step -= STARS // 6 + 2
    if step > 0:
        text += "\n<b class=g>✔ ServerQalqon is ready.</b>\n"
    return text


def film(name):
    with tempfile.TemporaryDirectory() as tmp:
        size = (1100, 690)
        frames = []
        for step in range(0, 25):
            body = install(step)
            whole = (LOGOTEXT + body).split("\n")
            shown = whole if len(whole) < 24 else body.split("\n")
            frames.append((f'<div style="padding:24px"><div style="height:642px;display:grid">{terminal(chr(10).join(shown))}</div></div>', 2))
        frames[0] = (frames[0][0], 8)
        frames[-1] = (frames[-1][0], 10)
        for some in ([message(REPORT)], [message(REPORT), message(LOGIN, ["🔎 About 203.0.113.5"])], [message(CARD, ["⛔ Block"], ["✅ Never block it"])],
                     [message(BLOCK, ["1 hour", "1 day", "7 days"])], [message("⛔ <code>203.0.113.5</code> is blocked until tomorrow, 10:03.", ["🔓 Unblock 203.0.113.5"])]):
            frames.append((f'<div style="height:690px;display:grid;place-content:center;gap:16px;grid-template-columns:720px">{"".join(some)}</div>', 16))
        with open(f"{tmp}/list", "w") as f:
            for i, (body, wait) in enumerate(frames):
                shot(f"{tmp}/{i}.png", size, body)
                f.write(f"file '{tmp}/{i}.png'\nduration {wait / 6:.3f}\n")
            f.write(f"file '{tmp}/{len(frames) - 1}.png'\n")
        subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", f"{tmp}/list", "-vf",
                        "fps=6,split[a][b];[a]palettegen=max_colors=96[p];[b][p]paletteuse=dither=none", name], check=True)


def chat(name, height, *messages):
    shot(f"{HERE}/screenshots/{name}.png", (640, height), f'<div style="height:{height}px;padding:22px;display:grid;align-content:center;gap:18px">{"".join(messages)}</div>', 1.5)


if __name__ == "__main__":
    banner(f"{HERE}/banner.png", (1600, 800))
    shot(f"{HERE}/logo.png", (512, 512), f'<style>body{{background:transparent}}svg{{width:512px;display:block}}</style>{LOGO}')
    chat("login", 470, message(LOGIN, ["🔎 About 203.0.113.5"]))
    chat("address", 560, message(CARD, ["⛔ Block"], ["✅ Never block it"]))
    chat("block", 360, message(BLOCK, ["1 hour", "1 day", "7 days"]))
    chat("report", 260, message(REPORT))
    film(f"{HERE}/demo.gif")
