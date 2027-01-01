#!/usr/bin/env python3
"""Talks to the collector's socket the way an attacker would.
ask.py 'TEXT'   sends the text and prints the start of the answer
ask.py --flood  sends 300 broken, cut, random and very long requests"""
import os
import random
import socket
import sys

PATH = "/run/serverqalqon/collector.sock"


def ask(data, finish=True):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(90)
    try:
        s.connect(PATH)
        s.sendall(data)
        if not finish:
            return b"(left in the middle)"
        s.shutdown(socket.SHUT_WR)
        answer = b""
        while chunk := s.recv(65536):
            answer += chunk
        return answer or b"(closed without an answer)"
    except OSError as e:
        return f"({e})".encode()
    finally:
        s.close()


if len(sys.argv) != 2:
    sys.exit(__doc__)
if sys.argv[1] == "--flood":
    good = b'{"v":1,"op":"ports"}\n'
    seen = {}
    for i in range(300):
        kind = i % 5
        data = [os.urandom(random.randint(1, 900)), good[:random.randint(1, len(good) - 2)], b"A" * 5_000_000,
                b"[" * 1000, b'{"v":1,"op":"ports","path":"/etc/shadow"}\n'][kind]
        answer = ask(data, finish=i % 7 != 0)[:60]
        seen[answer] = seen.get(answer, 0) + 1
    for answer, count in seen.items():
        print(count, answer.decode(errors="replace").strip())
else:
    answer = ask(sys.argv[1].encode() + b"\n")
    print(answer[:600].decode(errors="replace"), f"... {len(answer)} bytes" if len(answer) > 600 else "")
