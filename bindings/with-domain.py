#!/usr/bin/env python3
"""Runs a command against a fresh domain: a storage node, and a device set
up with the `kontor` program, in a temporary directory. The command finds
the device's directory in KONTOR_DIR. The node is stopped afterwards.

    bindings/with-domain.py --bin target/release -- python3 -m unittest ...
"""

import argparse
import os
import subprocess
import sys
import tempfile


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--bin", required=True, help="where kontor and kontor-server are")
    p.add_argument("command", nargs="+")
    a = p.parse_args()
    kontor = os.path.join(a.bin, "kontor")
    server = os.path.join(a.bin, "kontor-server")
    with tempfile.TemporaryDirectory(prefix="kontor-") as top:
        device = os.path.join(top, "device")
        said = subprocess.run(
            [kontor, "key", "--dir", device, "--log", "kontor.test/home"],
            check=True, capture_output=True, text=True,
        ).stdout
        client = next(l.split()[1] for l in said.splitlines() if l.startswith("--client "))
        node = subprocess.Popen(
            [server, "--listen", "127.0.0.1:0", "--key", os.path.join(top, "node.key"),
             "--data", os.path.join(top, "a"), "--data", os.path.join(top, "b"),
             "--page-size", "4096", "--client", client],
            stdout=subprocess.PIPE, text=True,
        )
        try:
            identity, address = node.stdout.readline().split()[:2]
            subprocess.run(
                [kontor, "init", "--dir", device, "--node", f"{identity}@{address}", "--no-witness"],
                check=True, capture_output=True,
            )
            env = dict(os.environ, KONTOR_DIR=device)
            return subprocess.run(a.command, env=env).returncode
        finally:
            node.kill()
            node.wait()


if __name__ == "__main__":
    sys.exit(main())
