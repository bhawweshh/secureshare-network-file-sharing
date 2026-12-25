"""Helper script to launch the server and three independent client GUI windows for local demo."""

from __future__ import annotations

import argparse
import subprocess
import sys
import time
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Launch SecureShare server and three independent GUI client instances."
    )
    parser.add_argument(
        "--server-config",
        default=str(PROJECT_ROOT / "config" / "server_config.json"),
    )
    parser.add_argument(
        "--client-config",
        default=str(PROJECT_ROOT / "config" / "client_config.json"),
    )
    args = parser.parse_args(argv)

    cert_path = PROJECT_ROOT / "certificates" / "server.crt"
    if not cert_path.exists():
        print("Generating TLS certificates first...")
        subprocess.run([sys.executable, str(PROJECT_ROOT / "scripts" / "generate_certificates.py")], check=True)

    print("Starting SecureShare server...")
    server_proc = subprocess.Popen(
        [sys.executable, str(PROJECT_ROOT / "server" / "main.py"), "--config", args.server_config],
        cwd=str(PROJECT_ROOT),
    )
    time.sleep(1.2)

    client_procs: list[subprocess.Popen[bytes]] = []
    for idx in range(1, 4):
        print(f"Launching client window {idx}...")
        proc = subprocess.Popen(
            [
                sys.executable,
                str(PROJECT_ROOT / "client" / "main.py"),
                "--config",
                args.client_config,
                "--title",
                f"SecureShare Client #{idx}",
            ],
            cwd=str(PROJECT_ROOT),
        )
        client_procs.append(proc)

    print("Demo running. Close all client windows or press Ctrl+C to stop.")
    try:
        for proc in client_procs:
            proc.wait()
    except KeyboardInterrupt:
        pass
    finally:
        for proc in client_procs:
            if proc.poll() is None:
                proc.terminate()
        if server_proc.poll() is None:
            server_proc.terminate()
            server_proc.wait(timeout=5)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
