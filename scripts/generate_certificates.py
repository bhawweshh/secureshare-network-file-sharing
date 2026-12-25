"""Generate self-signed X.509 v3 TLS certificate and private key for SecureShare."""

from __future__ import annotations

import argparse
import ipaddress
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


WINDOWS_OPENSSL_CANDIDATES = (
    r"C:\Program Files\Git\usr\bin\openssl.exe",
    r"C:\Program Files\Git\mingw64\bin\openssl.exe",
    r"C:\Program Files (x86)\Git\usr\bin\openssl.exe",
)


def find_openssl() -> str:
    """Locate the OpenSSL executable on PATH or standard Windows Git locations."""
    found = shutil.which("openssl")
    if found:
        return found
    for candidate in WINDOWS_OPENSSL_CANDIDATES:
        if Path(candidate).exists():
            return candidate
    raise FileNotFoundError(
        "OpenSSL executable not found. Install OpenSSL or Git for Windows and ensure openssl is on PATH."
    )


def generate_self_signed_cert(
    cert_path: Path,
    key_path: Path,
    common_name: str = "localhost",
    extra_ips: list[str] | None = None,
    extra_dns: list[str] | None = None,
    days: int = 365,
) -> None:
    """Generate a 2048-bit RSA key and X.509 v3 certificate with SAN entries."""
    openssl_bin = find_openssl()
    cert_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.parent.mkdir(parents=True, exist_ok=True)

    dns_names = ["localhost"]
    if common_name not in dns_names:
        try:
            ipaddress.ip_address(common_name)
        except ValueError:
            dns_names.append(common_name)
    for d in extra_dns or []:
        if d not in dns_names:
            dns_names.append(d)

    ip_addrs = ["127.0.0.1", "::1"]
    for ip in extra_ips or []:
        ipaddress.ip_address(ip)
        if ip not in ip_addrs:
            ip_addrs.append(ip)

    san_entries = [f"DNS.{i + 1} = {name}" for i, name in enumerate(dns_names)]
    san_entries.extend(f"IP.{i + 1} = {ip}" for i, ip in enumerate(ip_addrs))

    cnf_content = "\n".join(
        [
            "[req]",
            "default_bits = 2048",
            "prompt = no",
            "default_md = sha256",
            "x509_extensions = v3_req",
            "distinguished_name = dn",
            "",
            "[dn]",
            "C = DE",
            "O = SecureShare University Assessment",
            f"CN = {common_name}",
            "",
            "[v3_req]",
            "subjectAltName = @alt_names",
            "basicConstraints = CA:FALSE",
            "keyUsage = digitalSignature, keyEncipherment",
            "extendedKeyUsage = serverAuth",
            "",
            "[alt_names]",
            *san_entries,
            "",
        ]
    )

    with tempfile.NamedTemporaryFile("w", suffix=".cnf", delete=False, encoding="utf-8") as tmp:
        tmp.write(cnf_content)
        tmp_path = Path(tmp.name)

    try:
        cmd = [
            openssl_bin,
            "req",
            "-x509",
            "-nodes",
            "-days",
            str(days),
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key_path),
            "-out",
            str(cert_path),
            "-config",
            str(tmp_path),
        ]
        result = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if result.returncode != 0:
            raise RuntimeError(f"OpenSSL failed ({result.returncode}): {result.stderr.strip()}")
        try:
            os.chmod(key_path, 0o600)
        except OSError:
            pass
    finally:
        tmp_path.unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    project_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description="Generate SecureShare TLS certificates.")
    parser.add_argument("--cert", default=str(project_root / "certificates" / "server.crt"))
    parser.add_argument("--key", default=str(project_root / "certificates" / "server.key"))
    parser.add_argument("--cn", default="localhost", help="Certificate Common Name")
    parser.add_argument("--ip", action="append", default=[], help="Additional SAN IP address (for LAN demos)")
    parser.add_argument("--dns", action="append", default=[], help="Additional SAN DNS hostname")
    parser.add_argument("--days", type=int, default=365, help="Validity period in days")
    args = parser.parse_args(argv)

    try:
        generate_self_signed_cert(
            cert_path=Path(args.cert),
            key_path=Path(args.key),
            common_name=args.cn,
            extra_ips=args.ip,
            extra_dns=args.dns,
            days=args.days,
        )
    except Exception as exc:
        print(f"Error generating certificates: {exc}", file=sys.stderr)
        return 1

    print(f"Generated TLS certificate: {Path(args.cert).resolve()}")
    print(f"Generated TLS private key: {Path(args.key).resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
