# SecureShare Installation and Setup Guide

## 1. Prerequisites

- **Python**: Version **3.11 or later** (verified on Python 3.12.0).
- **Tkinter**: Included in standard Windows/macOS Python installers; on Debian/Ubuntu Linux install `python3-tk` if missing.
- **OpenSSL**: Required once to generate local TLS certificates (on Windows, Git for Windows bundles `C:\Program Files\Git\usr\bin\openssl.exe`, which `generate_certificates.py` detects automatically).
- **External Python packages**: **None required** (uses Python standard library exclusively).

Verify Python and Tkinter availability:

```powershell
python --version
python -c "import tkinter, ssl, sqlite3, hashlib, secrets, unittest; print('All required modules available')"
```

## 2. Clone or Open Project Directory

```powershell
cd "c:\Users\user\Downloads\24-12-2026\B205 Reassessment Brief\SecureShare"
```

## 3. Generate TLS Certificates

### Localhost Demonstration

```powershell
python scripts/generate_certificates.py
```

This creates:
- `certificates/server.crt` (X.509 v3 certificate with SAN `DNS:localhost`, `IP:127.0.0.1`, `IP:::1`)
- `certificates/server.key` (RSA 2048-bit private key, excluded from Git)

### Local Area Network (LAN) Demonstration

Include the server machine's LAN IP (for example `192.168.1.50`) so strict TLS hostname/IP verification succeeds across machines:

```powershell
python scripts/generate_certificates.py --ip 192.168.1.50
```

Copy `certificates/server.crt` (public certificate only — **never** `server.key`) to each remote client machine and point `trusted_cert_path` in `config/client_config.json` to it.

## 4. Database Initialisation and Demo Users

The SQLite database (`data/secureshare.db`) is automatically created on first server startup. To pre-initialise the database and create the three demonstration accounts (`demo_user1`, `demo_user2`, `demo_user3`) without hardcoding passwords:

**Interactive password entry (recommended):**

```powershell
python scripts/setup_demo.py
```

**Or generate random demonstration passwords (printed once to console):**

```powershell
python scripts/setup_demo.py --generate
```

## 5. Configuration Files

- **Server**: [config/server_config.json](file:///C:/Users/user/Downloads/24-12-2026/B205%20Reassessment%20Brief/SecureShare/config/server_config.json)
  - Key settings: `server_ip` (`"127.0.0.1"`, or `"0.0.0.0"` for LAN), `server_port` (`9443`), `storage_dir`, `database_path`, `logging_dir`, `chunk_size` (`65536`), `max_file_size` (`104857600`), `max_message_size` (`1048576`), `max_connections` (`20`), `socket_timeout` (`60.0`), `password_hash_iterations` (`200000`), `tls_cert_path`, `tls_key_path`, `log_level`.
- **Client**: [config/client_config.json](file:///C:/Users/user/Downloads/24-12-2026/B205%20Reassessment%20Brief/SecureShare/config/client_config.json)
  - Key settings: `server_ip` (`"127.0.0.1"`), `server_port` (`9443`), `trusted_cert_path`, `logging_dir`, `chunk_size`, `max_message_size`, `socket_timeout`, `default_download_dir`, `log_level`.

## 6. Running the Server and Three Clients

### Start Server

```powershell
python server/main.py
```

### Start Three Independent Client GUIs (in separate terminals)

```powershell
python client/main.py --title "SecureShare - Client 1"
python client/main.py --title "SecureShare - Client 2"
python client/main.py --title "SecureShare - Client 3"
```

### Or Launch All via Demo Launcher

```powershell
python scripts/run_demo.py
```

## 7. Running Automated Tests

```powershell
python -m unittest discover -s tests -v
```

## 8. Troubleshooting

| Issue | Cause & Resolution |
|---|---|
| `TLS certificate error: server.crt not found` | Run `python scripts/generate_certificates.py` before starting the server. |
| `OpenSSL executable not found` | Install OpenSSL or Git for Windows and ensure `openssl` is in PATH. |
| `SSL: CERTIFICATE_VERIFY_FAILED` on LAN | Regenerate certificate with `--ip <SERVER_LAN_IP>` and copy `server.crt` to the client. |
| `Address already in use` | Another process is bound to port `9443`; stop it or change `server_port` in both JSON config files. |
| `ModuleNotFoundError: No module named '_tkinter'` (Linux) | Install OS package `python3-tk` (`sudo apt install python3-tk`). |
