# SecureShare Protocol and Architectural Analysis

## 1. Transport Protocol Selection: Why TCP?

SecureShare uses **Transmission Control Protocol (TCP)** over IPv4 (`socket.AF_INET`, `socket.SOCK_STREAM`) for every control and file-transfer exchange.

### Advantages of TCP for SecureShare
1. **Guaranteed Delivery & Retransmission**: File chunks and JSON control commands cannot tolerate silent packet loss. TCP automatically detects dropped segments via sequence numbers and ACKs and retransmits them.
2. **In-Order Byte Delivery**: Chunks arrive in exact byte order, avoiding the need to reimplement sliding-window ordering, selective ACKs, and congestion control over raw datagrams.
3. **Flow & Congestion Control**: TCP dynamically scales throughput (`cwnd` / `rwnd`) to match network capacity and receiver disk/socket buffer speed.
4. **TLS Compatibility**: Standard TLS (`ssl.SSLContext`) operates natively over stream-oriented TCP connections.

### Limitations of TCP
1. **Head-of-Line (HoL) Blocking**: A single lost packet stalls delivery of subsequent packets on that TCP connection until retransmitted.
2. **Connection & Handshake Overhead**: Establishing each connection incurs a TCP 3-way handshake plus TLS handshake latency.
3. **Byte-Stream Boundary Absence**: TCP does not preserve application message boundaries, requiring SecureShare's explicit 8-byte length-prefixed framing (`FRAME_HEADER_FORMAT = "!2sBBI"`) and `recv_exact()` loop.

### TCP vs. UDP Comparison

| Criterion | TCP (Selected) | UDP |
|---|---|---|
| Reliability | Guaranteed delivery with retransmission | Best-effort; packets may drop |
| Ordering | Strict byte-stream ordering | Unordered arrival |
| Flow / Congestion Control | Built-in | Must be custom-built in application |
| Framing | Byte stream (requires length prefix) | Message/datagram boundaries (MTU-limited) |
| TLS Support | Native (`ssl` stdlib) | Requires DTLS (not in Python stdlib `ssl`) |
| Best Fit | Reliable file transfer, metadata, auth | Real-time voice/video, telemetry |

## 2. Security Protocol Selection: Why TLS?

SecureShare wraps every TCP socket in **TLS 1.2+** (`ssl.PROTOCOL_TLS_SERVER` and `ssl.PROTOCOL_TLS_CLIENT`).

### Benefits of TLS
1. **Confidentiality**: Encrypts login credentials, resource passwords, filenames, metadata, and file contents in transit against passive eavesdropping on LANs.
2. **Integrity**: Authenticated encryption (AEAD cipher suites in TLS 1.2/1.3) detects tampering in flight.
3. **Server Authentication**: Client verifies the server's X.509 certificate (`CERT_REQUIRED` and `check_hostname=True`) against `trusted_cert_path`, mitigating man-in-the-middle impersonation.

### Limitations of TLS
1. **Self-Signed Trust Bootstrapping**: In a local university demonstration without a public CA, clients must explicitly trust the generated `certificates/server.crt` (which must include the server's LAN IP/hostname in Subject Alternative Names when demonstrated across machines).
2. **CPU Overhead & OpenSSL Threading Constraints**: TLS adds handshake latency and record encryption cost. Furthermore, Python's `ssl.SSLSocket` is not safe for simultaneous `recv()` and `send()` across threads without synchronization, which SecureShare solves via non-blocking sockets plus `_ssl_io_lock` and `select.select()`.
3. **Transport-Only Protection**: TLS protects data **in transit**; it does not encrypt files stored at rest on the server's disk.

## 3. Why a Custom Application-Layer Protocol?

Rather than using HTTP frameworks (`Flask`, `FastAPI`) or `ftplib`/`paramiko` (which are prohibited by the assessment brief), SecureShare defines a compact binary-framed protocol (`SS` magic + version + frame type + length):
- **Multiplexing Control, Progress, Notifications, and Binary Chunks**: A single TLS connection handles synchronous `REQUEST`/`RESPONSE` pairs (correlated by `request_id`), server-pushed `NOTIFICATION` and `PROGRESS` messages, and raw `BINARY_CHUNK` transfers without Base64 inflation (saving ~33% bandwidth compared to Base64 inside JSON).
- **Explicit Stream Integrity**: The `SS` magic header and bounded `PayloadLength` immediately catch desynchronized or oversized frames.

## 4. Client-Server vs. Peer-to-Peer Architecture

SecureShare adopts a **centralized client-server architecture**.

| Aspect | Client-Server (Selected) | Peer-to-Peer (P2P) |
|---|---|---|
| Metadata Consistency | Single authoritative SQLite database with ACID transactions | Distributed state; requires gossip/consensus and conflict resolution |
| Availability | Files remain downloadable even after uploader logs off | Depends on peer uptime unless replicated |
| Access Control & Passwords | Enforced centrally on server before any access or search disclosure | Hard to revoke or enforce uniformly across untrusted peers |
| Network Traversal | Single well-known server IP/port | Requires NAT traversal / hole punching |
| Single Point of Failure | Server downtime halts sharing (mitigated via persistent SQLite & backups) | No single central bottleneck |

## 5. Concurrency and Scalability Limitations

1. **Thread-per-Connection Model**: Each connected client consumes an OS thread (`ClientConnectionHandler`), which comfortably supports dozens of simultaneous users (and far exceeds the 3-client assessment minimum) but would face thread-scheduling and memory limits at thousands of concurrent clients compared to `asyncio`/epoll event loops.
2. **SQLite Write Serialization**: SQLite WAL allows concurrent reads alongside writes, but write transactions (`BEGIN IMMEDIATE`) serialize one writer at a time. Under heavy multi-user metadata churn, write throughput is bounded by single-disk fsync/commit speed.
3. **Single-Socket Head-of-Line Multiplexing**: Because binary file chunks and control frames share one TLS socket per client, saturating the TCP send buffer with a huge transfer can delay control replies on that same client until `send_lock` yields between 64 KB chunks (other clients remain unaffected).
