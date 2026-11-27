# Educational Pure Python BitTorrent Client

> [Versão em Português / Portuguese Version](README.pt-BR.md)

A complete, modular, and educational BitTorrent client built in modern Python (with zero external dependencies for the protocol), implementing official BitTorrent standards (BEP 0003, BEP 0012, BEP 0020, BEP 0023).

The project is designed with strong separation of concerns, high testability, strict type hints, and an emphasis on architectural clarity for anyone looking to learn how the BitTorrent protocol truly works under the hood.

---

## Table of Contents

- [Overview and BitTorrent Protocol](#overview-and-bittorrent-protocol)
- [Implemented Features](#implemented-features)
- [Project Structure and Architecture](#project-structure-and-architecture)
- [Installation](#installation)
- [Usage](#usage)
- [Configuration Options](#configuration-options)
- [Running the Test Suite](#running-the-test-suite)
- [Known Limitations and Out of Scope](#known-limitations-and-out-of-scope)
- [License](#license)

---

## Overview and BitTorrent Protocol

BitTorrent is a peer-to-peer (P2P) file transfer protocol. Instead of downloading a file from a central server, the file is fragmented into smaller pieces distributed among multiple nodes (*peers*) participating in the swarm.

### The Lifecycle of a BitTorrent Download

The download process follows these sequential steps:

1. **Reading and parsing the `.torrent` file**: The `.torrent` file is read as raw bytes and decoded by the native Bencode parser. Extracted metadata includes file names, piece lengths, and SHA-1 hashes for every piece.

2. **Calculating the `info_hash`**: The `info` dictionary of the `.torrent` file is located in the original raw byte buffer via byte-precise slicing (avoiding re-serialization), and SHA-1 hashing is applied directly over those bytes. The resulting 20-byte digest serves as the unique identifier for the torrent across all tracker and peer communications.

3. **HTTP Tracker Communication**: The client sends an `HTTP GET` request announcing the start of the download. The request contains the `info_hash`, the generated `peer_id`, the local port, and progress metrics. The tracker responds with a list of peer IP addresses and ports participating in the swarm, usually in the compact 6-byte IPv4 binary format (BEP 0023).

4. **TCP Handshake with Peers**: For each peer in the list, the client establishes a TCP connection and performs the standard 68-byte handshake: protocol prefix (`BitTorrent protocol`), 8 reserved extension bytes (set to zero), 20-byte `info_hash`, and 20-byte `peer_id`. The peer replies with its own handshake; if the `info_hash` does not match, the connection is closed immediately.

5. **State Negotiation via Peer Wire Protocol**: Following the handshake, peers exchange state messages. The client sends `Interested` (id 2) to indicate it wishes to download data. The peer responds with `Unchoke` (id 1) when it unblocks transmission. The peer also advertises available pieces via a `Bitfield` (id 5) or individual `Have` (id 4) messages. `Choke` (id 0) and `Not Interested` (id 3) messages signal transmission suspension and lack of interest, respectively.

6. **Block Selection and Requesting (Rare Piece First)**: The `PieceManager` aggregates bitfields across all connected peers and calculates the swarm frequency of each piece. Rarest pieces are given highest priority. Each piece is broken down into 16 KiB blocks, and `Request` (id 6) messages are dispatched with pipelining (multiple concurrent in-flight requests per peer) to maximize bandwidth utilization.

7. **Reception, Validation, and Assembly**: As `Piece` (id 7) data messages arrive, blocks are assembled in memory by the `PieceManager`. Once all blocks belonging to a piece are received, the assembled piece is validated against its SHA-1 hash from the torrent metadata. If valid, the piece is marked complete; otherwise, all its blocks are discarded and re-requested.

8. **Disk Persistence**: Once all pieces are verified successfully, data is flushed to the target destination file or directory structure, and the tracker is notified with a `completed` event.

---

## Implemented Features

- **100% Native Bencode Parser**: Pure Python decoder and encoder with strict specification adherence (BEP 0003), malformed integer rejection, and DoS mitigation (recursion depth and data size limits).
- **Byte-Precise `info_hash` Extraction**: Direct slicing on the original input buffer, ensuring SHA-1 digests are never corrupted by re-serialization inconsistencies.
- **`.torrent` Metadata Extraction**: Full support for both Single-file and Multi-file torrent specifications (automatic directory tree creation).
- **HTTP/HTTPS Tracker Client**: Built with `urllib.request` using strict URL-encoding (`quote_from_bytes`), multi-tracker/tier failover support (*announce-list* BEP 0012).
- **Compact Peer Decoding**: Supports both compact 6-byte IPv4 peer lists (BEP 0023) and standard dictionary formats.
- **Robust Peer Wire Protocol**:
	- 68-byte handshake;
	- TCP stream defragmentation with exact framing and buffering for coalesced packets;
	- Standard message support: `Keep-Alive`, `Choke`, `Unchoke`, `Interested`, `Not Interested`, `Have`, `Bitfield`, `Request`, `Piece`, `Cancel`, `Port`.
- **Request Pipelining**: Concurrently sends multiple 16 KiB in-flight block requests per peer to maximize network throughput.
- **Thread-Safe Piece Manager**: Out-of-order block assembly, duplicate discard logic, and thread-safe lock protection.
- **Rare Piece First Strategy**: Dynamic prioritization targeting the rarest pieces across the swarm.
- **Cryptographic SHA-1 Integrity Validation**: Rigorous verification of 100% of pieces prior to disk persistence.
- **Concurrent Multi-Peer Downloads**: Worker threads with isolated failure domains (peer disconnects automatically re-enqueue pending blocks).
- **Auto-Resume Capability**: SHA-1 verification of pre-existing target files on disk, resuming only incomplete or missing pieces.
- **Security & Sanitization**: Path traversal mitigation for file names and strict socket memory limits.
- **Interactive CLI**: Command-line interface featuring real-time progress bars, download speed metrics, and metadata inspection (`--info`).

---

## Project Structure and Architecture

```
simple-bittorrent-client/
├── main.py                     # Root entry point for quick execution
├── README.md                   # Complete documentation (English)
├── README.pt-BR.md             # Complete documentation (Portuguese)
├── pyproject.toml              # Python project metadata
├── src/                        # Modular source code
│   ├── __init__.py             # Public package exports
│   ├── bencode.py              # Pure Python Bencode parser and serializer
│   ├── hash_utils.py           # Centralized SHA-1 hashing helpers
│   ├── torrent.py              # .torrent metadata parsing and info_hash extraction
│   ├── tracker.py              # HTTP Tracker client (urllib) and peer parsing
│   ├── peer.py                 # TCP Wire Protocol, Handshake, Bitfield, and Messages
│   ├── piece_manager.py        # Piece/block tracking, SHA-1 checks, and Rarest First
│   ├── client.py               # Unified multi-peer download orchestrator
│   └── cli.py                  # Command-line interface (CLI)
└── tests/                      # Automated test suite (200+ tests)
    ├── __init__.py
    ├── simulators.py           # Local mock servers for HTTP Tracker and TCP Peers
    ├── test_bencode.py         # Bencode parser unit tests
    ├── test_hash_utils.py      # SHA-1 hashing unit tests
    ├── test_torrent.py         # Torrent metadata and info_hash integrity tests
    ├── test_tracker.py         # HTTP Tracker client tests
    ├── test_peer.py            # Wire protocol framing and socket tests
    ├── test_piece_manager.py   # Block assembler and piece validation tests
    ├── test_rarest_first.py    # Rare Piece First algorithm tests
    ├── test_client.py          # Integrated client unit tests
    ├── test_multi_peer.py      # Concurrent multi-peer download tests
    ├── test_integration.py     # End-to-end integration tests (E2E)
    ├── test_robustness.py      # Network resilience and fault recovery tests
    └── test_security.py        # Security tests (Path Traversal, DoS boundaries)
```

### Module Relationships

The entry point is `main.py` (or `src/cli.py`), which initializes and invokes `TorrentClient` (`src/client.py`). `TorrentClient` acts as the coordinator across all subsystems:

- **`HTTPTrackerClient` (`src/tracker.py`)**: Queried by `TorrentClient` to obtain the peer list from the HTTP tracker. Internally leverages `bencode.py` to parse tracker responses and `hash_utils.py` to build announce URLs.

- **`PieceManager` (`src/piece_manager.py`)**: Maintains the state of all download pieces and blocks. Queried by `TorrentClient` to determine which block to request next (via Rare Piece First) and consumes incoming blocks delivered by peers. Uses `hash_utils.py` to validate piece SHA-1 hashes.

For each peer discovered, `TorrentClient` instantiates a `PeerConnection` (`src/peer.py`), encapsulating the TCP socket, handshake, and wire protocol messaging. `TorrentClient` coordinates `PeerConnection` and `PieceManager`: it fetches the next block candidate from `PieceManager`, sends the `Request` over `PeerConnection`, and feeds the received block back to `PieceManager`.

The low-level modules `bencode.py` and `hash_utils.py` are shared utilities without dependencies on any other internal project modules.

---

## Installation

### Prerequisites

- Python 3.8+ (Python 3.10 or higher recommended).

### Cloning the Repository

```bash
git clone https://github.com/fabricio-araujo94/simple-bittorrent-client.git
cd simple-bittorrent-client
```

---

## Usage

You can run the client directly using `main.py` or as module `src.cli`:

### A. Inspect Torrent Metadata (Without Starting Download)

```bash
python main.py path/to/file.torrent --info
```

### B. Download a Torrent

```bash
# Basic download saving to the current directory
python main.py path/to/file.torrent

# Download specifying destination directory and worker thread count
python main.py path/to/file.torrent -o ./downloads -w 8 -f 6

# Download resuming pre-existing partial files
python main.py path/to/file.torrent -o ./downloads --auto-resume

# Download with verbose debug logging enabled
python main.py path/to/file.torrent -v
```

---

## Configuration Options

When using the command-line interface (`main.py` / `src.cli`), the following parameters are available:

| Parameter               | Default             | Description                                                                     |
| :---------------------- | :------------------ | :------------------------------------------------------------------------------ |
| `torrent`               | (Required)          | Path to the `.torrent` file.                                                    |
| `-o`, `--output`        | `.` (Current dir)   | Output destination directory or file where downloaded content will be saved.    |
| `-w`, `--workers`       | `4`                 | Number of concurrent worker threads connecting to peers simultaneously.        |
| `-f`, `--max-in-flight` | `4`                 | Maximum concurrent in-flight 16 KB `Request` messages per peer (*pipelining*).   |
| `-t`, `--timeout`       | `10.0`              | Socket timeout in seconds for peer network operations.                          |
| `--tracker-timeout`     | `15.0`              | HTTP timeout in seconds for tracker announce requests.                          |
| `-p`, `--port`          | `6881`              | Local TCP port advertised to the tracker during announce.                       |
| `--auto-resume`         | `False`             | Scans and validates pre-existing destination files with SHA-1 before download.  |
| `--info`                | `False`             | Prints formatted torrent metadata and exits without downloading.                |
| `-v`, `--verbose`       | `False`             | Enables detailed `DEBUG` logging output.                                        |

---

## Running the Test Suite

The project includes an extensive test suite covering unit tests, security validations, and end-to-end integration tests using local mock HTTP Trackers and BitTorrent peers.

To run all tests using Python's built-in test runner:

```bash
python -m unittest discover -s tests
```

To run a specific test module:

```bash
# Bencode parser tests
python -m unittest tests/test_bencode.py

# Rare Piece First strategy tests
python -m unittest tests/test_rarest_first.py

# End-to-end integration tests
python -m unittest tests/test_integration.py

# Security and robustness tests
python -m unittest tests/test_security.py
```

If `pytest` is installed in your environment, you can also run:

```bash
pytest -v
```

---

## Known Limitations and Out of Scope

Because this is an educational client designed for clarity, specification compliance, and zero third-party dependencies, some advanced BitTorrent extensions are intentionally out of scope:

1. **UDP Trackers (BEP 0015)**: The client exclusively supports HTTP and HTTPS trackers. Torrents relying solely on `udp://` tracker URLs will not announce.
2. **DHT / Distributed Hash Table (BEP 0005)**: Kademlia DHT protocol is not implemented for trackerless magnet links.
3. **uTP / Micro Transport Protocol (BEP 0029)**: Network connections rely strictly on standard TCP sockets (no UDP-based uTP framing).
4. **Protocol Encryption (MSE / PE)**: Connections to peers that mandate header encryption will be dropped during handshake.
5. **Dynamic Local Choking Algorithm (Active Seeding)**: The client prioritizes reliable downloads and integrity verification. While it completes handshakes, transmits `Have` messages, and reports `completed` to trackers, continuous *tit-for-tat* seeding algorithms to other leechers are not implemented.
