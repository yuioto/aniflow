# aniflow

A lightweight, programmable anime RSS & BitTorrent automation daemon powered by an embedded BitTorrent engine (`anacrolix/torrent`) and expression engine (`expr-lang/expr`).

## Core Principles

- **Thin Mechanism, Programmable Policy**: Keep static configuration minimal; filtering, directory layout, concurrency limits, seeding retention, disk LRU eviction, and notifications are all driven by `.expr` scripts.
- **Deep State Visibility**: Direct in-process access to `anacrolix/torrent` exposes multi-window transfer speeds, cross-restart seeding ratios, peer/swarm stats, and external facts (such as Bangumi watch status) to `expr`.
- **Zero-Dependency Anti-Leech Library (`pkg/guard`)**: Pure Go stdlib peer guard designed for low-RAM servers.

## Quick Start

```bash
cp aniflow.example.toml aniflow.toml
# Validate config and statically type-check all .expr scripts
aniflow check -c aniflow.toml
# Dry-run RSS fetch and preview planned download actions
aniflow plan feed -c aniflow.toml
# Start the daemon
aniflow run -c aniflow.toml
```
