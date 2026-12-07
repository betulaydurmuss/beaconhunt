<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/wordmark-dark.svg">
    <img src="docs/assets/wordmark-light.svg" alt="beaconhunt" width="400">
  </picture>
</p>

<p align="center">Finds command-and-control beacons in Zeek and Squid logs by scoring the rhythm of outbound connections.</p>

<p align="center">
  <a href="https://github.com/betulaydurmuss/beaconhunt/actions/workflows/ci.yml"><img src="https://github.com/betulaydurmuss/beaconhunt/actions/workflows/ci.yml/badge.svg" alt="ci"></a>
  <a href="https://github.com/betulaydurmuss/beaconhunt/actions/workflows/codeql.yml"><img src="https://github.com/betulaydurmuss/beaconhunt/actions/workflows/codeql.yml/badge.svg" alt="codeql"></a>
  <img src="https://img.shields.io/badge/go-1.25-00ADD8" alt="Go 1.25">
  <img src="https://img.shields.io/badge/dependencies-none-39ff9f" alt="no dependencies">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT"></a>
</p>

![Overview](docs/screenshots/overview.png)

## What it does

Malware that has a foothold usually calls home on a timer: every minute, every
five minutes, every hour, often with some random jitter added. People do not
browse like that. beaconhunt reads connection logs, groups them into
conversations (internal host, destination, port), and scores how machine-regular
each conversation is.

The score combines four robust measures of the gaps between check-ins and the
bytes sent in each: symmetry (Bowley skewness), tightness (median absolute
deviation over median), coverage over time, and payload uniformity. Robust
statistics mean a single missed check-in does not hide a beacon, and jitter
lowers a score without erasing it. Every beacon is mapped to MITRE ATT&CK
techniques, and an allowlist sets aside traffic that is periodic by design,
such as NTP and update checks.

It reads:

- **Zeek conn.log** as TSV (honouring `#separator` and `#fields`) or JSON; an
  optional `server_name` column names TLS destinations
- **Squid native access.log**, using the requested host as the destination

It is a single static binary built only on the Go standard library.

| Signal | Technique |
|---|---|
| beacon over HTTP or TLS, or with a host name | T1071.001 Web Protocols |
| beacon to port 53 | T1071.004 DNS |
| beacon on another port | T1071 Application Layer Protocol |
| beacon over TLS | T1573 Encrypted Channel |
| HTTP or TLS on a non-standard port | T1571 Non-Standard Port |
| large, uniform uploads on a schedule | T1029 Scheduled Transfer, T1041 Exfiltration Over C2 Channel |

## Architecture

```mermaid
flowchart LR
  Z[Zeek conn.log] --> C[connlog]
  Q[Squid access.log] --> C
  T[tail] --> C
  C --> S[store]
  S --> B[beacon scoring]
  A[allowlist] --> B
  B --> S
  S --> R[report]
  R --> CLI[table / json / markdown]
  S --> H[server: API + SSE]
  H --> UI[embedded panel]
```

The scoring formula and package layout are in [docs/architecture.md](docs/architecture.md).

## Screenshots

The scope draws every beacon as an oscilloscope trace: each pulse is a check-in,
and the dashed ghost on the right marks when the next one is due.

![Scope](docs/screenshots/scope.png)

| Rhythm map | Beacon detail |
|---|---|
| ![Rhythm map](docs/screenshots/rhythm.png) | ![Beacon detail](docs/screenshots/beacon.png) |
| **Beacons** | **Hosts** |
| ![Beacons](docs/screenshots/beacons.png) | ![Hosts](docs/screenshots/hosts.png) |
| **Destinations** | **ATT&CK** |
| ![Destinations](docs/screenshots/dests.png) | ![ATT&CK](docs/screenshots/attack.png) |
| **Connections** | **About** |
| ![Connections](docs/screenshots/conns.png) | ![About](docs/screenshots/about.png) |

## Install

```bash
go install github.com/betulaydurmuss/beaconhunt/cmd/beaconhunt@latest
```

Or download a binary from [Releases](https://github.com/betulaydurmuss/beaconhunt/releases), or run the container:

```bash
docker compose -f deploy/docker-compose.yml up --build   # http://127.0.0.1:8741/?token=change-me
```

## Usage

```bash
beaconhunt scan conn.log                               # table of beacons
beaconhunt scan -allow allow.txt conn.*.log            # set aside expected periodic traffic
beaconhunt scan -format json -min-severity high conn.log
beaconhunt scan -format markdown access.log > report.md
beaconhunt scan -fail-on high conn.log                 # exit 1 for CI or cron

beaconhunt watch /opt/zeek/logs/current/conn.log       # print beacons as they emerge
beaconhunt serve -follow /opt/zeek/logs/current/conn.log
beaconhunt serve -demo                                 # synthetic day plus live traffic

beaconhunt demo -out conn.log -allow-out allow.txt     # write the synthetic log
```

Tuning flags shared by `scan`, `watch` and `serve`: `-min-checkins` (12),
`-min-score` (0.6), `-min-period` (10s), `-merge` (1s) and `-allow`.

An allowlist has one entry per line: an address or CIDR, a host name (which also
matches its subdomains) or `port:N`.

```text
$ beaconhunt scan -allow testdata/allow.txt testdata/conn.log
beaconhunt: 6527 records, 6527 connections, 2026-11-30 15:00:02 to 2026-11-30 20:59:56 UTC
conversations 584  scored 30  beacons 30  hosts 27  destinations 22  risk 98/100

SEVERITY  SCORE  SOURCE      DESTINATION                   PERIOD  JITTER  CHECK-INS  TECHNIQUE
CRITICAL  0.975  10.20.1.23  cdn-sync.example.net:443      1m      2%      361        T1071.001,T1573
CRITICAL  0.963  10.20.1.31  198.51.100.23:53              5m      1%      72         T1071.004
CRITICAL  0.942  10.20.1.44  203.0.113.201:4444            1m59s   8%      181        T1071.001,T1573,T1571
HIGH      0.882  10.20.1.17  telemetry.example.org:80      30s     22%     724        T1071.001
HIGH      0.871  10.20.1.12  backup-sync.example.com:8443  14m44s  3%      24         T1071.001,T1573,T1029,T1041
```

The other 25 beacons in that run are the allowlisted NTP and update checks; pass
`-show-allowed` to list them.

## Security note

beaconhunt is passive: it reads logs and never sends traffic anywhere. The panel
exposes traffic metadata, so `serve` listens on loopback only and refuses any
other address unless `-allow-remote` is passed. When exposing it, set `-token`
(or `BEACONHUNT_TOKEN`); the token is compared in constant time. The demo data
and every test use RFC 5737 documentation addresses and RFC 2606 example
domains. See [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE), Copyright (c) 2026 Betülay Durmuş
