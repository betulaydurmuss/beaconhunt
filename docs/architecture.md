# Architecture

```mermaid
flowchart LR
  Z[Zeek conn.log TSV / JSON] --> C[connlog]
  Q[Squid access.log] --> C
  T[tail: poll, rotation, truncation] --> C
  C --> S[store]
  S --> B[beacon: check-ins and scores]
  A[allow: CIDR, host, port] --> B
  B --> S
  S --> R[report: summary, rhythm, hosts]
  R --> CLI[scan: table / json / markdown]
  S --> H[server: JSON API + SSE]
  H --> UI[embedded panel]
  G[demo generator, RFC 5737] --> S
```

## Packages

| Package | Role |
|---|---|
| `internal/connlog` | Reads Zeek conn.log in TSV (honouring `#separator` and `#fields`) or JSON, and Squid native access.log, into one connection shape. A `server_name` column, when present, names the destination. |
| `internal/stats` | Quantiles, median absolute deviation, Bowley skewness. |
| `internal/beacon` | Groups connections into conversations, merges bursts into check-ins and scores the rhythm. |
| `internal/allow` | Allowlist of address prefixes, host suffixes and ports for traffic that is periodic by design. |
| `internal/attack` | The ATT&CK techniques beacons map to. |
| `internal/report` | Summary for the panel and the `scan` renderers. |
| `internal/tail` | Follows a growing log. |
| `internal/store` | Holds a bounded window of connections, re-scores on a timer and fans updates out over SSE. |
| `internal/server` | JSON API, event stream, token guard, security headers and the embedded UI. |
| `internal/demo` | A synthetic day of browsing with five implants and two allowlisted periodic services. |

## Scoring

A conversation is source, destination (the host name when known, so a C2
domain that rotates addresses stays one conversation) and port. Calls less
than `-merge` apart are folded into one check-in. With at least
`-min-checkins` check-ins and a median gap of `-min-period` or more, four
measures are computed:

| Measure | Formula | Weight |
|---|---|---|
| skew | `1 - abs(Bowley skewness of gaps)` | 0.20 |
| dispersion | `1 - MAD(gaps) / median(gaps)` | 0.35 |
| coverage | share of buckets of `max(2 x period, 60 s)` across the span with a check-in | 0.25 |
| size | mean of skew and dispersion scores of bytes sent per check-in | 0.20 |

The weighted total is the score. 0.6 makes a beacon; 0.75, 0.85 and 0.92 mark
medium, high and critical. Robust statistics keep a missed check-in, which
doubles one gap, from sinking an otherwise perfect beacon. Implant jitter
spreads the gaps, lowering dispersion, but keeps them symmetric and evenly
spread over time, so skew and coverage still hold.

## Live mode

`serve -follow` and `serve -demo` ingest lines as they arrive and push the raw
connections to the panel at once; re-scoring runs every `-analyze-every`
(2 s by default) and only when something changed. The scope view scrolls in
real time and draws a ghost where each beacon's next check-in is due.
