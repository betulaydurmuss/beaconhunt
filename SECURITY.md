# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[security advisories](https://github.com/betulaydurmuss/beaconhunt/security/advisories/new)
rather than a public issue. Include the version, the input that triggers the
problem and its impact.

## Design notes

- beaconhunt only reads logs; it never opens outbound connections.
- `serve` binds to loopback and refuses other addresses unless `-allow-remote`
  is given. When exposing it, always set `-token` (or `BEACONHUNT_TOKEN`); the
  token is compared in constant time.
- The panel sends a strict Content-Security-Policy with no inline script or
  style, and API responses are marked `no-store`.
- Log content is attacker-controlled (host names, URLs). The panel escapes
  every value before rendering it.
