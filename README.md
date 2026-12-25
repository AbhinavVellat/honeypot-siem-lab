# honeypot-siem-lab

A **SIEM built from scratch in Python**, monitoring a honeypot that is
exposed to the real internet. The honeypot pretends to be vulnerable services
(SSH, Telnet, HTTP), records everything attackers do, and ships those events to
the SIEM. The SIEM collects them, enriches them with geolocation and threat
reputation, runs detection rules mapped to MITRE ATT&CK, and shows the
results on a live dashboard.

> 🚧 **Status:** In development (started December 2026). See the roadmap below.

## Architecture

```
 Internet attackers
        │
        ▼
┌──────────────────────┐   JSON events   ┌──────────────────────────────────┐
│  HONEYPOT  (Python)  │ ──────────────► │  SIEM  (Python, from scratch)    │
│  fake SSH    :22     │                 │  1. Collector  – receives events │
│  fake Telnet :23     │                 │  2. Parser     – normalizes      │
│  fake HTTP   :80     │                 │  3. Enrichment – GeoIP, abuse    │
└──────────────────────┘                 │  4. Storage    – database        │
                                         │  5. Detection  – ATT&CK rules    │
                                         │  6. Dashboard  – map, alerts     │
                                         └──────────────────────────────────┘
```

## Repository layout

| Folder | Purpose |
|---|---|
| `honeypot/` | Fake services that attackers connect to |
| `siem/` | Collector, parser, enrichment, storage, dashboard |
| `siem/rules/` | Detection rules, each mapped to a MITRE ATT&CK technique |
| `deploy/` | Scripts to set up and harden the cloud server |
| `docs/` | Architecture notes and the findings report |
| `tests/` | Automated tests for the parsers and detections |

## Roadmap

- [ ] Fake SSH honeypot, deployed live on a cloud server
- [ ] Telnet + HTTP honeypots
- [ ] SIEM collector and storage
- [ ] GeoIP / reputation enrichment
- [ ] Detection rules mapped to MITRE ATT&CK
- [ ] Dashboard (attack map, top attackers, alert queue)
- [ ] Discord alerting
- [ ] Tests and CI
- [ ] Findings report from real attack data

## Safety

- The honeypot never executes attacker commands; it only simulates responses.
- It runs on an isolated cloud server, never on a home network.
- Raw captures (attacker IPs, passwords, downloaded files) are not committed
  to this repo; only sanitized, aggregated findings are published.

## License

[MIT](LICENSE)
