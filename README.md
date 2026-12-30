# Vuln Triage Workbench

A small, browser-only tool for prioritizing vulnerability scanner findings. Upload or paste a CSV export from Qualys, Tenable/Nessus, or Rapid7 (or load the built-in example dataset), and the workbench:

- matches each finding against an embedded snapshot of the **CISA Known Exploited Vulnerabilities (KEV)** catalog and embedded **FIRST EPSS** exploit-probability scores;
- assigns an SSVC-inspired priority (**Act**, **Attend**, **Track\***, **Track**) from exploitation status, internet exposure, and asset criticality;
- computes a transparent 0–100 composite risk score;
- tracks remediation SLA aging and documented exceptions;
- rolls risk up by host, draws summary charts, and writes an executive brief or an operational patch queue you can copy.

**Live site:** https://armstrma.github.io/vuln-triage-workbench/

## Privacy

Everything runs in your browser. Uploaded or pasted CSV data is parsed locally and is never uploaded, stored, or sent anywhere. The site makes no network requests at runtime other than the outbound reference links you click (CISA, FIRST, ISACA). There are no analytics or cookies.

## Example data

The page opens with a built-in **example dataset**: 50 synthetic bank findings across fictional `*.bank.local` hosts, using real CVE IDs. It is labeled as example data throughout, including in the generated summary (`[EXAMPLE DATASET — REPLACE WITH SCANNER EXPORT]`). Replace it with your own export.

## Data snapshots

| Source | Snapshot | Embedded |
| --- | --- | --- |
| [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Catalog version 2026.12.29, released 2026-12-29 9:48 AM PT (1,874 records total) | 110 curated and newest entries |
| [FIRST EPSS](https://www.first.org/epss/) | 2026-12-29 | 148 CVEs (probability and percentile) |

The snapshots are static and embedded in the page; they do not update automatically. Because only a subset of the KEV catalog is embedded, a CVE that is not flagged as KEV here may still be in the full catalog. CVEs without an embedded EPSS score show as "EPSS n/a", add 0 EPSS points, and are still triaged on KEV status, CVSS, exposure, and criticality; the page links to the FIRST API for live scores.

## How scoring works

**Exploitation state** (SSVC-inspired): *Active* if the CVE is in the embedded KEV snapshot or its EPSS is at or above the threshold (default 25%); *PoC* if EPSS is elevated (at least 40% of the threshold, minimum 5%) or CVSS is 9.0 or higher; otherwise *None*.

**Priority** combines exploitation, exposure (internet-facing vs internal), and asset criticality (High / Medium / Low):

- Active + (internet-facing or High criticality) → Act; Active + Medium → Attend; Active + Low internal → Track\*
- PoC + internet-facing + High → Act; PoC + (internet-facing or High) → Attend; PoC + Medium → Track\*; otherwise Track
- None + internet-facing + High + CVSS ≥ 7 → Attend; None + (internet-facing or High) + CVSS ≥ 7 → Track\*; otherwise Track

**Composite risk (0–100):**

`Risk = min(100, (40 · CVSS/10 + 30 · EPSS + KEV_pts) · W_crit · W_exp / (W_high · W_internet))`

KEV_pts is 30 for KEV entries with known ransomware use, 22 for other KEV entries, and 0 otherwise. Default weights: High 1.25, Medium 1.00, Low 0.75; internet multiplier 1.25. All are adjustable.

**SLA** (days from first detection, defaults): KEV + internet-facing 7; Act or CVSS ≥ 9.0: 15; Attend or CVSS ≥ 7.0: 30; Track\* or CVSS ≥ 4.0: 90; otherwise 180. Findings whose status indicates a risk acceptance, exception, waiver, deferral, or mitigation are excluded from SLA breach counts.

**CSV handling:** columns are auto-detected (and can be remapped by hand). A cell listing several CVEs becomes one finding per CVE. Repeated CVE + host rows (for example per port or plugin) are merged, keeping the oldest detection date and the worst CVSS.

## Disclaimer

This is an independent personal project. It is **not an official CISA, FIRST, or ISACA product** and is not endorsed by them. Priorities and scores are decision support, not a substitute for your organization's vulnerability management policy.

## Development

```bash
npm install
npm run dev      # local dev server
npm run build    # type-check and build static files to dist/
```

Built with Vite, React, and TypeScript. Deployment to GitHub Pages runs from `.github/workflows/pages.yml` on pushes to `main`.

## License

[MIT](LICENSE) © 2026 Matthew Armstrong
