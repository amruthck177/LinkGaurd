# LinkGuard

A client-side and full-stack phishing and malicious-URL detector. Paste in a link, and LinkGuard runs it through a set of transparent heuristics — returning a calibrated risk score with the exact reasoning behind it.

## Why this exists

Most phishing links don't get caught because people don't know what to look for. LinkGuard makes the "what to look for" explicit: instead of a black-box verdict, it shows every check it ran and why a URL passed or failed each one. It's built to be both an everyday diagnostic tool and an educational instrument.

## What it checks

| Check | What it catches | Severity Weight |
|---|---|---|
| Protocol | Missing HTTPS / plaintext HTTP | 15 pts |
| IP-literal host | `http://192.168.1.1/login` style links bypassing DNS | 35 pts |
| `@` symbol in URL | Browser credential/redirect trick (`https://brand@evil.com`) | 35 pts |
| Punycode / homograph | Lookalike domains using non-Latin characters (`xn--`) | 30 pts |
| Subdomain count | Excessive nesting used to bury the real domain (>= 3 subdomains) | 15 pts |
| Hyphen density | Domains stuffed with hyphens to mimic brand names | 15 pts |
| Known shorteners | bit.ly, tinyurl, etc. — obfuscating the final destination | 25 pts |
| Suspicious TLDs | Free / heavily abused TLDs (.tk, .ml, .ga, .cf, .xyz, etc.) | 20 pts |
| Brand impersonation | Known brand names appearing outside the registered root domain | 35 pts |
| URL length / entropy | Abnormally long or randomized high-entropy payload paths | 15 pts |

Each check contributes to an overall risk score (0–100) categorized into **Low**, **Medium**, or **High**.

## Threat Intelligence Feeds (Optional)

LinkGuard integrates transparent heuristics with external threat intelligence APIs when configured:
- **VirusTotal v3**: Multi-engine antivirus and URL reputation scanning.
- **Google Safe Browsing v4**: Industry-standard database of malicious, phishing, and malware threats.
- **URLScan.io**: Automated sandbox scanning and domain reputation analysis.

> **Local security:** API keys entered in the development Settings panel are kept in memory and responses expose only configured/unconfigured status and a fixed mask. Hosted deployments must supply keys through private server environment variables. External threat-intelligence scans send the submitted URL to the chosen provider.

## Tech Stack & Architecture

- **Frontend**: Clean Vanilla HTML5, modern CSS3 (forensic dark-terminal UI tokens, custom properties, responsive layout), Vanilla ES6 JavaScript.
- **Backend**: Node.js & Express REST API:
  - `POST /api/analyze`: Comprehensive single URL analysis with optional Threat Intel.
  - `POST /api/batch`: High-throughput multi-URL bulk audit.
  - `POST /api/threat-check`: Dedicated VirusTotal, Safe Browsing, and URLScan scanner.
  - `GET /api/keys` & `POST /api/keys`: Secure in-memory threat intelligence key management.
  - `GET /api/heuristics`: Registry of all 10 diagnostic heuristics and severity weights.
  - `GET /api/samples`: Curated phishing and benign test samples.
- **Dual Execution Engine**: Heuristic engine runs seamlessly both on the server and purely client-side offline (`index.html` can be run standalone without internet or backend).

## Quick Start

### Running Full-Stack Server
```bash
npm install
npm start
```
Then navigate to `http://127.0.0.1:3000` in your web browser. The server binds to loopback by default and rejects cross-origin browser API calls.

### Configuring API Keys
1. Navigate to the **API KEYS** tab in the top navigation strip.
2. Enter your API keys for VirusTotal, Google Safe Browsing, and/or URLScan.io.
3. Click **SAVE** — keys take effect immediately for all subsequent scans.
4. Toggle the **THREAT INTEL** switch beside the Link Inspector search bar.

Runtime key settings are disabled in production or when the server binds to a non-loopback address. A hosted instance must add appropriate authentication, rate limits, and network egress controls before accepting untrusted traffic; do not publish a credential-enabled instance without these controls.

Redirect previews support only standard HTTP(S) ports and no embedded credentials. Every hop is checked for a public address, and the outgoing request uses the vetted IP while retaining normal TLS hostname validation. Private, reserved, unresolved, or mixed public/private destinations are blocked. These controls reduce SSRF risk but are not a penetration-test guarantee.

### Running Client-Side Only (Offline Mode)
Simply double-click or open `public/index.html` directly in any web browser.

## Running Tests
```bash
npm test
```

## Disclaimer

LinkGuard is a heuristic diagnostic and educational tool, not an absolute guarantee of safety. A "Low risk" result does not guarantee a URL is benign, and a "High risk" result flags high-suspicion patterns common in phishing campaigns.


