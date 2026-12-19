# npm-pypi-health-cli

Zero-dependency Python 3 CLI that audits **npm** and **PyPI** dependencies in real time for **release freshness, monthly download momentum, maintainer signals, license metadata, and live Google OSV.dev CVEs** — with **zero API keys** and **zero `pip install`**.

Built for DevSecOps engineers, AppSec teams, dependency auditors, and AI/MCP coding agents.

---

## Quick Start

Requires Python 3.8+ (standard library only).

```bash
git clone https://github.com/toanbt09091997/npm-pypi-health-cli.git
cd npm-pypi-health-cli

# 1. Audit popular npm & PyPI packages in one command
python pkg_health.py --npm axios --npm express --pypi fastapi --pypi requests

# 2. Export JSON or CSV audit report for CI/CD & compliance
python pkg_health.py --npm lodash --pypi django --format json --out health_report.json
python pkg_health.py --npm react --pypi pydantic --format csv --out health_report.csv
```

---

## Want a Free Online Browser Scanner or Automated n8n & MCP Security Workflows?

- 🧪 **[Free Online OSV.dev CVE Scanner (Browser Tool)](https://toanbt09091997.github.io/tools/osv-cve-checker.html)** — Paste `package.json` or `requirements.txt` and scan live CVEs directly in your browser (zero signup).
- 📦 **[n8n Finance & Compliance Mega-Pack ($29)](https://toanbui4.gumroad.com/l/unyood)** — **10 zero-API-key n8n workflows** including scheduled OSV.dev CVE monitoring, SEC EDGAR, openFDA, EU TED Tenders, Federal Register & GitHub AI Radar.
- ⚡ **[B2B AI & n8n Automation Kit ($19)](https://toanbui4.gumroad.com/l/cpxos)** — 5 production n8n workflows + Claude/Cursor MCP configs + Python runner.
- ☁️ **[GitHub Rising OSS & Releases Radar (Apify Cloud MCP Actor)](https://apify.com/toanbd_dev/github-rising-oss-releases-radar)** — Managed Apify Cloud Actor tracking breakout repos & release changelogs.
- 🌐 **[Full Tool Hub & All Open-Source CLIs](https://toanbt09091997.github.io/)**

---

## License
MIT License — free for personal, CI/CD, and commercial use.
