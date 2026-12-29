# OScore
**Check Before You Click.**

Open-source, explainable public URL hygiene auditor. Next.js/TypeScript/Tailwind frontend, FastAPI/Python backend, SQLite, and a bounded in-process job queue. No paid API, external database, sign-in, or remote browser is required. Public web edition: [0score.nsnrfuture.com](https://0score.nsnrfuture.com/) (digit zero). It hosts browser-only URL structure inspection, local JSON report viewing and self-hosting documentation. Full remote URL analysis is **not hosted**; run the existing local engine below. See [static website source](website/README.md).

**OScore is not an antivirus, phishing detector, compliance certificate, or trust guarantee.** It measures narrowly defined observed public-page signals. A site with a high score can still be malicious or misleading.

## Run locally
Docker Compose v2:
```sh
docker compose up --build
```
Open http://127.0.0.1:3000. The backend is reachable only inside Compose; the reports volume is persistent. Stop with `docker compose down`. Delete local reports explicitly with `docker compose down -v`. No cloud services are provisioned.

Without Docker (Python 3.12 and Node 22):
```sh
cd backend
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
uvicorn oscore.api:app --host 127.0.0.1 --port 8000 --workers 1 --no-access-log --no-proxy-headers
# In a second terminal, from repository root:
cd frontend
npm ci
npm run dev
```
Use one backend worker; this MVP has a process-local rate limiter and queue.

## What works
- Public HTTP(S) URL validation, DNS/IP pinning with original TLS hostname, bounded redirects and HTML reads, no cookies, no private network address retrieval.
- Actual HTTP status, redirect chain, HTTPS verification result, presence of selected security headers, explicit mixed-content references.
- HTML parsing: title, description, headings, canonical declarations, noindex, Open Graph, alt coverage, internal/external link counts, JSON-LD types.
- Page classification and Product/ProductGroup extraction (declared price/currency, availability, SKU, GTIN, brand, variants).
- Real worker-side DNS, headers and elapsed timing (not browser performance or Core Web Vitals).
- Versioned weighted score, evidence coverage, individual deductions, unavailable checks.
- SQLite job states, expiring redacted reports, local browser history, JSON report download.
- Responsive accessible mobile/desktop interface.

No page JavaScript is executed and no forms, purchases, sign-ups, credentials, link destination checks, exploit attempts, or file downloads are performed. The analysis is an HTML snapshot; single-page apps may contain limited information. Do not submit secrets, sensitive URLs, or nonpublic resources.

## Testing
```sh
cd backend && pip install -r requirements-test.txt && python -m pytest -q
cd ../frontend && npm ci && npm run lint && npm run typecheck && npm run build
```
Browser integration uses a clearly labeled synthetic test fixture through the actual FastAPI job API and Next.js frontend, never a real customer page or credentials. See CI for the workflow. A separate opt-in live smoke may retrieve the reserved public example.com site; it should never target a private/test system.

## Documentation
- [Architecture and network safety](docs/architecture.md)
- [Scoring](docs/scoring.md)
- [API](docs/api.md)
- [Roadmap](docs/roadmap.md)
- [Contributing](CONTRIBUTING.md)
- [Security](SECURITY.md)
- [Code of conduct](CODE_OF_CONDUCT.md)

License: Apache-2.0.
