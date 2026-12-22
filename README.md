# Panoptes

**Paste a suspicious link, SMS or e-mail. Get one verdict.**

Panoptes is an open-source, self-hosted phishing checker that **decides on its own**. It needs no API key: it reads the URL, the page and the domain's age, weighs explainable signals into one 0–100 score, and then checks public phishing feeds (OpenPhish, PhishTank, Phishing Army) as independent confirmation.

Named after Argus Panoptes, the hundred-eyed watchman of Greek myth.

**Stack:** FastAPI · Pydantic v2 · SQLAlchemy 2 + Alembic · SQLite · Celery + Redis · React 19 + TypeScript · three.js · Vite

## Quick start

Requirements: Python 3.11–3.13, Node.js 20.19+ or 22.12+ with npm, and `redis-server`. The launcher installs Redis for you if it's missing.

```bash
git clone https://github.com/garmoths/panoptes.git
cd panoptes
cp .env.example .env     # optional: every setting has a default
./run.sh                 # installs deps, migrates, builds the UI, starts everything
```

Open http://127.0.0.1:8000 and paste something. No account is needed to check content. API docs are at http://127.0.0.1:8000/docs; `make create-admin` prints an admin API key for the account, report and crawler endpoints.

`./run.sh` creates `.venv`, installs dependencies, applies database migrations, builds the frontend and starts the API, Redis, the Celery worker and Celery beat. All data is stored in `data/`.

```bash
./run.sh status          # show running services
./run.sh stop            # stop everything
./run.sh --port 8001     # use another port
./run.sh --no-install    # skip install/build (after a first run)
```

Reading text from screenshots needs two small OCR models, downloaded once (9 MB). Without them QR codes still work:

```bash
.venv/bin/python -m app.cli ocr-models
```

## How it decides

Paste a link, an SMS or an e-mail. The engine (`modules/engine/`) collects signals, each with a weight and a sentence you can read:

- **Brand impersonation**: the page or URL names a brand (Garanti BBVA, e-Devlet, PTT, PayPal, … ~140 brands) but is not served from that brand's domains. A login form on `garantibbva.com.tr` is fine; the same form on `garanti-guvenlik.top` is not.
- **Look-alike domains**: `paypa1`, `ziraatbnk`, punycode, brand names on free hosting (blogspot, pages.dev, weebly, …).
- **Page behaviour**: card or password fields, forms that post to another site or a Telegram bot, homoglyph titles, wallet-drain wording, redirect stubs.
- **E-mail sender**: a brand in the From name on a foreign address, SPF/DKIM/DMARC as the receiving server recorded them, Reply-To going elsewhere. A pass never lowers the score.
- **Domain age** from RDAP, no WHOIS key needed.
- **Phishing kits**: DOM, asset, form and exfiltration fingerprints shared by many phishing sites and never seen on a legitimate one (`dataset-kits`).
- **Source-code similarity**: a page whose HTML structure is at least 70% the same as a known phishing page or a brand's real login page, even after edits or translation; site-builder themes are left out (`dataset-kits`).
- **Cloaking**: a second fetch as a Turkish iPhone; a page that hides its login form from desktop visitors is judged on what the victim sees.
- **Bot walls**: Cloudflare's own "Suspected Phishing" page counts as strong evidence. A challenge or a 403 does not (many real sites answer that way); it means the page was not seen, so the verdict is "unknown" instead of "safe" and the user can upload a screenshot. Walls are never bypassed.
- **Infrastructure**: first TLS certificate (Certificate Transparency), bulk certificates, hosting networks and DNS providers that serve phishing far more often than real sites, free/dynamic DNS. A brand on its own network is never counted against it.
- **Guarded browser**: a link the other signals leave undecided is opened as a Turkish phone in a throwaway headless Chromium (no form submits, downloads, websockets or private addresses). The engine then judges the page after its scripts ran, where it redirected, and the words visible in its screenshot (OCR). In our dataset 46% of live phishing pages are nearly empty before their scripts run. It adds a few seconds and up to about 8 MB per link; `VISUAL_SCREENSHOTS=false` turns it off, and it is skipped when no Chromium is found. robots.txt is not consulted for this one page, because a person asked for it; the crawler and dataset collection always obey it. CAPTCHAs and bot walls are not bypassed.
- **Visual brand match**: the page's favicon and logo (and its screenshot, when the browser opened the page) compared with perceptual hashes of real login pages (`brand-refs`) and of clone looks seen on two or more unrelated phishing domains (`dataset-visual --learn`). Only hashes are stored, never brand images. The icon lookup runs beside RDAP with a 3 s per-image timeout; on 30 live pages it took 1.7 s at the median and 3.2 s at the 90th percentile. `dataset-visual --measure` reports how many brand-impersonating samples it catches on the held-out half.
- **Optional learned model** (`dataset-train --model`): gradient-boosted one-feature trees on top of the rules. It is additive, so every decision names the three features that pushed hardest, and it never runs on trusted domains. Without the model file the engine is rules only.
- **Message wording** for SMS and e-mail: cargo, penalty and reward scenarios, urgency, requests for passwords or codes.

Signals also react to each other (`modules/engine/chain.py`): facts that describe the same circumstance (free hosting, its network, its DNS) count once, and hosting alone never makes a page suspicious; it only backs up what another signal found.

Between checks the engine learns through events (`modules/engine/learning.py`). When an operator confirms a page, `threat.confirmed` goes through the durable outbox and the worker remembers hashes of its source code and the bot or server it sends data to, so the next copy is recognised under any address. Taking the confirmation back publishes `threat.withdrawn` and the page is forgotten. Only human decisions are published: the engine never learns from its own verdicts.

### It trains itself

Once a day (or with `python -m app.cli learn`) Panoptes retrains from the phishing lists and pages already on disk; nothing is downloaded for it. A model of what phishing addresses look like is fitted on the current lists, then *no model*, *the current model* and *the new model* compete, and the winner is used. A model that raises more false alarms than no model at all can never win, neither on the dataset nor on an exam of ordinary small sites (`modules/dataset/honest_pages.py`), so a bad one also removes itself. Labels only come from outside: verified lists, honest sites and reports an operator approved. The same run learns which side sites belong to a brand: those its own pages link to (`modules/engine/brand_links.py`). `SELF_LEARNING=false` switches it off.

The score comes first. A listing in a public feed (or a URL an operator confirmed through the discovery crawler) is shown separately as confirmation.

## Accuracy

<!-- accuracy:start -->
Measured with `python -m app.cli dataset-eval` on 640 reachable pages of the dataset on 2026-12-22. **Feeds were switched off**, so this is the engine alone; numbers are on the held-out half, which training never sees.

| Threshold | Detection | False positives |
|---|---|---|
| "suspicious" or worse (risk ≥ 30) | **93%** | 0.9% |
| "dangerous" (risk ≥ 60) | 87% | 0.9% |

Held-out half: 200 phishing / 109 legitimate pages.
<!-- accuracy:end -->

**What this number does not say:** about 7 in 10 of the phishing pages come from global lists and mostly imitate Meta, Instagram and Roblox. The rest is aimed at Turkey (fake market campaigns, car rental and investment sites, "MASAK ceza sorgulama"), where detection is lower: 87% on 60 held-out pages.

## API

| Endpoint | What it does |
|---|---|
| `POST /api/v2/check` | Check a link, SMS or e-mail; returns `risk`, `level`, `signals[]`, `listed_in[]` |
| `POST /api/v2/check/extract` | Read a QR code, a screenshot or an `.eml` file (raw body, up to 8 MB, never stored); returns the text to send to `/check` |
| `POST /api/v2/check/feedback` | Report a wrong verdict without an account; stores the address only, an admin reviews it |
| `GET /api/v2/check/feeds` | Sizes of the mirrored public feeds |
| `/api/v2/crawler/*` | Discovery crawler with human review (admin) |
| `/api/v2/honeypot/*`, `/api/v2/ioc/*` | Decoy login page, local IOC store, STIX 2.1 export |
| `/api/v2/auth`, `/reports`, `/admin` | Accounts, incident reports with PDF export, user management |

## API conventions

- **Auth:** send `X-API-Key: <key>`, or use the HttpOnly session cookie from `POST /api/v2/auth/login`. Permissions come from the key's role (`free`, `premium`, `corporate`, `admin`).
- **Errors:** every error has the same shape. `detail` is human-readable, `error.code` is stable and machine-readable, and `error.request_id` matches the `X-Request-ID` header and the server logs:
  ```json
  {"detail": "Endpoint bulunamadı.", "error": {"code": "not_found", "status": 404, "request_id": "9f2c41d07a3b5e18"}}
  ```
- **Rate limits:** per user or IP, by role. A rejected request gets `429` with a `Retry-After` header.

## Configuration

All settings live in [`app/config.py`](app/config.py) as one typed `Settings` class, and every variable is documented in [`.env.example`](.env.example). Values are read from the environment first, then from `.env`. `LOG_FORMAT=json` switches to structured logs.

## Interface

One screen: paste the input, get one verdict card. On the right, a three.js metal coin rests with its eye on the mouse, and small models of what can be checked (link, message, e-mail, card, parcel) wait around it; a scan flies the matching one to the centre and the coin lands on the score when the verdict is in. Colour appears only for the verdict. Everything else stays black and monochrome.

Fonts are self-hosted in `frontend-react/public/fonts/`, so no font CDN is involved:

- **Schibsted Grotesk** (UI, headlines) and **IBM Plex Mono** (input, labels, numbers): SIL Open Font License 1.1
- **Ngetic Modern** (the `panoptes` logotype): free personal-use version; commercial use needs the [commercial licence](https://creativemarket.com/sgtnirmana/284436193-Ngetic-Modern-Branding-Logo-Font)

### Browser extension

[`extension/`](extension/README.md) checks the open page or a right-clicked link in Chrome and Firefox, only when you ask. It sends the address without its query string and never sends trusted sites.

### Telegram bot

Forward a message, link, screenshot, QR code or `.eml` file to your own bot and get the same verdict as the web page. Create a bot with [@BotFather](https://t.me/BotFather), put its key in `.env` as `TELEGRAM_BOT_TOKEN` and restart `./run.sh`; without a key the bot stays off. It answers private chats only, never stores messages, and writes suspicious addresses so that they cannot be tapped.

## Development

```bash
make dev         # dev tools + pre-commit hooks
make check       # everything a change must pass: lint, typecheck, tests, frontend build
make test        # pytest (backend) + vitest (frontend)
make lint        # ruff + eslint
make typecheck   # mypy + tsc
make migrate     # alembic upgrade head
make benchmark   # collect a fresh labelled set and measure the engine (network, ~10 min)
```

Schema changes go through Alembic (`alembic revision --autogenerate -m "..."`). A test fails if the models and migrations drift apart.

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md): components, request and scan flows, design decisions
- [CRAWLER_DESIGN.md](CRAWLER_DESIGN.md): the discovery crawler (Turkish)
- [CONTRIBUTING.md](CONTRIBUTING.md): workflow, conventions and how to add a module
- [SECURITY.md](SECURITY.md): reporting vulnerabilities and the security model

## License

[MIT](LICENSE)
