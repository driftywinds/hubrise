<p align="center">
  <img src="assets/icon.svg" width="76" height="76" alt="Hubrise" />
</p>

<h1 align="center">Hubrise</h1>

<p align="center">
  <strong>Self-hosted release tracking for GitHub, GitLab, Codeberg, Gitea and Forgejo.</strong><br />
  Follow the projects you care about and get a message when they ship — through Telegram, Discord, Slack, email or anything else Apprise supports.
</p>

<p align="center">
  <a href="https://hub.docker.com/r/driftywinds/hubrise"><img src="https://img.shields.io/docker/pulls/driftywinds/hubrise?style=flat-square&labelColor=0a0a0a&color=0a0a0a" alt="Docker pulls" /></a>
  <a href="https://github.com/driftywinds/hubrise/pkgs/container/hubrise"><img src="https://img.shields.io/badge/GHCR-ghcr.io%2Fdriftywinds%2Fhubrise-0a0a0a?style=flat-square&logo=github&logoColor=white" alt="GitHub Container Registry" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-0a0a0a?style=flat-square" alt="License: AGPL-3.0" /></a>
  <a href="https://svelte.dev"><img src="https://img.shields.io/badge/UI-Svelte%205-0a0a0a?style=flat-square&logo=svelte&logoColor=white" alt="UI built with Svelte 5" /></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="#configuration">Configuration</a> ·
  <a href="#development">Development</a>
</p>

<p align="center">
  <a href="assets/screenshots/repositories-light.png"><img src="assets/screenshots/repositories-light.png" alt="Hubrise repositories view with GitHub, GitLab and Codeberg projects" /></a>
</p>

Hubrise is a small, self-hosted service that watches your repositories and tells you when they publish a release. It keeps everything in one SQLite database, runs as a single container, and works with the five hosts developers actually use.

## Why Hubrise

- **One list for every project.** GitHub, GitLab, Codeberg, Gitea and Forgejo side by side, with the latest version and the last time each one was checked.
- **Releases, not just tags.** Expand any row to read the full changelog, rendered from Markdown, without opening a new tab.
- **Notifications that fit your stack.** Apprise turns one URL into Telegram, Discord, Slack, Matrix, ntfy, email, webhooks and [100+ other services](https://github.com/caronc/apprise/wiki).
- **Pre-releases on your terms.** A single switch per repository decides whether release candidates count.
- **Built for rate limits.** Add several API tokens per platform; Hubrise rotates through them as limits run down.
- **Self-hosted and multi-user.** The first account becomes the administrator. No telemetry and no external account.
- **Light, dark or system.** A neutral, typography-first interface that follows your device and remembers your choice.

## Supported platforms

| Platform | How to add it | Notes |
| :--- | :--- | :--- |
| **GitHub** | Paste `https://github.com/owner/repo` | Public repositories work out of the box; tokens unlock private ones |
| **GitLab** | Paste `https://gitlab.com/group/project` | Self-hosted GitLab and subgroup paths are supported; choose **GitLab** if the hostname doesn’t contain `gitlab` |
| **Codeberg** | Paste `https://codeberg.org/owner/repo` | Detected from the URL, like GitHub and GitLab |
| **Gitea** | Select **Gitea**, then paste your instance URL | Works with any Gitea instance |
| **Forgejo** | Select **Forgejo**, then paste your instance URL | Works with any Forgejo instance |

## Quick start

You need Docker with Compose. Everything else — Python, the Svelte UI and Apprise — is inside the image.

```bash
git clone https://github.com/driftywinds/hubrise.git
cd hubrise
docker compose up -d
```

Open **http://localhost:3035** and create the first account. That account is the administrator; everyone else can register from the same screen while registration is open.

<p align="center">
  <a href="assets/screenshots/sign-in.png"><img src="assets/screenshots/sign-in.png" width="520" alt="Sign in to Hubrise" /></a>
</p>

The compose file stores its SQLite database in `./data`. To follow what the app is doing:

```bash
docker compose logs -f
```

> The compose file pulls `ghcr.io/driftywinds/hubrise`. If you prefer Docker Hub, change the image to `driftywinds/hubrise:latest`.

## Screenshots

### Dark theme and admin

| Dark theme | Admin settings |
| :---: | :---: |
| <a href="assets/screenshots/repositories-dark.png"><img src="assets/screenshots/repositories-dark.png" alt="Hubrise in dark mode" /></a> | <a href="assets/screenshots/admin-dark.png"><img src="assets/screenshots/admin-dark.png" alt="Hubrise admin settings" /></a> |

### Release notes and notifications

| Release notes | Notification endpoints |
| :---: | :---: |
| <a href="assets/screenshots/release-notes.png"><img src="assets/screenshots/release-notes.png" alt="A rendered release changelog" /></a> | <a href="assets/screenshots/notifications.png"><img src="assets/screenshots/notifications.png" alt="Apprise notification endpoints" /></a> |

### On a phone

<p align="center">
  <a href="assets/screenshots/mobile.png"><img src="assets/screenshots/mobile.png" width="300" alt="Hubrise on a phone with a bottom tab bar" /></a>
</p>

The layout collapses to a top bar and a bottom tab bar — no separate mobile app required.

## How it works

1. You paste a repository URL. Hubrise detects the platform, fetches the latest release and stores it.
2. A background worker checks every tracked repository on your polling interval — 60 minutes by default.
3. When the tag changes, Hubrise saves the new release and sends its title, version and notes to each of your notification endpoints.
4. The first check after a repository is added is silent, so you are not spammed with releases that already existed.

If a check fails because of a rate limit or a network error, Hubrise keeps the previous state and tries again on the next cycle.

## Notifications

Everything goes through [Apprise](https://github.com/caronc/apprise), so the same small form covers a lot of ground:

- **Chat and push** — `tgram://`, `discord://`, `slack://`, `matrix://`, `ntfy://`, `pushover://`, `gotify://`
- **Email** — `mailto://`
- **Everything else** — webhooks, custom JSON and the rest of the [Apprise services](https://github.com/caronc/apprise/wiki)

Add an endpoint under **Notifications**, give it a name, and press **Test** to confirm delivery before relying on it.

## Configuration

Hubrise reads these environment variables; the Compose file passes them through from `.env` (copy [`.env.example`](.env.example) to get started). Everything else — polling interval, registration, users and API tokens — is managed from the **Admin** page.

| Variable | Default | What it does |
| :--- | :--- | :--- |
| `DATABASE_PATH` | `sqlite:///github_monitor.db` | Where the SQLite database lives. Compose sets it to `/app/data/github_monitor.db`, mounted from `./data`. |
| `TELEGRAM_BOT_TOKEN` | unset | Optional. Enables a shared Telegram bot for everyone on your instance, so users do not have to create their own. |
| `SECRET_KEY` | generated and stored in `/app/data` | Flask session signing key. Set it explicitly if you run more than one instance against the same database. |
| `COOKIE_SECURE` | `false` | Set to `true` when Hubrise is served over HTTPS so session cookies are only sent over TLS. |
| `ALLOW_PRIVATE_ENDPOINTS` | `false` | Allows repository instances and Apprise endpoints that resolve to private or loopback addresses. Needed for a LAN Gitea, not recommended for public instances. |
| `PUID` / `PGID` | `1000` | Owner used for `./data` by the container entrypoint. Change these if your host user has a different UID/GID. |

### Shared Telegram bot

If you want one bot for the whole instance:

1. Create a bot with [@BotFather](https://t.me/BotFather) and copy its token.
2. Copy `.env.example` to `.env` and put `TELEGRAM_BOT_TOKEN=<your token>` in it.
3. Run `docker compose up -d` again.

The Notifications page then offers **Hubrise Telegram bot** as an endpoint type; users send `/start` to your bot, paste their chat ID, and they are done.

## Development

The backend is Flask with SQLAlchemy and SQLite. The interface is a [Svelte 5](https://svelte.dev) app built with Vite; the API stays the same, whether the UI is served from a build or run on the Vite dev server.

### Backend

```bash
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install --no-cache-dir -r requirements.txt
python app.py                      # http://localhost:5000, Flask dev server
```

The database and its tables are created automatically on first run.

For a production-style local server, use the same entrypoint as the container:

```bash
python serve.py                    # Waitress, http://localhost:5000
```

### UI

```bash
# terminal 1 — API
python app.py

# terminal 2 — UI with hot reload
cd frontend
npm install
npm run dev                        # http://localhost:5173, proxying /api to :5000
```

To let Flask serve your local build instead, run `npm run build` in `frontend/` and restart `app.py`. The build is written to `frontend/dist`. If no build exists, Flask falls back to the legacy single-file UI in `templates/index.html`.

### Project layout

```
hubrise/
├── app.py            Flask API, polling worker and notification delivery
├── serve.py          Waitress entrypoint used by the Docker image
├── frontend/         Svelte 5 + Vite interface
├── templates/        Legacy single-file UI, used only when no build exists
├── assets/           Icon and README screenshots
├── compose.yml
├── .env.example
├── docker-entrypoint.sh
└── Dockerfile        Builds the UI, then the Python image
```

## Contributing

Issues and pull requests are welcome. For anything larger than a small fix, open an issue first so the approach can be discussed. If you change the UI, run `npm run build` in `frontend/` and include the updated screenshots when the interface changes visibly.

## License

Hubrise is released under the [GNU Affero General Public License v3.0](LICENSE).

<p align="center"><sub>Built with Flask, Svelte 5 and Apprise.</sub></p>
