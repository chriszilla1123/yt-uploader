# YT Uploader

Small self-hosted web app: browse a video folder (with subfolders), pick a file, upload it to YouTube.
Form defaults: title = filename without extension, visibility = `DEFAULT_PRIVACY` (default Private), "Not made for kids".

## Quick start (Docker)

```sh
cp .env.example .env                                  # fill in secrets
cp docker-compose.example.yml docker-compose.yml      # adjust paths if needed
sudo mkdir -p /config/yt-uploader && sudo chown 1000:1000 /config/yt-uploader
docker compose up -d
```

Open the app → first visit asks you to create a username/password → **Connect YouTube**.

## Configuration

All config is via environment variables (see `.env.example`).

| Variable | Required | Notes |
|---|---|---|
| `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` | yes | Google OAuth client, type *Web application* |
| `SESSION_SECRET` | recommended | Signs login cookies. `openssl rand -hex 32`. If unset, logins reset on restart |
| `DEFAULT_PRIVACY` | no | `private` (default), `unlisted`, `public` |
| `REDIRECT_URI` | no | Defaults to `<scheme>://<host>/oauth2callback` from the request |
| `TRUST_PROXY` | no | Express trust-proxy setting; default trusts loopback + private networks |
| `VIDEO_DIR` / `DATA_DIR` / `PORT` | no | Image defaults: `/videos`, `/data`, `44435` |

Volumes: mount your videos at `/videos` (read-only is fine) and a writable folder at `/data`.
`/data` holds `auth.json` (scrypt password hash) and `tokens.json` (YouTube refresh token). Back it up / keep it private.

## Google setup

1. Google Cloud Console → new project → enable **YouTube Data API v3**.
2. OAuth consent screen → add your Google account as a test user.
3. Credentials → OAuth client ID → **Web application** → Authorized redirect URIs, one per hostname you use, e.g.
   - `https://<your-host>/oauth2callback`
   - `http://localhost:<port>/oauth2callback` (local, no HTTPS)

Google only accepts HTTPS or `localhost` redirect URIs. The redirect happens in your browser, so a LAN/VPN-only site with a valid certificate works.

## Login

- Single user. On first start (no `/data/auth.json`) the app shows a setup form to create the username and password.
- **Forgot password / reset:** delete `/data/auth.json` and reload the page. Existing sessions are invalidated.
- 5 failed logins per IP → locked out for 15 minutes.
- While in setup mode, anyone who can reach the app can claim it, so set it up right after first start.

## Reverse proxy

Point the proxy at `http://yt-uploader:44435` (or the host port). Forward `Host` and `X-Forwarded-Proto` (default in Nginx Proxy Manager, Traefik, Caddy).
Cookies are marked `Secure` automatically when the request came in over HTTPS.
No large upload-size limit is needed on the proxy: files go from the server's disk to YouTube, not through the browser.

## Notes

- Hidden files/folders (starting with `.`) are not listed. Symlinks are followed only if they stay inside the video folder.
- Unverified Google API projects: YouTube may lock uploads to private until the project passes an audit.
- The upload progress list is kept in memory; a restart clears the list (not the uploads).

## Local dev (no Docker)

```sh
npm install
cp .env.example .env   # also set VIDEO_DIR and DATA_DIR
npm start
```
