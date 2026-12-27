# Project Tarpit

Bots scan every site for `.env` files, backups and admin pages. Project Tarpit says yes to them, very slowly, with worthless data, and tells you when someone uses what they stole. Real visitors never see it.

```
$ time curl https://example.com/.env      # a file that doesn't exist
...
ADMIN_PASSWORD=Pr0d-c40ad76a70433dbc1a67649b     <- a tripwire, unique to this request
real    0m26.1s
```

It is one small Python service with one dependency (aiohttp), for use on **your own server** only. It never contacts the bots.

## What it does

| Module | What a bot gets |
|---|---|
| A. Gatekeeper | Decides who is hostile. Asking for bait that your site doesn't have is what counts |
| B. Slow drip | Every answer takes 10–30 s, a few bytes at a time |
| C. Fake secrets | `.env`, `.git/config`, AWS and WordPress files full of canary keys |
| D. Endless maze | Generated pages that only link to more generated pages, and an API with no last page |
| E. Compression bomb | Off by default ([why](docs/decisions.md)) |
| F. Fake admin login | Accepts anything and records the username, never the password |
| G. Fake people | Database dumps of invented users; invalid SSNs, cards, phones and addresses |
| H. Telemetry | Private dashboard, JSON metrics, and an alert when a canary is used |

## Run

Needs Python 3.11 or newer.

```bash
git clone https://github.com/kadeep47/project-tarpit && cd project-tarpit
python3 -m venv .venv && .venv/bin/pip install .
.venv/bin/tarpit run --upstream http://127.0.0.1:3000
```

Your site is now on http://127.0.0.1:8080 and the dashboard on http://127.0.0.1:8081. For settings, copy [tarpit.example.toml](tarpit.example.toml) to `tarpit.toml` and pass `--config tarpit.toml` before `run`. There is a [Dockerfile](Dockerfile) too.

## Put it in production

Let nginx or Caddy send **only the bait paths** to the tarpit, so real traffic never touches it: [deploy/nginx.conf](deploy/nginx.conf), [deploy/Caddyfile](deploy/Caddyfile). Before you switch it on:

1. **Remove from the bait list anything your site really has**, such as `/admin`. As a second check, the tarpit asks your app first and never traps an admin or backup path that answers with anything but 404. If your admin answers 404 to signed-out visitors, add it to `real_paths`.
2. Set `public_url` to your address and change `maze_path`.
3. Add your office and uptime monitors to `allow_cidrs`.
4. Set `alert_webhook` to hear when a canary is used.
5. Keep the dashboard port private. It has no login.

**To switch every trap off at once:** `touch data/KILL`. Held connections are released and all traffic goes to your app.

### Lead crawlers into the maze

The tarpit adds the maze to your `robots.txt`, so polite crawlers stay out. A day later, once they have re-read it, add a hidden link to a page:

```html
<a href="/archive-index/" rel="nofollow" aria-hidden="true" tabindex="-1" style="display:none">archive</a>
```

### Canaries

- **Built in:** the fake API key, admin password and links raise an alert when used against your site.
- **AWS keys:** the generated ones are random and do nothing. For a real alert, create a pair at [canarytokens.org](https://canarytokens.org) and set `aws_canary_key_id` and `aws_canary_secret`.
- **Email:** set `canary_email_domain` to a domain you own with a catch-all inbox. The code in each address matches an event in the database.

## Limits to know about

- **It raises a bot's costs; it doesn't stop bots.** Keep patching, rate limiting and real authentication.
- Speed, odd headers, datacenter addresses and TLS fingerprints only mark a client `suspect` in the log. They never trap anyone, because real people share addresses and use odd browsers.
- When run in front of the whole site, it does not carry WebSockets. The nginx and Caddy setups do.
- With nginx or Caddy in front, a stolen API key sent in a header to a normal page isn't seen, because that page doesn't pass through the tarpit.
- Bots whose DNS lookup fails while claiming to be Googlebot are given the real site.
- Logs hold IP addresses, which are personal data in some countries.

## Test

```bash
.venv/bin/pip install -e .
.venv/bin/python -m unittest discover -s tests    # 56 tests over real HTTP
.venv/bin/python tests/load.py                    # holds 10,000 trapped connections
```

Measured on an Apple silicon Mac, 2026-12-28: 10,000 held connections used 188 MB (19 KB each), and a real page took 0.36 ms against 0.21 ms without the tarpit.

## Standing on others' work

Several projects do one part of this better. [docs/prior-art.md](docs/prior-art.md) says which to use instead or alongside, and what no longer works. The original spec is [docs/PROJECT-TARPIT.md](docs/PROJECT-TARPIT.md).

Guide for AI agents: [AGENTS.md](AGENTS.md). Changes: [CHANGELOG.md](CHANGELOG.md). Licence: [MIT](LICENSE).
