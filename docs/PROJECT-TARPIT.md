# Project Tar Pit — Anti-Bot / Anti-Scraper Defense Spec

> A specification + agent prompt for building a defensive "tarpit" layer that
> detects hostile bots, wastes their time and compute, poisons the data they
> steal, and reports back when stolen decoys get used — **all on your own
> server, against unsolicited malicious traffic only.**

---

## 0. How to use this document

This file is both a **product spec** (for you) and an **agent prompt** (for your
AI coding agent). Push it to your repo. Then tell your agent:

> "Read `PROJECT-TARPIT.md`. Implement the modules in the order listed under
> *Build Order*. Before writing code for a module, confirm the tech stack and
> the guardrails in Section 2 with me. Never apply any trap to traffic that
> hasn't been classified as hostile by the Gatekeeper (Module A)."

The ideas come from three short videos ("reels"). I've de-duplicated them,
grouped them by what they actually *do*, and added more techniques at the end.

---

## 1. Mission & threat model

**What's actually attacking you:** automated bots on rented cloud servers
(AWS, GCP, etc.), not humans. They blast HTTP requests hunting for a small set
of high-value files and paths:

- `.env` (the jackpot — holds DB passwords, API keys, secrets)
- source-code folders, `.git/`, backups (`.zip`, `.sql`, `.tar.gz`)
- admin panels (`/admin`, `/wp-admin`, phpMyAdmin)
- config files, credential dumps

One observed burst: **2,690 requests in 17 seconds** from a single server.
Volume seen: 4,000 → 10,000 → 20,000+ attempts over days.

**The insight that drives the whole project:** a bot has no patience to exhaust
and no boredom to trigger. You can't out-wait it, and blocking it just makes it
retry from a new IP. So instead of saying **"no"** (a fast `404`), you say
**"yes"** — slowly, expensively, and with poisoned goods. You flip the cost
asymmetry: cheap for you to serve, expensive for them to process.

**Three strategic layers** (the three reels, cleaned up):

| Layer | Reel | Goal |
|------|------|------|
| **I. Detect & Deceive** | Reel 1 | Tell bots from humans; stop returning `404`; lure bots into a maze |
| **II. Exhaust Resources** | Reel 2 | Burn the bot's time, bandwidth, memory, and (if it's an AI agent) tokens |
| **III. Poison & Attribute** | Reel 3 | Make stolen data worthless and trace it back when it's used |

---

## 2. GUARDRAILS (read before writing any code)

These are non-negotiable. The project is only legitimate and safe if all of
these hold.

1. **Real users and legitimate crawlers must never see a trap.**
   Googlebot, Bingbot, uptime monitors, your own health checks, and real
   browsers get the normal site. Everything hostile is *classified first*
   (Module A) before any trap fires. When in doubt, serve the normal page.

2. **Never break SEO or accessibility.** Traps live on paths no legitimate
   client ever requests (e.g. `.env`, fake `Disallow` entries in `robots.txt`,
   hidden honeypot links). Don't inject traps into real content.

3. **Don't DoS yourself.** Every trap must cost *you* far less than it costs the
   attacker. Zip bombs are streamed from a pre-built file on disk, never
   generated per-request in memory. Cap concurrent tarpitted connections,
   per-connection memory, and total resources so a flood can't exhaust *your*
   box. Add a global kill-switch.

4. **This is defense on your own infrastructure. No hacking back.** You slow,
   feed, and mislead bots that voluntarily request things that don't exist on
   *your* server. You never reach out to or attack their machines.

5. **Fake PII must not collide with real people.** This is critical if you
   generate decoy identities (Module G):
   - **SSNs:** use only invalid ranges that can't be issued — area numbers
     `900–999` and `000`, group `00`, or serial `0000` are all invalid by
     design. Never emit a structurally valid, issuable SSN.
   - **Credit cards:** use test BIN ranges (e.g. the documented card-network
     test numbers) or numbers that deliberately **fail the Luhn check**.
   - **Emails/names:** generate to a domain *you own and control* so you can
     actually receive the "phone-home" signal, and so you aren't spoofing a
     real person or org.
   - The point is poison + tracking, not creating usable fake credentials.

6. **Know your jurisdiction.** Decompression bombs and deliberately harmful
   responses sit in a legal gray area in some places. Serving them to
   *unsolicited* requests for *non-existent* files on *your own* server is the
   defensible posture — keep it that way, log everything, and if this is a real
   commercial trading platform, run it past whoever owns your legal/compliance
   risk first.

7. **Log, measure, and keep the normal site primary.** The trap layer is
   additive. If the classifier or trap layer fails, requests fall through to the
   normal app, never to an error.

---

## 3. Architecture overview

```
                        ┌─────────────────────────┐
   incoming request ──▶ │  Module A: GATEKEEPER    │
                        │  (classify: human / bot) │
                        └───────────┬──────────────┘
                   legit │                     │ hostile
                         ▼                     ▼
                 ┌───────────────┐   ┌──────────────────────┐
                 │  Real website │   │  TARPIT ROUTER        │
                 │  (untouched)  │   │  picks a trap:        │
                 └───────────────┘   │   B slow-drip         │
                                     │   C fake secrets+canary│
                                     │   D endless maze       │
                                     │   E compression bomb  │
                                     │   F fake admin login  │
                                     │   G poisoned data API │
                                     └───────────┬───────────┘
                                                 ▼
                                     ┌──────────────────────┐
                                     │  Module H: TELEMETRY  │
                                     │  metrics + canary     │
                                     │  callback listener    │
                                     └──────────────────────┘
```

Recommended placement: a **reverse proxy / middleware in front of your real
app** (so the real app is never touched), or an edge worker. See Section 6 for
stack options.

---

## 4. Modules

Each module below is written so an agent can implement it independently. Format:
*what it is → behavior → acceptance criteria.*

### Module A — Gatekeeper (classification)  ⭐ build first, everything depends on it

**What:** Decide, per request, whether the client is a legitimate
human/crawler or a hostile bot. Only hostile requests are eligible for traps.

**Signals to combine (score, don't rely on one):**
- **Path requested** — a request for `.env`, `/.git/config`, `/admin`,
  `wp-login.php`, `backup.sql`, etc. on a site that has none of these is an
  instant hostile signal.
- **Honeypot hits** — any request to a trap-only URL (see Module D / `robots.txt`
  bait) = hostile with near-certainty.
- **Rate & burst** — N requests in M seconds from one IP/subnet.
- **Datacenter ASN** — traffic from cloud/hosting ASNs that claims to be a
  browser is suspicious; real users come from residential/mobile ISPs.
- **TLS/HTTP fingerprint** — JA3/JA4 TLS fingerprints and HTTP/2 frame
  ordering reveal non-browser clients (curl, python-requests, Go http) even
  when they spoof a `User-Agent`.
- **Header anomalies** — missing/odd `Accept`, `Accept-Language`, header
  ordering that doesn't match the claimed browser.
- **No JS execution** — optional challenge that only a real browser passes.
- **Allowlist** — verified search-engine crawlers (reverse-DNS verified),
  your own monitors, known-good IPs: always pass through to the real site.

**Behavior:** output a verdict `{legit | suspect | hostile}` + a score + the
reasons. `legit` → real site. `hostile` → Tarpit Router. `suspect` → optional
lightweight challenge (proof-of-work / JS check) before deciding.

**Acceptance criteria:**
- Verified Googlebot/Bingbot and a normal Chrome session always score `legit`.
- A `curl http://site/.env` scores `hostile`.
- Classification adds < ~5ms to legit requests.
- Every verdict is logged with its reasons.

---

### Module B — Slow-drip tarpit (Reel 1 & 2: "12 seconds per door")

**What:** For hostile requests, respond *very slowly* instead of fast.

**Behavior:**
- Hold the connection open; send the response body a few bytes at a time with
  deliberate delays (e.g. drip over 10–30s, randomized so timeouts are hard to
  tune against).
- Trickle just enough bytes to keep the client from giving up immediately.
- Apply to the fake-secret and maze responses so each "door" the bot tries
  costs it real wall-clock time.

**Self-protection:** this ties up a connection, so cap the number of concurrent
tarpitted connections and use an async/event-loop server (one cheap coroutine
per held connection, not one thread). Memory per connection must be tiny.

**Acceptance criteria:**
- A hostile request takes ≥10s to complete; a legit request is unaffected.
- 10k concurrent tarpit connections don't exhaust the host (load-test it).

*(Prior art to point the agent at: LaBrea tarpit; `endlessh` for SSH.)*

---

### Module C — Fake secrets as tripwires (Reel 1 & 2: fake `.env`, "400 got the keys")

**What:** When a bot asks for `.env` / credentials, **give it a file** — full
of **canary** fake keys. Every key is a tripwire: if anyone ever *uses* one, you
find out.

**Behavior:**
- Serve a realistic-looking `.env` / `config` / `credentials` with plausible
  but fake values: fake DB URLs, fake API keys, fake AWS-style access keys.
- Each secret is a **canary token** — e.g. an AWS canary key that alerts when
  someone attempts to authenticate with it, or a unique URL/DNS token that
  pings your listener (Module H) when touched.
- Combine with Module B so even grabbing the fake file takes ages.

**Acceptance criteria:**
- The fake `.env` looks real to a scraper (valid syntax, realistic keys).
- Using any planted credential/token triggers an alert with a unique ID so you
  know *which* decoy leaked and from where.

*(Prior art: Thinkst Canarytokens — don't reinvent the token-callback wheel.)*

---

### Module D — Endless maze / infinite content (Reel 1 & 2: "folder that never ends")

**What:** When a bot crawls, give it an **infinite** site: pages that always
contain more links to more generated pages, forever.

**Behavior:**
- Generate pages on the fly with plausible filler text and links to more
  trap URLs (deterministic from a seed so it's cheap and consistent).
- Make the link graph effectively infinite so a crawler never reaches an end.
- Seed `robots.txt` with `Disallow:` entries pointing at maze roots — real
  crawlers obey and stay out; hostile scrapers that ignore `robots.txt` walk
  straight in and self-identify (feed that hit back to Module A).
- Add hidden honeypot links in normal-looking pages (visually hidden via CSS,
  `aria-hidden`, `rel="nofollow"`) that only non-human crawlers follow.

**If the crawler is an AI agent:** fill the maze with large volumes of
plausible-but-useless generated text. Reading it burns the agent's context /
tokens — the "millions of tokens on files that don't exist" effect.

**Self-protection:** generation must be O(1) per page and streamed; never build
the whole tree in memory.

**Acceptance criteria:**
- Every maze page returns ≥1 link to another maze page; no dead ends.
- Page generation is cheap (sub-ms) and bounded in memory.
- Real crawlers (robots-respecting) never enter the maze.

*(Prior art: Nepenthes, Iocaine, Quixotic, Spigot — LLM/Markov tarpits for
crawlers.)*

---

### Module E — Compression bomb (Reel 1 & 2: 1 MB → 1 GB, upgraded toward "petabyte")

**What:** Serve a tiny download that decompresses into something enormous,
exhausting the memory/disk of a bot that naively unpacks everything it steals.

**Behavior:**
- Pre-build **static** bomb files on disk (e.g. a highly compressible payload
  that inflates to 1 GB, 10 GB, etc.). Serve the file; don't generate per
  request.
- Optionally advertise it as a "backup" (`backup.zip`, `db_dump.sql.gz`) so it's
  exactly what the bot came for.
- You can also serve an **HTTP-level** bomb: respond with
  `Content-Encoding: gzip` where the compressed body is small but inflates
  massively in the client — many naive scrapers auto-decompress.

**Reality check on "petabyte":** nested/recursive zip bombs can *claim*
astronomical sizes, but a single-pass `gzip` HTTP response can't magically be a
petabyte on the wire at a useful ratio. For single-pass HTTP, aim for the
largest inflation that's still cheap for you to serve (hundreds of MB to a few
GB decompressed). For "petabyte" bragging rights, use a **recursive/nested
archive** (zip-within-zip) served as a file download — but know that modern,
well-written scrapers refuse recursive extraction, so this mostly catches naive
ones.

**Guardrail:** this is the most aggressive module. Serve it only to clearly
hostile clients, from static files, with per-IP limits, and be comfortable with
Guardrail #6.

**Acceptance criteria:**
- The bomb file is static, served via sendfile/streaming, trivial cost to you.
- Decompressed size is logged; serving it doesn't spike *your* memory.

---

### Module F — Fake admin / login honeypot (from the `/admin` attack pattern)

**What:** A convincing fake login/admin panel that **accepts any credentials**
and logs every attempt.

**Behavior:**
- Serve a realistic login form at the paths bots probe (`/admin`,
  `/wp-login.php`, etc.).
- "Log in" always *appears* to succeed or always fails slowly (your choice),
  while capturing submitted usernames/passwords (useful threat intel:
  credential lists in circulation).
- Behind it, a fake dashboard built from the Module D maze + Module G data.

**Acceptance criteria:**
- Captured credentials are stored and summarized (never reused anywhere).
- No real auth system is reachable from the honeypot.

---

### Module G — Poisoned data / fake citizens (Reel 3: "invents people", informants)

**What:** The economic attack. Bots sell what they steal as **combo lists**
(emails + passwords). If your data is fake, the buyer's list is worthless and
the seller's reputation dies. Fill decoy databases with **synthetic identities**,
some of which are **informants** that phone home when used.

**Behavior:**
- Generate large volumes of synthetic records: name, email, password hash,
  address, and (per Guardrail #5) **deliberately invalid** SSN / card numbers.
- Expose them only where a bot would exfiltrate them: the fake admin panel
  (Module F), fake API endpoints, fake DB dumps in the maze.
- Make a fraction of the identities **canary accounts**: email addresses on a
  domain you own with a monitored inbox, and login tokens that alert when
  someone tries them. When a decoy identity is used anywhere, it phones home →
  you learn the decoy leaked and can infer which list/market it reached.
- Scale generation so dumps look like a real, large user base.

**Guardrail reminder:** invalid-by-construction PII only; your-domain emails
only; this is tracking + poisoning, not manufacturing usable identities.

**Acceptance criteria:**
- Generated SSNs/cards are provably invalid (unit-tested against issuance rules
  / Luhn).
- Canary identities trigger an attributable alert when used.
- A stolen dump is statistically indistinguishable from real data to a buyer,
  but contains zero usable credentials.

---

### Module H — Telemetry, canary listener & dashboard (Reel 2: the metrics)

**What:** The measurement and callback layer. This is what let the author say
"2,400 bots, 660 hung up, 400 took the keys, 800 minutes trapped, one bot came
back 500+ times."

**Behavior:**
- **Metrics:** attempts over time, unique IPs/ASNs, top requested paths,
  time-in-tarpit per connection, hang-up rate, bomb downloads, repeat
  offenders, estimated attacker time/compute wasted.
- **Canary callback listener:** an endpoint (and/or DNS listener + monitored
  inboxes) that records every time a planted token/credential/identity is used,
  with a unique ID tying it back to which decoy and which original attacker.
- **Dashboard:** a simple internal view of the above. (Good content for the
  "series" — the numbers are the story.)

**Acceptance criteria:**
- Every trap interaction and every canary hit is recorded with a correlation ID.
- Dashboard shows the headline counters in near-real-time.

---

## 5. Additional methodologies (beyond the three reels)

Add these to your backlog — they extend each layer.

**Detection / classification**
- **Proof-of-work challenge** for `suspect` traffic (à la Anubis): trivial for
  one browser, expensive at bot scale.
- **Header-order & TLS fingerprinting** (JA3/JA4) to catch spoofed `User-Agent`s.
- **Invisible form fields** ("honeypot fields"): hidden inputs humans leave
  blank and naive bots fill → instant bot signal on form posts.
- **Reverse-DNS verification** of self-declared crawlers (real Googlebot
  resolves back to Google).
- **ASN / datacenter-IP reputation** scoring; treat cloud-origin "browsers"
  with suspicion.

**Resource exhaustion**
- **Randomized slow responses** to defeat fixed client timeouts.
- **Infinite redirect / pagination loops** (`?page=1 → 2 → 3 …` forever).
- **Deeply nested / infinite JSON** for API scrapers that parse everything.
- **Chunked responses that never send the terminating chunk** (keeps clients
  waiting; watch your own connection caps).

**Data poisoning & attribution**
- **Per-scraper watermarking:** seed each exfiltrated dump with a unique set of
  canary records so a later leak points to the specific scraper/session.
- **Unique canary URLs/keys per attacker IP** so any later use is attributable.
- **Fake API keys** that are canary tokens (used = alert).

**Economics / deterrence**
- **Tiered responses:** first few hostile hits get cheap 404s; persistent
  offenders get escalated into the full tarpit, so you spend resources only on
  committed attackers.
- **Shared blocklists / intel export** (e.g. publish offender ASNs) — optional.

**Operational**
- **Global kill-switch** and per-module toggles.
- **Resource budgets & circuit breakers** so the trap layer can never starve
  the real app.
- **Alerting** when trap traffic spikes or when a canary fires.

---

## 6. Suggested stack (agent: propose and confirm before coding)

Pick one; keep the real app behind it.

- **Edge/CDN worker** (Cloudflare Workers / similar): great for Module A
  classification + cheap trap responses at the edge, before traffic hits origin.
- **Reverse proxy + async service:** Nginx/Caddy/Envoy in front; traps in an
  async runtime (Go, Rust, or Python `asyncio`/`aiohttp`, Node) — async matters
  for Module B (many cheap held connections).
- **Canary tokens:** integrate an existing canary-token service rather than
  rolling your own callback crypto.

Non-functional targets: < 5ms added latency for legit traffic; O(1)
memory/CPU per trapped connection; all bomb/maze payloads static or
streamed; full structured logging.

---

## 7. Build order

1. **Module A — Gatekeeper** (nothing fires without it)
2. **Module H — Telemetry + canary listener** (so you can measure from day one)
3. **Module C — Fake secrets / canary `.env`** (highest-value, lowest-risk trap)
4. **Module B — Slow-drip tarpit**
5. **Module D — Endless maze**
6. **Module F — Fake admin honeypot**
7. **Module G — Poisoned data / fake citizens**
8. **Module E — Compression bomb** (most aggressive; do last, behind strict limits)
9. **Section 5 extensions** as backlog

---

## 8. Agent instructions (paste-ready)

> You are building the defensive system specified in this file. Constraints:
> 1. Implement modules in the *Build Order*. Get my sign-off on the stack
>    (Section 6) before the first module.
> 2. **No trap may fire on traffic not classified `hostile` by Module A.**
>    Default to serving the real site.
> 3. Honor every item in Section 2 (Guardrails). In particular: all fake PII
>    must be invalid-by-construction; all heavy payloads static/streamed; add a
>    global kill-switch and per-connection resource caps.
> 4. For each module, deliver: code, a short README, unit tests for its
>    acceptance criteria, and a load/safety test proving it can't DoS our own
>    host.
> 5. Use existing libraries for TLS fingerprinting and canary tokens rather than
>    reinventing them.
> 6. This is a defensive system on our own infrastructure. Do not add any
>    feature that initiates contact with, scans, or attacks a remote host.
>    Flag anything that would, and stop.

---

## 9. Prior art — existing open-source projects (don't reinvent these)

This is **not** a new approach. Most modules below already exist, battle-tested,
on GitHub. Study/fork these instead of building from scratch. (Note: several
authors have published follow-ups showing where these tricks lose
effectiveness — read those too; see "reality check" at the end.)

### Layer I — Infinite maze / content poisoning (crawler tarpits)
- **Nepenthes** — the original infinite-maze tarpit; generates endless
  self-referential junk links. Author openly calls it "aggressive malware,"
  so deploy carefully behind nginx/Apache. Home: `zadzmo.org/code/nepenthes`.
- **iocaine** (Rust) — "the deadliest poison known to AI"; a pure garbage
  generator meant to sit behind a reverse proxy that routes bots to it. One
  author reported it killed ~94% of his bot traffic. Crate: `iocaine` on
  docs.rs; source on the author's git.
- **Cloudflare AI Labyrinth** — the managed "easy button": walks bots through a
  maze and adds them to a shared bad-actor list. Not a repo — a Cloudflare
  feature. The trap doubles as a sensor.
- Also worth searching: **Quixotic**, **Spigot**, **Marko/Markov-based**
  tarpits — same idea, different languages.

### Layer I — Gatekeeper / proof-of-work (the classifier)
- **Anubis** — `github.com/TecharoHQ/anubis`. A "Web AI Firewall": a reverse
  proxy that makes clients solve a SHA-256 proof-of-work before reaching your
  app. Lightweight, hugely popular in the FOSS world (protects GNOME's GitLab,
  Fedora, etc.). This is the closest off-the-shelf match for **Module A** and
  the proof-of-work extension. Go.

### Layer II — Zip / gzip bombs
- **ryhkml/zipbomb** — `github.com/ryhkml/zipbomb`. Serves a pre-generated GZIP
  bomb; built for nginx / reverse-proxy setups.
- **0x48piraj/gz-bomb** — `github.com/0x48piraj/gz-bomb`. Go server that serves
  a gzip bomb to kill browsers/scanners/bots; configurable size.
- **cedriczirtacic/gbombd** — `github.com/cedriczirtacic/gbombd`. A "ZIP bomb
  httpd" in Go, explicitly a gift for scanners and bots.
- **magisterquis/zipbombserver** — Go, works as an HTTP server or via FastCGI.
- **Ibrahim Diallo's PHP middleware** (`idiallo.com/blog/zipbomb-protection`) —
  the widely-cited `Content-Encoding: gzip` + oversized `Content-Length` trick;
  Christian Haschek's SitePoint write-up covers the same. **Read his follow-up
  too:** "My zip bomb strategy is not as effective as it used to be" — smarter
  bots now detect and skip bombs, and serving many at once can DDoS *your own*
  server (he hit this with Apache worker exhaustion). Relevant to Guardrail #3.

### Layer III — Canary tokens / honeytokens / fake credentials & identities
- **thinkst/canarytokens** — `github.com/thinkst/canarytokens`. The reference
  implementation; self-hostable; dozens of token types (URL, DNS, AWS keys,
  Office docs, QR, credit card, fake filesystem). Best match for **Module C**
  and the canary parts of **Module G/H**.
- **thinkst/opencanary** — lightweight network honeypot daemon; good for the
  **Module F** fake-service surface.
- **arjunjaincs/decoyd** — `github.com/arjunjaincs/decoyd`. Self-hosted,
  single-binary canary generator: fake `.env`, AWS keys, SSH keys, GitHub PATs,
  Slack tokens in realistic formats, with access monitoring. Very close to
  **Module C**.
- **dotsetlabs/deadfall** — `github.com/dotsetlabs/deadfall`. "AI agent
  honeypot + canary generator": plants fake `.env` files and even fake MCP tools
  with enticing "admin" descriptions that alert when touched. Directly relevant
  given your trading platform + agent concerns.
- **GitGuardian/ggcanary** — `github.com/GitGuardian/ggcanary`. AWS canary
  tokens deployed via Terraform; good if your fake creds should look like AWS.
- **Beelzebub** — low-code honeypot framework that uses LLMs for realistic
  system deception; useful for a convincing fake admin/shell (**Module F**).

### Reality check (why the author already hints "the bots are still coming")
- **Tarpits don't reduce the bot's fuel use** — they keep bots busy but burn
  your resources too. Nepenthes' own docs warn you need horsepower/bandwidth to
  spare, and skeptics note "keeping a TCP socket open is cheaper than the
  bandwidth."
- **Zip bombs are increasingly detected** — modern scrapers partial-read,
  cap decompression, and skip. Effective against naive bots, not sophisticated
  ones.
- **Proof-of-work is an honor system** — a determined scraper that solves the
  challenge is, functionally, a browser and gets in (this is by design in
  Anubis).
- **Blacklist risk** — aggressive trap behavior can get your domain onto
  crawler-industry blocklists.
- **Takeaway:** combine layers (classify → challenge → tarpit → poison →
  attribute), keep traps cheap for you, measure everything (Module H), and treat
  this as raising the attacker's cost — not a permanent win.
