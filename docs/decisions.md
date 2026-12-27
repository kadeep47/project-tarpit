# Decisions

Append-only, newest first. Features added, changed, rejected or removed, pivots and design choices. Read this before proposing a feature. To reverse a decision, add a new entry; don't edit the old one.

## 2026-12-28: Only bait can make a client hostile
- **Status:** changed from the spec
- **Context:** the spec scores rate, network, headers and TLS fingerprint together and traps above a threshold.
- **Options considered:** trap on the total score (catches more, but traps people behind a shared address or an unusual browser); trap only on bait.
- **Decision:** bait paths and the maze make a client `hostile`. Behaviour can only make it `suspect`, which is logged and still served.
- **Why:** guardrail 1 says real users must never see a trap, and when in doubt to serve the page.
- **Revisit when:** logs show many hostile clients that never touch bait.

## 2026-12-28: Ask the app before trapping admin and backup paths
- **Status:** added
- **Context:** `/admin` is bait on one site and the real admin on another.
- **Decision:** ask the app and trap only on a clear 404 or 410. The answer is kept for 10 minutes, separately for each Host. Secret files such as `.env` are always bait.
- **Why:** a wrong setting should cost a missed bot, not a locked-out owner.

## 2026-12-28: Fake SSNs avoid the 900–999 range
- **Status:** changed from the spec
- **Context:** the spec calls areas 900–999 invalid. They are for SSNs, but the US tax office issues ITINs there to real people.
- **Decision:** use area 666, or 9xx with group 00. Neither exists as an SSN or an ITIN.

## 2026-12-28: Compression bomb is off by default
- **Status:** added, limited
- **Context:** bots increasingly detect bombs ([prior-art.md](prior-art.md)), and the spec notes legal doubts in some places.
- **Decision:** a static gzip file for repeat offenders who ask for a backup and accept gzip, twice per client at most, only if `bomb = true`. No nested archives.
- **Revisit when:** measurements show it helps.

## 2026-12-28: Keep a fingerprint of passwords typed into the fake login
- **Status:** changed from the spec
- **Options considered:** store them (threat intel, but a real person's password could end up in the database); store nothing; store a keyed hash.
- **Decision:** username plus a keyed hash, which still counts repeats.

## 2026-12-28: Python and aiohttp
- **Status:** added
- **Options considered:** Go or Rust (less memory, but a build step); an edge worker (ties users to one vendor); Python asyncio.
- **Decision:** Python 3.11+ with aiohttp as the only dependency.
- **Why:** easy to read and change, and it holds 10,000 connections in under 250 MB. We don't write our own HTTP parser, because parser bugs in a proxy are security holes.
- **Revisit when:** someone needs far more connections per machine.

## 2026-12-28: Rejected or left for later
- **Status:** rejected
- **Own proof-of-work:** Anubis does it. **Own TLS fingerprinting:** the edge passes JA4 in a header.
- **Responses that never end:** the drip has the same effect and frees the connection.
- **Hidden form fields:** they belong in the app's own forms.
- **Shared blocklists:** would publish addresses that may belong to innocent people.
- **ASN lookup on the dashboard:** needs a third-party database; a CIDR file covers detection.
- **Default stack (Trigger.dev, PostHog, Upstash, Sentry, Resend):** none needed. A self-hosted security tool shouldn't send visitor data to other services.
