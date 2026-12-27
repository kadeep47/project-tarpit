# Project Tarpit: guide for AI agents

**Read the shared rules before any work.** They aren't loaded automatically: `gh api repos/kadeep47/agents-workflow/contents/AGENTS.md -H "Accept: application/vnd.github.raw"` (private; outside contributors can skip this and follow the rules below).

This file adds what is specific to this repo, and wins on conflicts.

## What this is
A defensive reverse proxy that traps bots asking for files that don't exist on your own site. Public, for anyone to run. The spec is `docs/PROJECT-TARPIT.md`; where the code differs, `docs/decisions.md` says why.

**Stage:** MVP

## Layout
- `tarpit/gatekeeper.py`: who is hostile (module A)
- `tarpit/server.py`: proxy, traps, alerts, dashboard (B, E, F)
- `tarpit/decoys.py`: everything a bot is given (C, D, G)
- `tarpit/canary.py`, `tarpit/telemetry.py`: signed ids, SQLite events (H)
- `deploy/`: nginx and Caddy examples. Their bait list must match `gatekeeper.py`
- `docs/`: spec, `decisions.md`, `prior-art.md`, `prompts/`

## Commands
- Install: `python3 -m venv .venv && .venv/bin/pip install -e .`
- Test: `.venv/bin/python -m unittest discover -s tests`
- Load test: `.venv/bin/python tests/load.py`
- Everything: `bash scripts/check-all.sh`

## Default stack status
None of the five services is used; see `docs/decisions.md`.

## MCP servers
None.

## Repo rules
1. **No trap for anyone the gatekeeper doesn't call `hostile`.** When unsure, serve the real site: a missed bot costs nothing, a trapped customer does.
2. **Never contact, scan or attack a client.** The only outgoing requests are to the app, DNS and the owner's webhook. If a task needs more, stop and ask.
3. **Fake people must be invalid by construction,** and a test must prove it, so no decoy can hurt a real person.
4. **Every trap costs us less than the bot:** bounded memory, capped connections, cheap or static output.
5. **Any failure falls through to the real app.**
6. Text from requests is hostile: bound it, escape it, and never log bodies, query strings or passwords.
7. Test first; run the suite before saying done.
8. Track prompts in `docs/prompts/`, decisions in `docs/decisions.md`, changes in `CHANGELOG.md`.
9. Branches are `<type>/<YYYY-MM-DD>_<base>/<short-description>`, cut from `dev`, with a PR into `dev`. Push with `bash scripts/push.sh`.
