# Build and publish Project Tarpit

- **Date:** 2026-12-28
- **Tool and model:** Claude Code (desktop app), Opus 5.6
- **Branch / PR:** `feat/2026-12-28_dev/tarpit-modules`

## Prompts
1. > @"PROJECT-TARPIT.md" (attached; now `docs/PROJECT-TARPIT.md`)
   > Quickly create a new GitHub called Project Tarpit, and develop everything that is written here in this particular file, and make this public repository so anybody can use it. That's all. And then keep on referencing whatever people have done, whatever works. Just remember that whatever does not work or has been out of date, skip that part. But keep, and this is your source for documents. Always keep this document in the source folder or original folder or docs folder. Just keep it in the docs folder. Yeah. And follow the workflow written in agent_workflow GitHub repository. There is another GitHub repository. Yeah. Push this on my GitHub quickly.

## Approach
Checked the projects the spec names, then wrote tests from its acceptance criteria before the code. The spec asks for sign-off on the stack before module A; the prompt asked for speed, so the choice was made and written down in `docs/decisions.md`. Tests and review caught: a hang-up that wasn't counted when the server cancels a handler, response headers that gave the proxy away, and a real `/Admin` being trapped on a case-sensitive app.

## Outcome
Modules A–H, with the changes from the spec listed in `docs/decisions.md`.

## Handoff
- **Done:** code, 56 tests, load test at 10,000 connections, nginx, Caddy and Docker files checked in containers.
- **Not verified:** a real deployment with real bots; live Googlebot or Bingbot traffic (DNS is faked in tests); real Canarytokens AWS keys.
- **Next:** run it in front of one real site for a week and compare the dashboard with the spec's claims.
