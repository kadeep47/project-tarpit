# Prior art: what to use, what to skip

✅ = checked on GitHub or the linked page on 2026-12-28. ⚠️ = from the spec or memory, not checked.

## Use these with or instead of this project

| Project | Use it for | State |
|---|---|---|
| [Anubis](https://github.com/TecharoHQ/anubis) | Proof-of-work in front of the whole site. We don't build our own | ✅ active, MIT |
| [Canarytokens](https://github.com/thinkst/canarytokens) | Real AWS, DNS and document canaries. Paste its AWS keys into our config | ✅ active |
| [OpenCanary](https://github.com/thinkst/opencanary) | Fake SSH, FTP, databases: ports we don't cover | ✅ active, BSD |
| [Beelzebub](https://github.com/beelzebub-labs/beelzebub) | A convincing fake shell run by an LLM | ✅ active, GPL-3.0 |
| [iocaine](https://docs.rs/crate/iocaine/latest) | A stronger maze if AI crawlers are your main problem. Its author reported about 94% less bot traffic; that is one site, not a test | ✅ 3.x |
| [ggcanary](https://github.com/GitGuardian/ggcanary) | Your own AWS canaries through Terraform | ✅ last push 2025-06 |
| [decoyd](https://github.com/arjunjaincs/decoyd) | Planting canary files on disk | ✅ active, very small |
| [endlessh](https://github.com/skeeto/endlessh) | The same slow drip for SSH | ✅ finished, last push 2024-06 |
| Nepenthes, Cloudflare AI Labyrinth | Other mazes | ⚠️ |

## Skipped

| What | Why |
|---|---|
| `dotsetlabs/deadfall` | ✅ The repository no longer exists (404) |
| `magisterquis/zipbombserver` | ✅ Archived, last push 2017 |
| `cedriczirtacic/gbombd`, `0x48piraj/gz-bomb` | ✅ No pushes since 2017 and 2023 |
| Nested "petabyte" zip | Current tools don't unpack archives inside archives by themselves |
| Compression bomb as a main trap | ✅ The author who made it popular says it is [not as effective as it used to be](https://idiallo.com/blog/zip-bombs-are-not-as-effective-as-they-used-to-be). Kept, off by default |
| Our own proof-of-work | Anubis does it well |

## Crawler checks

✅ Google documents a [reverse then forward DNS check](https://developers.google.com/crawling/docs/crawlers-fetchers/verify-google-requests). We accept `googlebot.com` and `google.com`, but not `googleusercontent.com`, because rented Google Cloud servers have names there. ⚠️ The names for Bing, Apple and Yandex are from memory.
