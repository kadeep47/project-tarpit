"""The proxy: normal traffic goes straight to the app, hostile traffic goes to a trap."""
import asyncio
import json
import logging
import random
import time
from collections import Counter
from contextlib import suppress
from html import escape
from pathlib import Path
from urllib.parse import parse_qs

import aiohttp
from aiohttp import web
from multidict import CIMultiDict
from yarl import URL

from . import decoys
from .canary import Canary, load_key
from .gatekeeper import Bounded, CidrSet, Gatekeeper, Verdict, client_ip, ip_key
from .telemetry import Telemetry

log = logging.getLogger("tarpit")

HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer",
              "transfer-encoding", "upgrade", "expect"}
LOGIN_BODY_LIMIT = 8192
ALERTS_PER_MINUTE = 10


def forwardable(headers) -> CIMultiDict:
    named = {h.strip().lower() for v in headers.getall("Connection", []) for h in v.split(",")}
    return CIMultiDict((k, v) for k, v in headers.items() if k.lower() not in HOP_BY_HOP | named)


class Tarpit:
    def __init__(self, cfg):
        self.cfg = cfg
        self.data = Path(cfg.data_dir)
        self.data.mkdir(parents=True, exist_ok=True)
        self.key = load_key(self.data)
        self.canary = Canary(self.key)
        self.telemetry = Telemetry(self.data / "events.db", cfg)
        self.gate = Gatekeeper(cfg, self.exists)
        self.trusted = CidrSet(cfg.trusted_proxies)
        self.known_paths = Bounded(10_000)
        self.hits = Bounded()
        self.bombs = Bounded()
        self.alerted = Bounded(10_000)
        self.alert_times = []
        self.active = 0
        self.per_ip = Counter()
        self.tasks = set()
        self.http = None

    # --- lifecycle

    def app(self) -> web.Application:
        app = web.Application()
        app.router.add_route("*", "/{path:.*}", self.handle)
        app.cleanup_ctx.append(self._run)
        app.on_response_prepare.append(self._hide_defaults)
        return app

    async def _hide_defaults(self, request, resp):
        """Drops headers aiohttp fills in by itself, which the real app never sent."""
        if "aiohttp" in resp.headers.get("Server", ""):
            del resp.headers["Server"]
        if request.get("no_content_type"):
            resp.headers.popall("Content-Type", None)

    async def _run(self, _app):
        self.http = aiohttp.ClientSession(
            auto_decompress=False, cookie_jar=aiohttp.DummyCookieJar(),
            connector=aiohttp.TCPConnector(limit=0),
            timeout=aiohttp.ClientTimeout(total=None, sock_connect=10),
            skip_auto_headers=("User-Agent", "Accept", "Accept-Encoding", "Content-Type"))
        flusher = asyncio.create_task(self._flush_loop())
        yield
        flusher.cancel()
        with suppress(asyncio.CancelledError):
            await flusher
        await self.http.close()
        await self.telemetry.flush()
        self.telemetry.close()

    async def _flush_loop(self):
        while True:
            await asyncio.sleep(1)
            try:
                await self.telemetry.flush()
            except Exception:
                log.exception("could not write events")

    @property
    def on(self) -> bool:
        return self.cfg.enabled and not (self.data / "KILL").exists()

    # --- requests

    async def handle(self, request):
        if not request.raw_path.startswith("/"):
            return web.Response(status=400)  # "GET @other.host" must never reach the upstream URL
        ip = client_ip(request.remote or "", request.headers.get("X-Forwarded-For", ""), self.trusted)
        if not self.on:
            return await self.proxy(request, ip)
        try:
            if request.path == "/robots.txt" and request.method == "GET":
                return await self.robots(request, ip)
            cid = self.canary.find(" ".join((request.raw_path, request.headers.get("Authorization", ""),
                                             request.headers.get("X-Api-Key", ""))))
            if cid:
                await self.canary_hit(cid, request, ip)
                return web.Response(status=404, headers={"Server": "nginx"})
            verdict = await self.gate.classify(request, ip)
        except Exception:
            log.exception("classifier failed; serving the real app")
            return await self.proxy(request, ip)
        log.info(json.dumps({"verdict": verdict.name, "score": verdict.score, "reasons": verdict.reasons,
                             "ip": ip, "method": request.method, "path": request.path[:500]}))
        if verdict.name == "hostile":
            return await self.trap(request, ip, verdict)
        return await self.proxy(request, ip)

    async def proxy(self, request, ip):
        headers = forwardable(request.headers)
        headers["X-Forwarded-For"] = ", ".join(filter(None, (
            request.headers.get("X-Forwarded-For") if request.remote in self.trusted else "", request.remote)))
        if request.remote not in self.trusted or "X-Forwarded-Proto" not in headers:
            headers["X-Forwarded-Proto"] = request.scheme
        resp = None
        try:
            async with self.http.request(
                    request.method, URL(self.cfg.upstream + request.raw_path, encoded=True), headers=headers,
                    data=request.content if request.can_read_body else None, allow_redirects=False) as up:
                resp = web.StreamResponse(status=up.status, reason=up.reason, headers=forwardable(up.headers))
                request["no_content_type"] = "Content-Type" not in up.headers
                await resp.prepare(request)
                async for chunk in up.content.iter_any():
                    await resp.write(chunk)
                await resp.write_eof()
        except ConnectionResetError:
            if resp is None:
                return web.Response(status=502, text="Bad gateway")
        except (aiohttp.ClientError, TimeoutError, ValueError):
            if resp is None or not resp.prepared:
                return web.Response(status=502, text="Bad gateway")
            if request.transport:  # half a response was sent: cut it, so the client sees the failure
                request.transport.close()
        return resp

    async def exists(self, host, path) -> bool:
        """Does the real app serve this path? Anything but a clear 404 counts as yes."""
        # The host is part of the key, or a request with a made-up Host could mark a real page as missing.
        known = self.known_paths.get((host, path))
        if known and known[0] > time.monotonic():
            return known[1]
        try:
            async with self.http.get(URL(self.cfg.upstream).with_path(path), headers={"Host": host}, allow_redirects=False,
                                     timeout=aiohttp.ClientTimeout(total=3)) as r:
                found = r.status not in (404, 410)
        except (aiohttp.ClientError, TimeoutError, ValueError):
            return True
        self.known_paths[(host, path)] = (time.monotonic() + 600, found)
        return found

    async def robots(self, request, ip):
        async with self.http.get(self.cfg.upstream + "/robots.txt", allow_redirects=False, timeout=aiohttp.ClientTimeout(total=10),
                                 headers={"Host": request.host, "Accept-Encoding": "identity"}) as up:
            if up.status == 200 and not up.headers.get("Content-Encoding"):
                existing = (await up.read()).decode("utf-8", "replace")
            elif up.status in (404, 410):
                existing = ""
            else:
                return await self.proxy(request, ip)
        return web.Response(text=decoys.robots(existing, self.cfg.maze_path))

    # --- traps

    async def trap(self, request, ip, verdict: Verdict):
        key = ip_key(ip)
        self.hits[key] = hits = self.hits.get(key, 0) + 1
        cid = self.canary.mint()
        event = {"id": cid, "ip": ip, "kind": "trap", "trap": verdict.trap, "path": request.path,
                 "agent": request.headers.get("User-Agent", ""), "detail": "", "hung_up": 0, "bytes": 0}
        if hits <= self.cfg.escalate_after or self.active >= self.cfg.max_traps or self.per_ip[key] >= self.cfg.max_traps_per_ip:
            if not self.per_ip[key]:
                del self.per_ip[key]
            self.telemetry.record(**{**event, "trap": "cheap-404", "seconds": 0})
            return web.Response(status=404, headers={"Server": "nginx"})
        self.active += 1
        self.per_ip[key] += 1
        start = time.monotonic()
        try:
            if self.bomb_ready(request, verdict, key, hits):
                return await self.send_bomb(request, key, event)
            try:
                content_type, body = await self.decoy(request, ip, verdict.trap, cid, event)
            except Exception:
                log.exception("trap failed; serving the real app")
                return await self.proxy(request, ip)
            return await self.drip(request, content_type, body, event)
        except asyncio.CancelledError:  # some servers cancel the handler when the client leaves
            event["hung_up"] = 1
            raise
        finally:
            self.active -= 1
            self.per_ip[key] -= 1
            if not self.per_ip[key]:
                del self.per_ip[key]
            self.telemetry.record(**event, seconds=time.monotonic() - start)

    async def decoy(self, request, ip, trap, cid, event) -> tuple[str, bytes]:
        cfg, path = self.cfg, request.path.lower()
        if trap == "secret":
            return "text/plain", decoys.secret_file(path, cid, cfg).encode()
        if trap == "archive" or path.endswith(".sql"):
            return decoys.archive(path, decoys.sql_dump(cid, cfg))
        if trap == "admin":
            if request.method != "POST":
                return "text/html", decoys.login_page(request.path).encode()
            await self.login_attempt(request, ip, event)
            path = cfg.maze_path  # "signed in": the dashboard is the maze
        if path.endswith("/api/users"):
            page = request.query.get("page", "1")
            number = int(page) if page.isdecimal() and len(page) < 15 else 1
            return "application/json", decoys.users_api(self.key, path, number, cfg).encode()
        return "text/html", decoys.maze_page(self.key, path, cfg.maze_path).encode()

    async def login_attempt(self, request, ip, event):
        body = b""
        with suppress(TimeoutError):
            async with asyncio.timeout(5):
                while len(body) < LOGIN_BODY_LIMIT and (chunk := await request.content.read(LOGIN_BODY_LIMIT - len(body))):
                    body += chunk
        form = parse_qs(body.decode("utf-8", "replace"), max_num_fields=100)
        user = (form.get("username") or form.get("log") or [""])[0]
        password = (form.get("password") or form.get("pwd") or [""])[0]
        event["detail"] = json.dumps({"user": user[:100], "password_fingerprint": self.canary.fingerprint(password)}, ensure_ascii=False)
        stolen = self.canary.find(password)
        if stolen:
            await self.canary_hit(stolen, request, ip)

    async def drip(self, request, content_type, body, event):
        """Sends the body a few bytes at a time. Holds one small buffer and one timer."""
        resp = web.StreamResponse(headers={"Server": "nginx", "Content-Type": content_type, "Cache-Control": "no-store"})
        try:
            await resp.prepare(request)
            if request.method == "HEAD":
                return resp
            duration = random.uniform(self.cfg.drip_min_seconds, self.cfg.drip_max_seconds)
            steps = max(1, min(len(body) - 1, round(duration)))
            size = -(-(len(body) - 1) // steps)
            # One byte goes out at once, so a client waiting for the first byte doesn't give up.
            pieces = [body[:1]] + [body[i:i + size] for i in range(1, len(body), size)]
            for i, piece in enumerate(pieces):
                if i:
                    await asyncio.sleep(duration / (len(pieces) - 1))
                if not self.on:
                    if request.transport:
                        request.transport.close()
                    break
                async with asyncio.timeout(30):  # a client that stops reading can't hold the slot
                    await resp.write(piece)
                event["bytes"] += len(piece)
            else:
                await resp.write_eof()
        except (ConnectionResetError, TimeoutError):
            event["hung_up"] = 1
            if request.transport:
                request.transport.close()
        return resp

    def bomb_ready(self, request, verdict, key, hits) -> bool:
        return (self.cfg.bomb and verdict.trap == "archive" and hits > self.cfg.bomb_after_hits - 1
                and request.method == "GET" and "gzip" in request.headers.get("Accept-Encoding", "").lower()
                and self.bombs.get(key, 0) < self.cfg.bomb_max_per_ip and (self.data / "bomb.gz").is_file())

    async def send_bomb(self, request, key, event):
        self.bombs[key] = self.bombs.get(key, 0) + 1
        path = self.data / "bomb.gz"
        with path.open("rb") as f:
            f.seek(-4, 2)  # gzip keeps the unpacked size in its last four bytes
            unpacked = int.from_bytes(f.read(4), "little")
            f.seek(0)
            event.update(trap="bomb", detail=f"unpacks to {unpacked} bytes")
            resp = web.StreamResponse(headers={"Server": "nginx", "Content-Type": "text/plain", "Content-Encoding": "gzip",
                                               "Content-Length": str(path.stat().st_size), "Cache-Control": "no-store, no-transform"})
            try:
                async with asyncio.timeout(120):
                    await resp.prepare(request)
                    while chunk := f.read(65536):
                        await resp.write(chunk)
                        event["bytes"] += len(chunk)
                    await resp.write_eof()
            except (ConnectionResetError, TimeoutError):
                event["hung_up"] = 1
                if request.transport:
                    request.transport.close()
        return resp

    # --- canaries

    async def canary_hit(self, cid, request, ip):
        source = await self.telemetry.trap_for(cid) or {}
        self.telemetry.record(id=self.canary.mint(), ip=ip, kind="canary", trap=source.get("trap"), path=request.path,
                              agent=request.headers.get("User-Agent", ""), source_id=cid,
                              detail=f"stolen by {source.get('ip', 'unknown')} from {source.get('path', 'unknown')}")
        if cid in self.alerted:
            return
        self.alerted[cid] = True
        alert = {"text": f"Canary {cid} was used by {ip}", "canary": cid, "used_by": ip, "used_on": request.path[:500],
                 "stolen_by": source.get("ip"), "stolen_from": source.get("path"), "stolen_at": source.get("ts")}
        log.warning(json.dumps({"alert": "canary", **alert}))
        now = time.monotonic()
        self.alert_times = [t for t in self.alert_times if now - t < 60]
        if self.cfg.alert_webhook and len(self.alert_times) < ALERTS_PER_MINUTE:
            self.alert_times.append(now)
            task = asyncio.create_task(self._send_alert(alert))
            self.tasks.add(task)
            task.add_done_callback(self.tasks.discard)

    async def _send_alert(self, alert):
        try:
            async with self.http.post(self.cfg.alert_webhook, json=alert, timeout=aiohttp.ClientTimeout(total=10)) as r:
                if r.status >= 400:
                    log.error("alert webhook answered %s", r.status)
        except (aiohttp.ClientError, TimeoutError) as e:
            log.error("alert webhook failed: %s", type(e).__name__)

    # --- dashboard, on its own private port

    def dashboard_app(self) -> web.Application:
        app = web.Application()
        app.router.add_get("/", self._dashboard)
        app.router.add_get("/metrics.json", self._metrics)
        return app

    async def _stats(self):
        return {"traps_on": self.on, "held_now": self.active, **await asyncio.to_thread(self.telemetry.stats)}

    async def _metrics(self, _request):
        return web.json_response(await self._stats())

    async def _dashboard(self, _request):
        stats = await self._stats()
        cards = "".join(f"<li><b>{escape(str(v))}</b> {escape(k.replace('_', ' '))}</li>"
                        for k, v in stats.items() if not isinstance(v, list))
        tables = "".join(
            f"<h2>{escape(k.replace('_', ' ').capitalize())}</h2><table>" + "".join(
                "<tr>" + "".join(f"<td>{escape(str(c))}</td>" for c in
                                 ((r["name"], r["n"]) if "n" in r else (r["ip"], r["path"], r["detail"], r["source_id"]))) + "</tr>"
                for r in v) + "</table>" for k, v in stats.items() if isinstance(v, list))
        return web.Response(content_type="text/html", headers={"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'"},
                            text=f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="refresh" content="5">
<meta name="viewport" content="width=device-width"><title>Tarpit</title><style>
body{{font:16px system-ui;max-width:60rem;margin:2rem auto;padding:0 1rem;color-scheme:light dark}}
ul{{display:flex;flex-wrap:wrap;gap:1.5rem;list-style:none;padding:0}}b{{display:block;font-size:1.6rem}}
table{{border-collapse:collapse;width:100%}}td{{border-top:1px solid #8886;padding:.3rem .5rem;overflow-wrap:anywhere}}
</style></head><body><h1>Tarpit</h1><ul>{cards}</ul>{tables}</body></html>""")
