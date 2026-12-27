"""Acceptance criteria tested over real HTTP: a real upstream app behind a real tarpit."""
import asyncio
import io
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import aiohttp
from aiohttp import web
from aiohttp.test_utils import TestServer
from yarl import URL

from tarpit import decoys
from tarpit.config import Config
from tarpit.server import Tarpit

CHROME = {
    "User-Agent": "Mozilla/5.0 (Macintosh) AppleWebKit/537.36 Chrome/143.0 Safari/537.36",
    "Accept": "text/html", "Accept-Language": "en", "Accept-Encoding": "gzip, br",
}


class Base(unittest.IsolatedAsyncioTestCase):
    settings: dict = {}
    real = {"/", "/page"}
    catch_all = False

    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.seen = []

        async def app(request):
            self.seen.append(request.raw_path)
            if request.path == "/robots.txt" and "/robots.txt" in self.real:
                return web.Response(text="User-agent: *\nDisallow: /private\n")
            if request.path == "/echo":
                return web.json_response({"body": (await request.read()).decode(), "xff": request.headers["X-Forwarded-For"],
                                          "host": request.host, "path": request.raw_path})
            if request.path == "/cookies":
                r = web.Response(status=302, headers={"Location": "/page"})
                r.set_cookie("a", "1"); r.set_cookie("b", "2")
                return r
            if self.catch_all or request.path in self.real:
                return web.Response(text="REAL")
            return web.Response(status=404, text="REAL 404")

        up = web.Application()
        up.router.add_route("*", "/{p:.*}", app)
        self.upstream = TestServer(up)
        await self.upstream.start_server()
        self.addAsyncCleanup(self.upstream.close)
        opts = {"drip_min_seconds": 0.05, "drip_max_seconds": 0.1, "data_dir": self.tmp.name, **self.settings}
        self.cfg = Config(upstream=str(self.upstream.make_url("")).rstrip("/"), **opts)
        self.pit = Tarpit(self.cfg)
        self.server = TestServer(self.pit.app())
        await self.server.start_server()
        self.addAsyncCleanup(self.server.close)
        self.http = aiohttp.ClientSession(cookie_jar=aiohttp.DummyCookieJar())
        self.addAsyncCleanup(self.http.close)

    async def get(self, path, method="GET", headers=None, **kw):
        kw.setdefault("allow_redirects", False)
        url = URL(f"http://127.0.0.1:{self.server.port}{path}", encoded=True)
        async with self.http.request(method, url, headers=headers, **kw) as r:
            return r.status, await r.text(), r.headers

    async def events(self, kind=None):
        await self.pit.telemetry.flush()
        rows = self.pit.telemetry.rows("SELECT * FROM events ORDER BY ts")
        return [r for r in rows if kind is None or r["kind"] == kind]


class Traffic(Base):
    async def test_browser_gets_the_real_site_fast(self):
        self.assertEqual((await self.get("/page", headers=CHROME))[:2], (200, "REAL"))
        self.assertEqual((await self.get("/missing", headers=CHROME))[:2], (404, "REAL 404"))
        self.assertEqual(await self.events(), [])

    async def test_curl_on_a_normal_page_is_not_trapped(self):
        self.assertEqual((await self.get("/page", headers={"User-Agent": "curl/8"}))[1], "REAL")

    async def test_proxy_keeps_body_cookies_redirects_and_raw_path(self):
        _, text, _ = await self.get("/echo?q=a%2Fb&x=%20", "POST", data=b"hello")
        got = json.loads(text)
        self.assertEqual((got["body"], got["xff"], got["path"]), ("hello", "127.0.0.1", "/echo?q=a%2Fb&x=%20"))
        self.assertEqual(got["host"], f"127.0.0.1:{self.server.port}")
        status, _, headers = await self.get("/cookies")
        self.assertEqual((status, len(headers.getall("Set-Cookie"))), (302, 2))

    async def test_proxy_does_not_add_headers_that_give_it_away(self):
        async def bare(reader, writer):
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi")
        server = await asyncio.start_server(bare, "127.0.0.1", 0)
        self.addCleanup(server.close)
        self.cfg.upstream = "http://127.0.0.1:%d" % server.sockets[0].getsockname()[1]
        _, text, headers = await self.get("/page")
        self.assertEqual(text, "hi")
        self.assertNotIn("Server", headers)
        self.assertNotIn("Content-Type", headers)
        for path in ("/.env", "/robots.txt", "/admin"):
            self.assertNotIn("aiohttp", str((await self.get(path))[2]), path)

    async def test_every_verdict_is_logged_with_reasons(self):
        with self.assertLogs("tarpit", "INFO") as logs:
            await self.get("/page", headers=CHROME)
            await self.get("/.env")
        verdicts = [json.loads(r.getMessage()) for r in logs.records]
        self.assertEqual([v["verdict"] for v in verdicts], ["legit", "hostile"])
        self.assertTrue(verdicts[1]["reasons"])

    async def test_burst_is_suspect_but_still_served(self):
        self.pit.cfg.burst_requests = 5
        with self.assertLogs("tarpit", "INFO") as logs:
            for _ in range(8):
                self.assertEqual((await self.get("/page", headers=CHROME))[1], "REAL")
        self.assertEqual(json.loads(logs.records[-1].getMessage())["verdict"], "suspect")

    async def test_upstream_down_is_502(self):
        await self.upstream.close()
        self.assertEqual((await self.get("/page"))[0], 502)

    async def test_classifier_failure_falls_through_to_the_app(self):
        with mock.patch.object(self.pit.gate, "classify", side_effect=RuntimeError("boom")):
            self.assertEqual((await self.get("/page"))[:2], (200, "REAL"))

    async def test_trap_failure_falls_through_to_the_app(self):
        with mock.patch.object(decoys, "env_file", side_effect=RuntimeError("boom")):
            self.assertEqual((await self.get("/.env"))[:2], (404, "REAL 404"))


class Traps(Base):
    async def test_env_then_using_the_stolen_key_fires_an_attributed_alert(self):
        status, body, _ = await self.get("/.env")
        self.assertEqual(status, 200)
        key = next(l.split("=")[1] for l in body.splitlines() if l.startswith("INTERNAL_API_KEY="))
        self.assertEqual((await self.get("/page", headers={"Authorization": f"Bearer {key}"}))[0], 404)
        trap, = await self.events("trap")
        hit, = await self.events("canary")
        self.assertIn(trap["id"], key)
        self.assertEqual(hit["source_id"], trap["id"])
        self.assertNotIn("/.env", self.seen)

    async def test_bait_variants(self):
        for path in ("/.env.production", "/api/.env", "//.env", "/%2eenv", "/.git/config", "/.aws/credentials", "/wp-config.php.bak"):
            self.assertEqual((await self.get(path))[0], 200, path)
        self.assertEqual(self.seen, [])

    async def test_lookalikes_are_not_bait(self):
        for path in ("/.well-known/security.txt", "/environment", "/docs/a/b/.env", "/administer", "/blog/admin", "/schema.sql"):
            self.assertEqual((await self.get(path, headers=CHROME))[1], "REAL 404", path)

    async def test_login_records_attempt_without_storing_the_password(self):
        _, form, _ = await self.get("/admin")
        self.assertIn('type="password"', form)
        status, page, _ = await self.get("/admin", "POST", data={"username": "<script>x", "password": "hunter2-secret"})
        self.assertEqual(status, 200)
        self.assertIn(self.cfg.maze_path, page)
        attempt = (await self.events("trap"))[-1]
        self.assertIn("<script>x", attempt["detail"])
        for f in Path(self.tmp.name).iterdir():
            self.assertNotIn(b"hunter2-secret", f.read_bytes())

    async def test_stolen_password_used_on_the_fake_login_is_a_canary_hit(self):
        _, body, _ = await self.get("/.env")
        pw = next(l.split("=")[1] for l in body.splitlines() if l.startswith("ADMIN_PASSWORD="))
        await self.get("/admin", "POST", data={"username": "admin", "password": pw})
        self.assertEqual(len(await self.events("canary")), 1)

    async def test_oversized_login_body_is_bounded(self):
        status, _, _ = await self.get("/admin", "POST", data=io.BytesIO(b"a" * 2_000_000))
        self.assertEqual(status, 200)

    async def test_maze_and_infinite_api(self):
        self.assertIn(f'href="{self.cfg.maze_path}', (await self.get(self.cfg.maze_path))[1])
        page = json.loads((await self.get(self.cfg.maze_path + "api/users?page=999999"))[1])
        self.assertEqual(page["next"], self.cfg.maze_path + "api/users?page=1000000")
        self.assertTrue(page["users"])
        self.assertEqual((await self.get(self.cfg.maze_path + "api/users?page=" + "9" * 9000))[0] // 100, 4)

    async def test_backup_is_a_poisoned_dump(self):
        self.assertIn("INSERT INTO", (await self.get("/backup.sql"))[1])
        async with self.http.get(self.server.make_url("/backup.zip")) as r:
            self.assertTrue((await r.read()).startswith(b"PK"))

    async def test_robots_when_the_app_has_none(self):
        status, text, _ = await self.get("/robots.txt")
        self.assertEqual(status, 200)
        self.assertIn("Disallow: " + self.cfg.maze_path, text)

    async def test_kill_switch(self):
        Path(self.tmp.name, "KILL").touch()
        self.assertEqual((await self.get("/.env"))[1], "REAL 404")
        self.assertEqual((await self.get("/robots.txt"))[1], "REAL 404")


class RealPathsAreSafe(Base):
    real = {"/", "/admin", "/robots.txt"}

    async def test_real_admin_is_never_trapped(self):
        self.assertEqual((await self.get("/admin", headers=CHROME))[1], "REAL")
        self.assertEqual((await self.get("/admin/typo", headers=CHROME))[1], "REAL 404")

    async def test_existing_robots_is_kept(self):
        text = (await self.get("/robots.txt"))[1]
        self.assertIn("Disallow: /private", text)
        self.assertIn("Disallow: " + self.cfg.maze_path, text)


class CaseSensitiveApp(Base):
    real = {"/Admin", "/Backup.zip"}

    async def test_real_mixed_case_paths_are_not_trapped(self):
        for path in ("/Admin", "/Admin/typo", "/Backup.zip"):
            self.assertTrue((await self.get(path, headers=CHROME))[1].startswith("REAL"), path)
        self.assertIn("password", (await self.get("/ADMIN"))[1])
        self.assertIn("INTERNAL_API_KEY", (await self.get("/.ENV"))[1])


class CatchAllApp(Base):
    catch_all = True

    async def test_single_page_app_admin_is_not_trapped(self):
        self.assertEqual((await self.get("/admin", headers=CHROME))[1], "REAL")
        self.assertIn("INTERNAL_API_KEY", (await self.get("/.env"))[1])


class Allowed(Base):
    settings = {"allow_cidrs": ["127.0.0.0/8"]}

    async def test_monitor_is_never_trapped(self):
        for path in ("/.env", "/admin", "/archive-index/"):
            self.assertEqual((await self.get(path))[1], "REAL 404")


class ExemptPath(Base):
    settings = {"real_paths": ["/.env.example"]}

    async def test_exempt_prefix(self):
        self.assertEqual((await self.get("/.env.example"))[1], "REAL 404")


class Crawlers(Base):
    BOT = {"User-Agent": "Mozilla/5.0 (compatible; Googlebot/2.1)"}

    async def check(self, name, addrs):
        loop = asyncio.get_running_loop()
        with mock.patch.object(loop, "getnameinfo", mock.AsyncMock(side_effect=name if isinstance(name, Exception) else None, return_value=(name, "0"))), \
             mock.patch.object(self.pit.gate, "resolve", mock.AsyncMock(return_value=addrs)):
            return (await self.get("/.env", headers=self.BOT))[1]

    async def test_verified_googlebot_passes(self):
        self.assertEqual(await self.check("crawl-1.googlebot.com", {"127.0.0.1"}), "REAL 404")

    async def test_forged_forward_lookup_is_trapped(self):
        self.assertIn("DB_", await self.check("crawl-1.googlebot.com", {"192.0.2.1"}))

    async def test_google_cloud_customer_is_not_googlebot(self):
        self.assertIn("DB_", await self.check("9.9.bc.googleusercontent.com", {"127.0.0.1"}))
        self.assertIn("DB_", await self.check("evilgooglebot.com", {"127.0.0.1"}))

    async def test_dns_failure_gets_the_benefit_of_the_doubt(self):
        self.assertEqual(await self.check(TimeoutError(), set()), "REAL 404")


class Limits(Base):
    settings = {"drip_min_seconds": 0.6, "drip_max_seconds": 0.7, "max_traps": 5, "max_traps_per_ip": 3}

    async def test_drip_is_slow_and_capped_and_legit_is_unaffected(self):
        async def timed(path):
            t = time.perf_counter()
            status, body, _ = await self.get(path)
            return status, body, time.perf_counter() - t
        tasks = [asyncio.create_task(timed("/.env")) for _ in range(10)]
        await asyncio.sleep(0.2)
        self.assertEqual(self.pit.active, 3)
        self.assertLess((await timed("/page"))[2], 0.1)
        results = await asyncio.gather(*tasks)
        slow = [r for r in results if r[0] == 200]
        self.assertEqual(len(slow), 3)
        self.assertTrue(all(r[2] >= 0.6 for r in slow))
        self.assertTrue(all(r[0] == 404 and r[2] < 0.5 for r in results if r not in slow))
        self.assertEqual((self.pit.active, dict(self.pit.per_ip)), (0, {}))

    async def test_hang_up_is_recorded_and_frees_the_slot(self):
        with self.assertRaises(asyncio.TimeoutError):
            await self.get("/.env", timeout=aiohttp.ClientTimeout(total=0.2))
        await asyncio.sleep(0.8)
        self.assertEqual(self.pit.active, 0)
        event, = await self.events("trap")
        self.assertEqual(event["hung_up"], 1)

    async def test_kill_switch_releases_held_connections(self):
        self.pit.cfg.drip_min_seconds = self.pit.cfg.drip_max_seconds = 30
        task = asyncio.create_task(self.get("/.env"))
        await asyncio.sleep(0.1)
        Path(self.tmp.name, "KILL").touch()
        await asyncio.wait_for(asyncio.gather(task, return_exceptions=True), 5)
        self.assertEqual(self.pit.active, 0)


class Escalation(Base):
    settings = {"escalate_after": 2}

    async def test_first_hits_get_a_cheap_404(self):
        self.assertEqual([(await self.get("/.env"))[0] for _ in range(3)], [404, 404, 200])


class Bomb(Base):
    settings = {"bomb": True, "bomb_after_hits": 2, "bomb_max_per_ip": 1}

    async def test_only_repeat_offenders_and_limited(self):
        decoys.build_bomb(Path(self.tmp.name, "bomb.gz"), 5)
        for expected in (False, True, False):
            async with self.http.get(self.server.make_url("/backup.sql")) as r:
                self.assertEqual(len(await r.read()) == 5 * 1024 * 1024, expected)
        bomb = [e for e in await self.events("trap") if e["trap"] == "bomb"]
        self.assertIn("5242880", bomb[0]["detail"])

    async def test_client_without_gzip_never_gets_it(self):
        decoys.build_bomb(Path(self.tmp.name, "bomb.gz"), 5)
        for _ in range(3):
            body = (await self.get("/backup.sql", headers={"Accept-Encoding": "identity"}))[1]
            self.assertIn("INSERT", body)


class Alerts(Base):
    async def test_webhook_fires_once_per_canary(self):
        got = []

        async def hook(request):
            got.append(await request.json())
            return web.Response()
        app = web.Application()
        app.router.add_post("/", hook)
        server = TestServer(app)
        await server.start_server()
        self.addAsyncCleanup(server.close)
        self.pit.cfg.alert_webhook = str(server.make_url("/"))
        await self.get("/.env")
        cid = (await self.events("trap"))[0]["id"]
        await self.get(f"/x/{cid}")
        await self.get(f"/x/{cid}")
        await asyncio.sleep(0.2)
        self.assertEqual([g["canary"] for g in got], [cid])
        self.assertEqual(got[0]["stolen_by"], "127.0.0.1")


class Dashboard(Base):
    async def test_shows_counters_and_escapes_attacker_text(self):
        await self.get("/.env.%3Cscript%3Ealert(1)%3C/script%3E")
        await self.get("/.env", headers={"User-Agent": "<img src=x>"})
        await self.pit.telemetry.flush()
        dash = TestServer(self.pit.dashboard_app())
        await dash.start_server()
        self.addAsyncCleanup(dash.close)
        async with self.http.get(dash.make_url("/")) as r:
            page = await r.text()
        self.assertNotIn("<script>", page)
        self.assertNotIn("<img", page)
        async with self.http.get(dash.make_url("/metrics.json")) as r:
            stats = await r.json()
        self.assertEqual(stats["trapped"], 2)
        self.assertEqual(stats["unique_ips"], 1)
        self.assertGreater(stats["seconds_wasted"], 0)

    async def test_not_reachable_from_the_public_port(self):
        self.assertEqual((await self.get("/metrics.json"))[1], "REAL 404")

    async def test_events_are_pruned(self):
        self.pit.cfg.max_events = 3
        for _ in range(6):
            await self.get("/.env")
        self.assertEqual(len(await self.events()), 3)

    async def test_secret_key_is_private(self):
        self.assertEqual(os.stat(Path(self.tmp.name, "secret.key")).st_mode & 0o777, 0o600)
