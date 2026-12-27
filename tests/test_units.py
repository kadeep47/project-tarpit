"""Acceptance criteria that need no network: decoys, canaries, config, client IPs."""
import gzip
import random
import re
import tempfile
import time
import unittest
from pathlib import Path

from tarpit import decoys
from tarpit.canary import Canary
from tarpit.config import Config, load
from tarpit.gatekeeper import CidrSet, client_ip


def luhn_ok(number: str) -> bool:
    digits = [int(c) for c in number][::-1]
    return sum(d if i % 2 == 0 else sum(divmod(d * 2, 10)) for i, d in enumerate(digits)) % 10 == 0


class Identities(unittest.TestCase):
    def setUp(self):
        self.people = [decoys.person(random.Random(i), "mail.invalid") for i in range(5000)]

    def test_luhn_helper_knows_a_valid_card(self):
        self.assertTrue(luhn_ok("4111111111111111"))

    def test_ssns_can_never_be_issued_as_ssn_or_itin(self):
        for p in self.people:
            area, group, serial = p["ssn"].split("-")
            # 9xx alone is not enough: ITINs of real people live there. Group 00 is never used by either.
            self.assertTrue(area == "666" or (area[0] == "9" and group == "00"), p["ssn"])
            self.assertEqual(len(serial), 4)

    def test_cards_fail_luhn(self):
        for p in self.people:
            self.assertEqual(len(p["card"]), 16)
            self.assertFalse(luhn_ok(p["card"]))

    def test_contact_details_cannot_reach_a_stranger(self):
        for p in self.people:
            self.assertTrue(p["email"].endswith("@mail.invalid"))
            self.assertRegex(p["phone"], r"^\d{3}-555-01\d\d$")
            self.assertRegex(p["zip"], r"^000\d\d$")


class Canaries(unittest.TestCase):
    def test_round_trip_and_forgery(self):
        c = Canary(b"k" * 32)
        cid = c.mint()
        self.assertEqual(c.find(f"Bearer {cid}"), cid)
        self.assertEqual(c.find(f"/x/{cid.upper()}?a=1"), cid)
        self.assertIsNone(c.find("c4" + "0" * 18))
        self.assertIsNone(Canary(b"z" * 32).find(cid))

    def test_env_is_valid_and_carries_the_canary(self):
        cid = Canary(b"k" * 32).mint()
        body = decoys.env_file(cid, Config())
        for line in filter(None, body.splitlines()):
            self.assertRegex(line, r"^(#.*|[A-Z][A-Z0-9_]*=\S+)$")
        self.assertGreaterEqual(body.count(cid), 3)

    def test_dump_is_watermarked(self):
        cid = Canary(b"k" * 32).mint()
        dump = decoys.sql_dump(cid, Config())
        self.assertIn(cid, dump)
        self.assertGreater(dump.count("INSERT INTO"), 100)


class Maze(unittest.TestCase):
    def test_no_dead_ends_and_deterministic(self):
        path = "/m/"
        for _ in range(200):
            page = decoys.maze_page(b"seed", path, "/m/")
            self.assertEqual(page, decoys.maze_page(b"seed", path, "/m/"))
            links = re.findall(r'href="(/m/[^"]+)"', page)
            self.assertTrue(links)
            path = links[-1]

    def test_generation_is_cheap(self):
        n = 500
        start = time.perf_counter()
        for i in range(n):
            page = decoys.maze_page(b"seed", f"/m/{i}", "/m/")
            self.assertLess(len(page), 64_000)
        self.assertLess((time.perf_counter() - start) / n, 0.002)


class Robots(unittest.TestCase):
    def test_every_group_gets_the_rule(self):
        # A crawler with its own group ignores the * group, so each group needs the line.
        out = decoys.robots("User-agent: Googlebot\nUser-agent: Bingbot\nAllow: /\n\nUser-agent: *\nDisallow: /x\n", "/m/")
        self.assertEqual(out.count("Disallow: /m/"), 2)
        self.assertIn("User-agent: Bingbot\nDisallow: /m/\nAllow: /", out)

    def test_adds_a_star_group_when_missing(self):
        self.assertIn("User-agent: *\nDisallow: /m/", decoys.robots("", "/m/"))
        self.assertIn("User-agent: *\nDisallow: /m/", decoys.robots("User-agent: Foo\nDisallow:\n", "/m/"))


class Addresses(unittest.TestCase):
    def test_forwarded_header_only_trusted_from_a_proxy(self):
        trusted = CidrSet(["10.0.0.0/8"])
        self.assertEqual(client_ip("203.0.113.9", "1.2.3.4", trusted), "203.0.113.9")
        self.assertEqual(client_ip("10.0.0.1", "1.2.3.4, 203.0.113.9", trusted), "203.0.113.9")
        self.assertEqual(client_ip("10.0.0.1", "1.2.3.4, 10.0.0.2", trusted), "1.2.3.4")
        self.assertEqual(client_ip("10.0.0.1", "garbage", trusted), "10.0.0.1")

    def test_cidr_set(self):
        s = CidrSet(["10.0.0.0/8", "10.1.0.0/16", "192.0.2.0/24", "2001:db8::/32"])
        for ip in ("10.255.0.1", "192.0.2.7", "2001:db8::1", "::ffff:10.0.0.1"):
            self.assertIn(ip, s)
        for ip in ("11.0.0.1", "2001:db9::1", "junk"):
            self.assertNotIn(ip, s)


class Settings(unittest.TestCase):
    def test_example_config_loads_and_matches_defaults(self):
        root = Path(__file__).parent.parent
        self.assertEqual(load(root / "tarpit.example.toml"), Config())

    def test_typo_is_an_error(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "c.toml")
            p.write_text("bombb = true\n")
            with self.assertRaisesRegex(ValueError, "bombb"):
                load(p)

    def test_bomb_builder(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "bomb.gz")
            decoys.build_bomb(p, 20)
            self.assertLess(p.stat().st_size, 40_000)
            with gzip.open(p) as f:
                self.assertEqual(sum(len(b) for b in iter(lambda: f.read(1 << 20), b"")), 20 * 1024 * 1024)
