"""Module A: decides who is hostile.

Only asking for something that does not exist here, or walking into the maze, makes a client
hostile. How it behaves (speed, headers, network) can make it suspect, never trapped, because
real people share IP addresses and use odd browsers.
"""
import asyncio
import ipaddress
import re
import socket
import time
from bisect import bisect_right
from collections import OrderedDict
from dataclasses import dataclass, field
from urllib.parse import unquote

# No site serves these on purpose. At most one folder deep, so code hosts showing a repo are left alone.
SECRET = re.compile(r"^/(?:[^/]+/)?(?:\.env(?:$|[./_~-].*)|\.git/.*|\.svn/.*|\.aws/.*|\.ssh/.*|\.htpasswd$|wp-config\.php.*)$", re.S | re.I)
# A site may really have these, so the app is asked first.
ADMIN = re.compile(r"^(/(?:admin|administrator|wp-admin|wp-login\.php|phpmyadmin|pma))(?:/.*)?$", re.S | re.I)
ARCHIVE = re.compile(r"^/(?:backup|db|dump|database|db_dump|site|www)[\w-]*\.(?:zip|sql|sql\.gz|tar\.gz|tgz)$", re.I)

# googleusercontent.com is left out on purpose: any Google Cloud customer's server has such a name.
CRAWLERS = {
    "googlebot": (".googlebot.com", ".google.com"),
    "bingbot": (".search.msn.com",),
    "applebot": (".applebot.apple.com",),
    "yandex": (".yandex.ru", ".yandex.net", ".yandex.com"),
}


def parse_ip(text: str):
    ip = ipaddress.ip_address(text.strip())
    return getattr(ip, "ipv4_mapped", None) or ip


class CidrSet:
    """Binary search over merged ranges, so a list of thousands of networks stays cheap."""

    def __init__(self, cidrs):
        self.ranges = {}
        nets = [ipaddress.ip_network(c.strip(), strict=False) for c in cidrs]
        for version in (4, 6):
            merged = sorted(ipaddress.collapse_addresses(n for n in nets if n.version == version))
            self.ranges[version] = ([int(n[0]) for n in merged], [int(n[-1]) for n in merged])

    def __contains__(self, text) -> bool:
        try:
            ip = parse_ip(text)
        except ValueError:
            return False
        starts, ends = self.ranges[ip.version]
        i = bisect_right(starts, int(ip)) - 1
        return i >= 0 and int(ip) <= ends[i]


def client_ip(peer: str, forwarded: str, trusted: CidrSet) -> str:
    """Walks X-Forwarded-For from the right and stops at the first address we don't run ourselves."""
    ip = peer
    for hop in reversed(forwarded.split(",") if forwarded else []):
        if ip not in trusted:
            break
        try:
            ip = str(parse_ip(hop))
        except ValueError:
            break
    return ip


def ip_key(ip: str) -> str:
    """One IPv6 customer owns a whole /64, so count that as one client."""
    try:
        parsed = parse_ip(ip)
    except ValueError:
        return ip
    return str(ipaddress.ip_network((parsed, 64), strict=False)) if parsed.version == 6 else str(parsed)


class Bounded(OrderedDict):
    """A dict that forgets its oldest entries, so a flood of addresses can't fill memory."""

    def __init__(self, limit=50_000):
        super().__init__()
        self.limit = limit

    def __setitem__(self, key, value):
        super().__setitem__(key, value)
        self.move_to_end(key)
        if len(self) > self.limit:
            self.popitem(last=False)


@dataclass
class Verdict:
    name: str = "legit"
    score: int = 0
    reasons: list = field(default_factory=list)
    trap: str = ""


class Gatekeeper:
    def __init__(self, cfg, exists):
        self.cfg = cfg
        self.exists = exists  # async (host, path) -> bool: does the real app serve this?
        self.allow = CidrSet(cfg.allow_cidrs)
        self.datacenters = CidrSet([])
        if cfg.datacenter_cidrs_file:
            with open(cfg.datacenter_cidrs_file) as f:
                self.datacenters = CidrSet(l for l in f if l.strip() and not l.startswith("#"))
        self.windows = Bounded()
        self.crawlers = Bounded(10_000)

    async def classify(self, request, ip: str) -> Verdict:
        path = re.sub(r"/{2,}", "/", unquote(request.path))
        burst = self._burst(ip_key(ip))
        if ip in self.allow:
            return Verdict(reasons=["allowlisted address"])
        if any(path.lower().startswith(p.lower()) for p in self.cfg.real_paths):
            return Verdict(reasons=["real path"])
        verdict = await self._bait(request.host, path) or self._behaviour(request.headers, ip, burst)
        if verdict.name != "legit":
            crawler = await self._crawler(request.headers.get("User-Agent", "").lower(), ip)
            if crawler:
                return Verdict(reasons=[crawler])
        return verdict

    async def _bait(self, host, path) -> Verdict | None:
        if path.lower().startswith(self.cfg.maze_path.lower()):
            return Verdict("hostile", 100, ["entered the maze"], "maze")
        if SECRET.match(path):
            return Verdict("hostile", 100, ["asked for a secret file"], "secret")
        if ARCHIVE.match(path) and not await self.exists(host, path):
            return Verdict("hostile", 100, ["asked for a backup that does not exist"], "archive")
        admin = ADMIN.match(path)
        # Asked in the case it was typed, since the app may care. The root is checked too, so a typo inside a real admin area isn't trapped.
        if admin and not await self.exists(host, admin[1]) and not await self.exists(host, path):
            return Verdict("hostile", 100, ["asked for an admin page that does not exist"], "admin")
        return None

    def _burst(self, key) -> bool:
        now = time.monotonic()
        start, count = self.windows.get(key, (now, 0))
        if now - start > self.cfg.burst_seconds:
            start, count = now, 0
        self.windows[key] = (start, count + 1)
        return count + 1 > self.cfg.burst_requests

    def _behaviour(self, headers, ip, burst) -> Verdict:
        found = []
        browser = "mozilla" in headers.get("User-Agent", "").lower()
        if burst:
            found.append((60, "burst of requests"))
        if not headers.get("User-Agent"):
            found.append((30, "no user agent"))
        if browser and not headers.get("Accept-Language"):
            found.append((30, "claims a browser but sends no Accept-Language"))
        if browser and ip in self.datacenters:
            found.append((30, "claims a browser from a datacenter"))
        if self.cfg.ja4_header and headers.get(self.cfg.ja4_header) in self.cfg.bad_ja4:
            found.append((60, "known bot TLS fingerprint"))
        score = sum(points for points, _ in found)
        return Verdict("suspect" if score >= 50 else "legit", score, [why for _, why in found])

    async def _crawler(self, agent, ip) -> str:
        """Returns why to let a self-declared crawler through, or '' if it is an impostor or not one."""
        suffixes = next((s for name, s in CRAWLERS.items() if name in agent), None)
        if not suffixes:
            return ""
        known = self.crawlers.get((ip, suffixes))
        if known and known[0] > time.monotonic():
            return known[1]
        try:
            async with asyncio.timeout(2):
                name, _ = await asyncio.get_running_loop().getnameinfo((ip, 0), socket.NI_NAMEREQD)
                name = name.rstrip(".").lower()
                real = name.endswith(suffixes) and ip in await self.resolve(name)
            result, ttl = "verified crawler" if real else "", 3600
        except socket.gaierror as e:
            result, ttl = ("", 3600) if e.errno == socket.EAI_NONAME else ("crawler could not be checked", 60)
        except (TimeoutError, OSError):
            result, ttl = "crawler could not be checked", 60
        self.crawlers[(ip, suffixes)] = (time.monotonic() + ttl, result)
        return result

    async def resolve(self, name) -> set:
        infos = await asyncio.get_running_loop().getaddrinfo(name, None, type=socket.SOCK_STREAM)
        return {str(parse_ip(info[4][0])) for info in infos}
