"""Safety test: hold thousands of trapped connections and check the real site stays fast.

    python tests/load.py [connections]      (default 10000; needs `ulimit -n` above twice that)

Starts its own upstream and tarpit on this machine and talks to nothing else.
"""
import asyncio
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).parent.parent
PORT, UPSTREAM, DASH = 18080, 18081, 18082


async def upstream(reader, writer):
    try:
        while await reader.readuntil(b"\r\n\r\n"):
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nREAL")
            await writer.drain()
    except (asyncio.IncompleteReadError, ConnectionError):
        pass
    finally:
        writer.close()


async def fetch(port, path, ip="203.0.113.1", until=b"\r\n\r\n"):
    # Loopback is a trusted proxy here, so X-Forwarded-For stands in for many different clients.
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(f"GET {path} HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: {ip}\r\nConnection: close\r\n\r\n".encode())
    data = await asyncio.wait_for(reader.readuntil(until), 20)
    return data, writer


async def latency(port, n=200):
    times = []
    for _ in range(n):
        start = time.perf_counter()
        _, writer = await fetch(port, "/page", until=b"REAL")
        times.append((time.perf_counter() - start) * 1000)
        writer.close()
    return statistics.median(times), sorted(times)[int(n * 0.95)]


def rss_mb(pid):
    return int(subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)])) / 1024


async def main(n):
    with tempfile.TemporaryDirectory() as tmp:
        config = Path(tmp, "c.toml")
        config.write_text(f'upstream = "http://127.0.0.1:{UPSTREAM}"\nlisten_port = {PORT}\ndashboard_port = {DASH}\n'
                          f'data_dir = "{tmp}"\nmax_traps = {n}\ndrip_min_seconds = 60\ndrip_max_seconds = 90\n')
        server = await asyncio.start_server(upstream, "127.0.0.1", UPSTREAM)
        pit = subprocess.Popen([sys.executable, "-m", "tarpit", "--config", str(config), "run"], cwd=ROOT,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        held = []
        try:
            for _ in range(50):
                await asyncio.sleep(0.1)
                try:
                    await latency(PORT, 1)
                    break
                except OSError:
                    pass
            direct, before, idle = await latency(UPSTREAM), await latency(PORT), rss_mb(pit.pid)
            for start in range(0, n, 100):
                batch = await asyncio.gather(*(fetch(PORT, "/.env", f"10.{i >> 16}.{i >> 8 & 255}.{i & 255}")
                                               for i in range(start, min(n, start + 100))))
                held += [w for data, w in batch if data.startswith(b"HTTP/1.1 200")]
            during, loaded = await latency(PORT), rss_mb(pit.pid)
            over, writer = await fetch(PORT, "/.env", "192.0.2.1")
            writer.close()
            print(f"held connections      {len(held)}")
            print(f"memory                {idle:.0f} MB idle, {loaded:.0f} MB loaded ({(loaded - idle) * 1024 / max(1, len(held)):.1f} KB each)")
            print(f"legit median / p95    direct {direct[0]:.2f} / {direct[1]:.2f} ms, idle {before[0]:.2f} / {before[1]:.2f} ms, "
                  f"loaded {during[0]:.2f} / {during[1]:.2f} ms")
            print(f"over the cap          {over.split(b'\r\n')[0].decode()}")
            ok = (len(held) == n and b" 404 " in over.split(b"\r\n")[0] and before[0] - direct[0] < 5
                  and during[0] - direct[0] < 5 and loaded - idle < 0.05 * n)
            print("PASS" if ok else "FAIL")
            return ok
        finally:
            for w in held:
                w.close()
            pit.terminate()
            pit.wait(30)
            server.close()


if __name__ == "__main__":
    sys.exit(0 if asyncio.run(main(int(sys.argv[1]) if len(sys.argv) > 1 else 10_000)) else 1)
