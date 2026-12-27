"""Module H: what happened, kept in SQLite and written in batches off the event loop."""
import asyncio
import sqlite3
import threading
import time

COLUMNS = ("id", "ts", "ip", "kind", "trap", "path", "agent", "detail", "seconds", "bytes", "hung_up", "source_id")
QUEUE_LIMIT = 10_000


def clean(value):
    """Attackers choose these strings: bound them and drop bytes SQLite can't store."""
    return value.encode("utf-8", "replace").decode()[:500] if isinstance(value, str) else value


class Telemetry:
    def __init__(self, path, cfg):
        self.cfg = cfg
        self.queue = []
        self.dropped = 0
        self.lock = threading.Lock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("CREATE TABLE IF NOT EXISTS events (id TEXT, ts REAL, ip TEXT, kind TEXT, trap TEXT, path TEXT, "
                        "agent TEXT, detail TEXT, seconds REAL, bytes INTEGER, hung_up INTEGER, source_id TEXT)")
        self.db.execute("CREATE INDEX IF NOT EXISTS events_id ON events (id)")
        self.db.commit()

    def record(self, **event):
        if len(self.queue) >= QUEUE_LIMIT:
            self.dropped += 1
            return
        event.setdefault("ts", time.time())
        self.queue.append(tuple(clean(event.get(c)) for c in COLUMNS))

    async def flush(self):
        batch, self.queue = self.queue, []
        if batch:
            await asyncio.to_thread(self._write, batch)

    def _write(self, batch):
        with self.lock, self.db:
            self.db.executemany(f"INSERT INTO events VALUES ({','.join('?' * len(COLUMNS))})", batch)
            self.db.execute("DELETE FROM events WHERE rowid <= (SELECT max(rowid) FROM events) - ?", (self.cfg.max_events,))

    def rows(self, sql, args=()):
        with self.lock:
            return [dict(r) for r in self.db.execute(sql, args)]

    async def trap_for(self, cid):
        await self.flush()
        found = await asyncio.to_thread(self.rows, "SELECT * FROM events WHERE id = ? AND kind = 'trap'", (cid,))
        return found[0] if found else None

    def stats(self) -> dict:
        def top(column, where="kind = 'trap'"):
            return self.rows(f"SELECT {column} AS name, count(*) AS n FROM events WHERE {where} GROUP BY 1 ORDER BY n DESC LIMIT 10")
        totals = self.rows("SELECT count(*) AS trapped, count(DISTINCT ip) AS unique_ips, coalesce(sum(hung_up), 0) AS hung_up, "
                           "round(coalesce(sum(seconds), 0), 1) AS seconds_wasted, coalesce(sum(bytes), 0) AS bytes_sent "
                           "FROM events WHERE kind = 'trap'")[0]
        return {**totals,
                "canary_hits": self.rows("SELECT count(*) AS n FROM events WHERE kind = 'canary'")[0]["n"],
                "events_dropped": self.dropped,
                "traps": top("trap"), "paths": top("path"), "repeat_offenders": top("ip"),
                "per_hour": self.rows("SELECT strftime('%Y-%m-%d %H:00', ts, 'unixepoch') AS name, count(*) AS n FROM events "
                                      "WHERE kind = 'trap' GROUP BY 1 ORDER BY 1 DESC LIMIT 24"),
                "recent_canary_hits": self.rows("SELECT * FROM events WHERE kind = 'canary' ORDER BY ts DESC LIMIT 20")}

    def close(self):
        with self.lock:
            self.db.close()
