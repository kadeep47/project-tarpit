"""Everything a bot is given. All of it is invented, and none of it is usable."""
import gzip
import hashlib
import io
import json
import random
import re
import string
import zipfile
from html import escape

FIRST = "Aria Ben Carla Dev Elena Farid Grace Hugo Imani Jonas Kavya Liam Maya Noor Oscar Priya Quinn Rosa Samir Tara Uma Victor Wen Yusuf Zoe".split()
LAST = "Abbott Bose Castillo Dunne Eriksen Fofanah Gupta Haddad Ito Jensen Kaur Lopez Mbeki Novak Okafor Petrov Quigley Rao Silva Tanaka Usman Vance Weber Xu Young".split()
STREETS = "Alder Birch Cedar Dogwood Elm Foxglove Garnet Hazel".split()
TOWNS = "Northvale Eastmere Westbrook Southwick Stonehaven Millbrook".split()
ALNUM = string.ascii_letters + string.digits

SUBJECTS = "the migration,the nightly export,this ledger,the archive index,the billing worker,each tenant record,the audit trail,the fallback queue,the retention policy,the staging copy".split(",")
VERBS = "supersedes,was reconciled with,depends on,still references,is mirrored by,was split from,takes precedence over,is reviewed alongside".split(",")
OBJECTS = "the earlier revision,last quarter's snapshot,the regional replica,the import manifest,the signed-off schedule,the legacy table,the approval log,the access register".split(",")
TAILS = "until the next review,pending confirmation from operations,except where noted below,as described in the linked section,for accounts opened before the change,when the primary is unavailable".split(",")
TOPICS = "accounts archive backup billing customers exports finance internal invoices ledger logs payroll reports staging tenants users".split()


def _luhn_digit(body: str) -> int:
    total = 0
    for i, c in enumerate(reversed(body)):
        d = int(c) * (2 if i % 2 == 0 else 1)
        total += d - 9 if d > 9 else d
    return -total % 10


def person(rng: random.Random, email_domain: str) -> dict:
    """A synthetic identity that is invalid by construction."""
    first, last = rng.choice(FIRST), rng.choice(LAST)
    # Area 666 is never issued. 9xx is not enough on its own, since real ITINs use it; group 00 never exists.
    if rng.random() < 0.5:
        ssn = f"666-{rng.randint(1, 99):02}-{rng.randint(1, 9999):04}"
    else:
        ssn = f"{rng.randint(900, 999)}-00-{rng.randint(1, 9999):04}"
    card = "4" + "".join(rng.choices(string.digits, k=14))
    card += str((_luhn_digit(card) + rng.randint(1, 9)) % 10)
    return {
        "id": rng.randint(10_000, 9_999_999),
        "name": f"{first} {last}",
        "email": f"{first}.{last}{rng.randint(1, 9999)}@{email_domain}".lower(),
        # Random text in bcrypt's shape. It is not the hash of anything.
        "password_hash": "$2b$12$" + "".join(rng.choices(ALNUM + "./", k=53)),
        "phone": f"{rng.randint(201, 989)}-555-01{rng.randint(0, 99):02}",
        "address": f"{rng.randint(1, 9999)} {rng.choice(STREETS)} St, {rng.choice(TOWNS)}",
        "zip": f"000{rng.randint(0, 99):02}",
        "ssn": ssn,
        "card": card,
    }


def env_file(cid: str, cfg) -> str:
    rng = random.Random(cid)
    key_id = cfg.aws_canary_key_id or "AKIA" + "".join(rng.choices(string.ascii_uppercase + "234567", k=16))
    secret = cfg.aws_canary_secret or "".join(rng.choices(ALNUM + "/+", k=40))
    return f"""# production
APP_ENV=production
APP_KEY=base64:{''.join(rng.choices(ALNUM, k=43))}=
APP_URL={cfg.public_url}

DB_HOST=db-primary.internal
DB_PORT=5432
DB_NAME=app_production
DB_USER=app_rw
DB_PASSWORD={''.join(rng.choices(ALNUM, k=24))}

AWS_ACCESS_KEY_ID={key_id}
AWS_SECRET_ACCESS_KEY={secret}
AWS_REGION=us-east-1

ADMIN_USER=admin
ADMIN_PASSWORD=Pr0d-{cid}
INTERNAL_API_KEY=ik_live_{cid}
BACKUP_URL={cfg.public_url}/internal/export/{cid}
"""


def secret_file(path: str, cid: str, cfg) -> str:
    env = env_file(cid, cfg)
    values = dict(line.split("=", 1) for line in env.splitlines() if "=" in line)
    if "/.git" in path:
        return ('[core]\n\trepositoryformatversion = 0\n\tbare = false\n[remote "origin"]\n'
                f"\turl = {cfg.public_url}/internal/git/{cid}/app.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n")
    if "/.aws" in path:
        return (f"[default]\naws_access_key_id = {values['AWS_ACCESS_KEY_ID']}\n"
                f"aws_secret_access_key = {values['AWS_SECRET_ACCESS_KEY']}\n# rotate at {values['BACKUP_URL']}\n")
    if "wp-config" in path:
        return ("<?php\n" + "".join(f"define( '{k}', '{values[k]}' );\n" for k in ("DB_NAME", "DB_USER", "DB_PASSWORD", "DB_HOST"))
                + f"define( 'AUTH_KEY', '{cid}' );\n")
    return env


def sql_dump(cid: str, cfg) -> str:
    """Seeded by the canary id, so every scraper gets different people and a leak can be traced."""
    rng = random.Random(cid)
    out = ["-- PostgreSQL database dump\n",
           "CREATE TABLE users (id int, name text, email text, password_hash text, phone text, address text, zip text, ssn text, card text, reset_url text);\n"]
    for i in range(cfg.dump_rows):
        p = person(rng, cfg.canary_email_domain)
        if i % 10 == 0:  # the informants
            p["email"] = f"{p['name'].split()[0].lower()}.{cid}@{cfg.canary_email_domain}"
            reset = f"'{cfg.public_url}/account/reset/{cid}'"
        else:
            reset = "NULL"
        values = ", ".join(str(v) if isinstance(v, int) else f"'{v}'" for v in p.values())
        out.append(f"INSERT INTO users VALUES ({values}, {reset});\n")
    return "".join(out)


def archive(path: str, dump: str) -> tuple[str, bytes]:
    """The dump, wrapped in whatever the requested extension promises."""
    data = dump.encode()
    if path.endswith(".zip"):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("users.sql", data)
        return "application/zip", buf.getvalue()
    if path.endswith("gz"):
        return "application/gzip", gzip.compress(data)
    return "text/plain", data


def _rng(seed: bytes, path: str) -> random.Random:
    return random.Random(hashlib.sha256(seed + path.encode("utf-8", "replace")).digest())


def maze_links(rng: random.Random, maze: str, n: int) -> list[str]:
    return [f"{maze}{rng.choice(TOPICS)}-{rng.getrandbits(40):010x}" for _ in range(n)]


def maze_page(seed: bytes, path: str, maze: str) -> str:
    """Built from its own path alone, so the site is endless and nothing is stored."""
    rng = _rng(seed, path)
    title = f"{rng.choice(TOPICS)} {rng.choice(TOPICS)}".title()
    links = maze_links(rng, maze, rng.randint(6, 10))
    parts = [f'<!doctype html><html><head><meta charset="utf-8"><meta name="robots" content="noindex,nofollow"><title>{title}</title></head><body><h1>{title}</h1>',
             f'<p><a href="{maze}export/users.sql">users.sql</a> <a href="{maze}api/users?page=1">api</a></p>']
    for link in links:
        text = " ".join(f"{rng.choice(SUBJECTS)} {rng.choice(VERBS)} {rng.choice(OBJECTS)} {rng.choice(TAILS)}.".capitalize()
                        for _ in range(rng.randint(4, 9)))
        parts.append(f'<p>{text} <a href="{link}">{link.rsplit("/", 1)[1]}</a></p>')
    parts.append("</body></html>")
    return "\n".join(parts)


def users_api(seed: bytes, path: str, page: int, cfg) -> str:
    rng = _rng(seed, f"{path}?{page}")
    return json.dumps({"page": page, "users": [person(rng, cfg.canary_email_domain) for _ in range(20)],
                       "next": f"{path}?page={page + 1}"})


def login_page(path: str) -> str:
    return f"""<!doctype html><html><head><meta charset="utf-8"><meta name="robots" content="noindex"><title>Sign in</title></head>
<body><h1>Administration</h1><form method="post" action="{escape(path)}">
<label>Username <input name="username"></label> <label>Password <input name="password" type="password"></label>
<button>Sign in</button></form></body></html>"""


def robots(existing: str, maze: str) -> str:
    """Adds the maze to every group: a crawler that has its own group ignores the * group."""
    out, in_agents, has_star = [], False, False
    for line in existing.splitlines():
        is_agent = bool(re.match(r"\s*user-agent\s*:", line, re.I))
        if in_agents and not is_agent:
            out.append(f"Disallow: {maze}")
        if is_agent and line.split(":", 1)[1].split("#")[0].strip() == "*":
            has_star = True
        in_agents = is_agent
        out.append(line)
    if in_agents:
        out.append(f"Disallow: {maze}")
    if not has_star:
        out += ([""] if out else []) + ["User-agent: *", f"Disallow: {maze}"]
    return "\n".join(out) + "\n"


def build_bomb(path, megabytes: int) -> None:
    """Writes the static file once. Serving it later costs no more than any small download."""
    chunk = bytes(1024 * 1024)
    with gzip.open(path, "wb", compresslevel=9) as f:
        for _ in range(megabytes):
            f.write(chunk)
