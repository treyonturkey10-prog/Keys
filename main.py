# main.py
# runtime: python 3.11
# bot input + webhook out · fast + complex

import discord
from discord import app_commands
from discord.ext import commands
import hashlib
import hmac
import time
import os
import re
import aiosqlite
import asyncio
from datetime import datetime, timezone
from cryptography.fernet import Fernet
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from collections import defaultdict
from urllib.parse import urlparse, parse_qs, unquote
import requests

# ── env ─────────────────────────────────────────────────
TOKEN = os.environ["DISCORD_TOKEN"]
WEBHOOKS = [w.strip() for w in os.environ.get("WEBHOOKS", "").split(",") if w.strip()]
ADMIN_ROLE_ID = int(os.environ.get("ADMIN_ROLE_ID", "0"))
COOLDOWN_SEC = float(os.environ.get("COOLDOWN_SEC", "2.5"))
WORKERS = int(os.environ.get("WORKERS", "16"))
CACHE_TTL = 90.0
MIN_KEY_LEN = 6
MAX_KEY_LEN = 256

DB_PATH = Path("/tmp/key_log.db")
KEY_PATH = Path("/tmp/wrap.key")
SECRET = hashlib.sha256(os.environ.get("SECRET", os.urandom(32).hex()).encode()).digest()

executor = ThreadPoolExecutor(max_workers=WORKERS)
cache: dict[str, tuple[float, bool, str]] = {}
metrics = defaultdict(int)

# ── crypto ──────────────────────────────────────────────
def load_or_make_key() -> bytes:
    if KEY_PATH.exists():
        return KEY_PATH.read_bytes()
    k = Fernet.generate_key()
    KEY_PATH.write_bytes(k)
    return k

FERNET = Fernet(load_or_make_key())

def wrap(data: str) -> str:
    return FERNET.encrypt(data.encode()).decode()

# ── link → key extractor ────────────────────────────────
KEY_PATTERNS = [
    re.compile(r"(?:key|code|token|license|delta)[=:/]([A-Za-z0-9\-_=+/]{6,256})", re.I),
    re.compile(r"/([A-Za-z0-9]{8}-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}-[A-Za-z0-9]{12})"),
    re.compile(r"([A-Za-z0-9+/]{32,}={0,2})"),
    re.compile(r"([A-F0-9]{32,64})", re.I),
    re.compile(r"([A-Za-z0-9\-_]{16,128})"),
]

def extract_key_from_text(text: str) -> str | None:
    text = unquote(text.strip())
    if 6 <= len(text) <= 256 and re.fullmatch(r"[A-Za-z0-9\-_=+/]+", text):
        return text
    try:
        parsed = urlparse(text)
        qs = parse_qs(parsed.query)
        for k in ("key", "code", "token", "license", "k", "delta"):
            if k in qs and qs[k]:
                return qs[k][0].strip()
        path = parsed.path.strip("/")
        if path:
            for part in reversed(path.split("/")):
                if 6 <= len(part) <= 256:
                    return part
    except Exception:
        pass
    for pat in KEY_PATTERNS:
        m = pat.search(text)
        if m:
            cand = m.group(1) if m.lastindex else m.group(0)
            if MIN_KEY_LEN <= len(cand) <= MAX_KEY_LEN:
                return cand
    return None

# ── cache + core ────────────────────────────────────────
def cache_get(key: str):
    now = time.time()
    if key in cache:
        ts, ok, meta = cache[key]
        if now - ts < CACHE_TTL:
            metrics["cache_hit"] += 1
            return ok, meta
        del cache[key]
    metrics["cache_miss"] += 1
    return None

def cache_set(key: str, ok: bool, meta: str):
    cache[key] = (time.time(), ok, meta)
    if len(cache) > 5000:
        oldest = sorted(cache.items(), key=lambda x: x[1][0])[:1000]
        for k, _ in oldest:
            cache.pop(k, None)

def force_accept(key: str) -> tuple[bool, str]:
    key = key.strip()
    if len(key) < MIN_KEY_LEN or len(key) > MAX_KEY_LEN:
        return False, "len"
    chain = hmac.new(SECRET, key.encode(), hashlib.sha256).hexdigest()[:16]
    return True, chain

async def process_key(key: str) -> tuple[bool, str]:
    hit = cache_get(key)
    if hit is not None:
        return hit
    loop = asyncio.get_running_loop()
    ok, meta = await loop.run_in_executor(executor, force_accept, key)
    cache_set(key, ok, meta)
    return ok, meta

# ── db ──────────────────────────────────────────────────
async def init_db():
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute("""
            CREATE TABLE IF NOT EXISTS checks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                key_hash TEXT,
                status TEXT,
                ts REAL,
                meta TEXT,
                source TEXT
            )
        """)
        await db.execute("""
            CREATE TABLE IF NOT EXISTS cooldowns (
                user_id INTEGER PRIMARY KEY,
                last_ts REAL
            )
        """)
        await db.commit()

async def log_check(user_id: int, key: str, status: str, meta: str, source: str):
    h = hashlib.sha256(key.encode()).hexdigest()
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute(
            "INSERT INTO checks (user_id, key_hash, status, ts, meta, source) VALUES (?, ?, ?, ?, ?, ?)",
            (user_id, h, status, time.time(), meta, source)
        )
        await db.commit()

async def check_cooldown(user_id: int) -> float:
    async with aiosqlite.connect(DB_PATH) as db:
        cur = await db.execute("SELECT last_ts FROM cooldowns WHERE user_id = ?", (user_id,))
        row = await cur.fetchone()
        now = time.time()
        if row and (now - row[0]) < COOLDOWN_SEC:
            return COOLDOWN_SEC - (now - row[0])
        await db.execute(
            "INSERT OR REPLACE INTO cooldowns (user_id, last_ts) VALUES (?, ?)",
            (user_id, now)
        )
        await db.commit()
        return 0.0

# ── webhook ─────────────────────────────────────────────
def post_rotate(key: str, status: str, extra: str, user: str):
    if not WEBHOOKS:
        return
    payload = {
        "embeds": [{
            "title": "key path",
            "description": (
                f"**user** `{user}`\n"
                f"**key** `{key[:12]}…`\n"
                f"**status** {status}\n"
                f"{extra}"
            ),
            "color": 0x00cc66 if status == "pass" else 0xcc3300,
            "timestamp": datetime.now(timezone.utc).isoformat()
        }]
    }
    for url in WEBHOOKS:
        try:
            requests.post(url, json=payload, timeout=4)
            return
        except Exception:
            continue

# ── bot ─────────────────────────────────────────────────
intents = discord.Intents.default()
intents.message_content = True
intents.members = True
bot = commands.Bot(command_prefix="!", intents=intents)
tree = bot.tree

def is_admin(interaction: discord.Interaction) -> bool:
    if interaction.guild and interaction.user.id == interaction.guild.owner_id:
        return True
    if ADMIN_ROLE_ID and any(r.id == ADMIN_ROLE_ID for r in getattr(interaction.user, "roles", [])):
        return True
    return False

@tree.command(name="getkey", description="paste get-key link or raw key — auto extract + force")
@app_commands.describe(link="the get-key link or the key itself")
async def getkey(interaction: discord.Interaction, link: str):
    await interaction.response.defer(ephemeral=True)
    t0 = time.perf_counter()

    wait = await check_cooldown(interaction.user.id)
    if wait > 0:
        await interaction.followup.send(f"cooldown {wait:.1f}s", ephemeral=True)
        return

    key = extract_key_from_text(link)
    if not key:
        metrics["extract_fail"] += 1
        await interaction.followup.send("no key found in that link", ephemeral=True)
        return

    ok, meta = await process_key(key)
    status = "pass" if ok else "fail"
    source = "link" if link != key else "raw"
    await log_check(interaction.user.id, key, status, meta, source)

    ms = (time.perf_counter() - t0) * 1000
    wrapped = wrap(key) if ok else ""
    extra = f"chain `{meta}` · {ms:.0f}ms · {source}"
    if wrapped:
        extra += f" · wrap `{wrapped[:18]}…`"

    asyncio.get_running_loop().run_in_executor(
        executor, post_rotate, key, status, extra, str(interaction.user)
    )

    metrics["total"] += 1
    metrics["pass" if ok else "fail"] += 1

    if ok:
        await interaction.followup.send(
            f"**ready**\n`{key}`\nchain `{meta}` · {ms:.0f}ms",
            ephemeral=True
        )
    else:
        await interaction.followup.send(f"fail · len gate · {ms:.0f}ms", ephemeral=True)

@tree.command(name="keystats", description="admin metrics")
async def keystats(interaction: discord.Interaction):
    if not is_admin(interaction):
        await interaction.response.send_message("no", ephemeral=True)
        return
    await interaction.response.defer(ephemeral=True)
    async with aiosqlite.connect(DB_PATH) as db:
        cur = await db.execute("SELECT status, COUNT(*) FROM checks GROUP BY status")
        rows = await cur.fetchall()
        total = sum(r[1] for r in rows)
        lines = [f"{r[0]}: {r[1]}" for r in rows] + [f"db total: {total}"]
    lines += [
        f"cache: {len(cache)}",
        f"hits: {metrics['cache_hit']}  misses: {metrics['cache_miss']}",
        f"extract fail: {metrics['extract_fail']}",
        f"live: {metrics['total']}  pass: {metrics['pass']}  fail: {metrics['fail']}"
    ]
    await interaction.followup.send("\n".join(lines), ephemeral=True)

@bot.event
async def on_ready():
    await init_db()
    await tree.sync()
    print(f"ready as {bot.user} · workers {WORKERS}")

bot.run(TOKEN)
