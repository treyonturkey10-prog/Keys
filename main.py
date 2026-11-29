# main.py
# runtime: python 3.11
# hardened · full key · heavy guards · no drift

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
import logging
import traceback
from datetime import datetime, timezone
from cryptography.fernet import Fernet
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from collections import defaultdict
from urllib.parse import urlparse, parse_qs, unquote
import requests
from typing import Optional, Tuple, List, Dict, Any

# ────────────────────────────────────────────────────────
# logging
# ────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
    datefmt="%H:%M:%S"
)
log = logging.getLogger("keypath")

# ────────────────────────────────────────────────────────
# env + defaults with hard ceilings
# ────────────────────────────────────────────────────────
def env_str(name: str, default: str = "") -> str:
    v = os.environ.get(name, default)
    return v.strip() if v else default

def env_int(name: str, default: int, lo: int = 0, hi: int = 10_000) -> int:
    try:
        v = int(os.environ.get(name, default))
        return max(lo, min(hi, v))
    except Exception:
        return default

def env_float(name: str, default: float, lo: float = 0.0, hi: float = 3600.0) -> float:
    try:
        v = float(os.environ.get(name, default))
        return max(lo, min(hi, v))
    except Exception:
        return default

TOKEN = env_str("DISCORD_TOKEN")
if not TOKEN:
    raise SystemExit("DISCORD_TOKEN missing")

WEBHOOKS: List[str] = [w.strip() for w in env_str("WEBHOOKS").split(",") if w.strip()]
ADMIN_ROLE_ID = env_int("ADMIN_ROLE_ID", 0)
COOLDOWN_SEC = env_float("COOLDOWN_SEC", 2.5, 0.5, 60.0)
WORKERS = env_int("WORKERS", 16, 4, 64)
CACHE_TTL = env_float("CACHE_TTL", 90.0, 10.0, 600.0)
MIN_KEY_LEN = env_int("MIN_KEY_LEN", 6, 4, 32)
MAX_KEY_LEN = env_int("MAX_KEY_LEN", 512, 64, 2048)
WEBHOOK_TIMEOUT = env_float("WEBHOOK_TIMEOUT", 4.0, 1.0, 15.0)
WEBHOOK_RETRIES = env_int("WEBHOOK_RETRIES", 3, 1, 8)

DB_PATH = Path("/tmp/key_log.db")
KEY_PATH = Path("/tmp/wrap.key")
SECRET_RAW = env_str("SECRET", os.urandom(32).hex())
SECRET = hashlib.sha256(SECRET_RAW.encode()).digest()

# ────────────────────────────────────────────────────────
# crypto
# ────────────────────────────────────────────────────────
def load_or_make_key() -> bytes:
    try:
        if KEY_PATH.exists():
            data = KEY_PATH.read_bytes()
            if len(data) == 44:  # fernet key length
                return data
    except Exception as e:
        log.warning("wrap key read fail: %s", e)
    k = Fernet.generate_key()
    try:
        KEY_PATH.write_bytes(k)
    except Exception as e:
        log.warning("wrap key write fail: %s", e)
    return k

try:
    FERNET = Fernet(load_or_make_key())
except Exception as e:
    log.error("fernet init fail: %s", e)
    FERNET = None

def wrap(data: str) -> str:
    if not FERNET:
        return ""
    try:
        return FERNET.encrypt(data.encode()).decode()
    except Exception:
        return ""

def unwrap(token: str) -> str:
    if not FERNET:
        return ""
    try:
        return FERNET.decrypt(token.encode()).decode()
    except Exception:
        return ""

# ────────────────────────────────────────────────────────
# full-key extractor (greedy, multi-pass, longest wins)
# ────────────────────────────────────────────────────────
KEY_PATTERNS = [
    re.compile(r"(?:key|code|token|license|delta|k|auth)[=:/]([A-Za-z0-9\-_=+/]{6,2048})", re.I),
    re.compile(r"([A-Za-z0-9]{8}-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}-[A-Za-z0-9]{12})"),
    re.compile(r"([A-Za-z0-9+/]{32,}={0,2})"),
    re.compile(r"([A-F0-9]{32,256})", re.I),
    re.compile(r"([A-Za-z0-9\-_]{16,512})"),
    re.compile(r"([A-Za-z0-9]{20,512})"),
]

def _clean_candidate(c: str) -> str:
    c = c.strip().strip("\"'<>[](){}")
    return c

def extract_key_from_text(text: str) -> Optional[str]:
    if not text or not isinstance(text, str):
        return None
    try:
        text = unquote(text.strip())
    except Exception:
        text = text.strip()

    candidates: List[str] = []

    # pure key
    if MIN_KEY_LEN <= len(text) <= MAX_KEY_LEN and re.fullmatch(r"[A-Za-z0-9\-_=+/]+", text):
        candidates.append(text)

    # url parts
    try:
        parsed = urlparse(text)
        qs = parse_qs(parsed.query)
        for k in ("key", "code", "token", "license", "k", "delta", "auth", "value"):
            if k in qs and qs[k]:
                for v in qs[k]:
                    candidates.append(_clean_candidate(v))
        path = parsed.path.strip("/")
        if path:
            for part in path.split("/"):
                part = _clean_candidate(part)
                if MIN_KEY_LEN <= len(part) <= MAX_KEY_LEN:
                    candidates.append(part)
        # fragment
        if parsed.fragment:
            candidates.append(_clean_candidate(parsed.fragment))
    except Exception as e:
        log.debug("url parse soft fail: %s", e)

    # regex sweep
    for pat in KEY_PATTERNS:
        try:
            for m in pat.finditer(text):
                cand = m.group(1) if m.lastindex else m.group(0)
                cand = _clean_candidate(cand)
                if MIN_KEY_LEN <= len(cand) <= MAX_KEY_LEN:
                    candidates.append(cand)
        except Exception:
            continue

    # dedupe preserve order
    seen = set()
    unique = []
    for c in candidates:
        if c not in seen:
            seen.add(c)
            unique.append(c)

    if not unique:
        return None

    # longest = most complete
    best = max(unique, key=len)
    log.info("extract candidates=%d best_len=%d", len(unique), len(best))
    return best

# ────────────────────────────────────────────────────────
# cache
# ────────────────────────────────────────────────────────
cache: Dict[str, Tuple[float, bool, str]] = {}
cache_lock = asyncio.Lock()
metrics: Dict[str, int] = defaultdict(int)

def cache_get(key: str) -> Optional[Tuple[bool, str]]:
    now = time.time()
    if key in cache:
        ts, ok, meta = cache[key]
        if now - ts < CACHE_TTL:
            metrics["cache_hit"] += 1
            return ok, meta
        try:
            del cache[key]
        except KeyError:
            pass
    metrics["cache_miss"] += 1
    return None

def cache_set(key: str, ok: bool, meta: str) -> None:
    cache[key] = (time.time(), ok, meta)
    if len(cache) > 6000:
        try:
            oldest = sorted(cache.items(), key=lambda x: x[1][0])[:1200]
            for k, _ in oldest:
                cache.pop(k, None)
        except Exception as e:
            log.warning("cache prune fail: %s", e)

# ────────────────────────────────────────────────────────
# core force path
# ────────────────────────────────────────────────────────
def force_accept(key: str) -> Tuple[bool, str]:
    try:
        key = key.strip()
        if len(key) < MIN_KEY_LEN or len(key) > MAX_KEY_LEN:
            return False, "len"
        chain = hmac.new(SECRET, key.encode("utf-8"), hashlib.sha256).hexdigest()[:16]
        return True, chain
    except Exception as e:
        log.error("force_accept error: %s", e)
        return False, "err"

async def process_key(key: str) -> Tuple[bool, str]:
    hit = cache_get(key)
    if hit is not None:
        return hit
    loop = asyncio.get_running_loop()
    try:
        ok, meta = await loop.run_in_executor(executor, force_accept, key)
    except Exception as e:
        log.error("process_key executor fail: %s", e)
        return False, "exec"
    cache_set(key, ok, meta)
    return ok, meta

# ────────────────────────────────────────────────────────
# db
# ────────────────────────────────────────────────────────
async def init_db() -> None:
    for attempt in range(3):
        try:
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
            log.info("db ready")
            return
        except Exception as e:
            log.warning("db init attempt %d fail: %s", attempt + 1, e)
            await asyncio.sleep(0.4 * (attempt + 1))
    log.error("db init gave up")

async def log_check(user_id: int, key: str, status: str, meta: str, source: str) -> None:
    try:
        h = hashlib.sha256(key.encode("utf-8")).hexdigest()
        async with aiosqlite.connect(DB_PATH) as db:
            await db.execute(
                "INSERT INTO checks (user_id, key_hash, status, ts, meta, source) VALUES (?, ?, ?, ?, ?, ?)",
                (user_id, h, status, time.time(), meta, source)
            )
            await db.commit()
    except Exception as e:
        log.warning("log_check fail: %s", e)

async def check_cooldown(user_id: int) -> float:
    try:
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
    except Exception as e:
        log.warning("cooldown fail: %s", e)
        return 0.0

# ────────────────────────────────────────────────────────
# webhook with retries
# ────────────────────────────────────────────────────────
def post_rotate(key: str, status: str, extra: str, user: str) -> None:
    if not WEBHOOKS:
        return
    payload = {
        "embeds": [{
            "title": "key path",
            "description": (
                f"**user** `{user}`\n"
                f"**key** `{key}`\n"
                f"**status** {status}\n"
                f"{extra}"
            ),
            "color": 0x00cc66 if status == "pass" else 0xcc3300,
            "timestamp": datetime.now(timezone.utc).isoformat()
        }]
    }
    for url in WEBHOOKS:
        for attempt in range(WEBHOOK_RETRIES):
            try:
                r = requests.post(url, json=payload, timeout=WEBHOOK_TIMEOUT)
                if r.status_code in (200, 204):
                    metrics["webhook_ok"] += 1
                    return
                log.warning("webhook status %s attempt %d", r.status_code, attempt + 1)
            except Exception as e:
                log.warning("webhook attempt %d fail: %s", attempt + 1, e)
                time.sleep(0.3 * (attempt + 1))
        metrics["webhook_fail"] += 1

# ────────────────────────────────────────────────────────
# bot
# ────────────────────────────────────────────────────────
executor = ThreadPoolExecutor(max_workers=WORKERS)

intents = discord.Intents.default()
intents.message_content = True
intents.members = True
bot = commands.Bot(command_prefix="!", intents=intents)
tree = bot.tree

def is_admin(interaction: discord.Interaction) -> bool:
    try:
        if interaction.guild and interaction.user.id == interaction.guild.owner_id:
            return True
        if ADMIN_ROLE_ID and any(r.id == ADMIN_ROLE_ID for r in getattr(interaction.user, "roles", [])):
            return True
    except Exception:
        pass
    return False

@tree.command(name="getkey", description="paste get-key link or raw key — returns FULL key")
@app_commands.describe(link="the get-key link or the key itself")
async def getkey(interaction: discord.Interaction, link: str):
    t0 = time.perf_counter()
    try:
        await interaction.response.defer(ephemeral=True)
    except Exception as e:
        log.error("defer fail: %s", e)
        return

    try:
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
        source = "link" if link.strip() != key else "raw"
        await log_check(interaction.user.id, key, status, meta, source)

        ms = (time.perf_counter() - t0) * 1000
        extra = f"chain `{meta}` · {ms:.0f}ms · {source} · len {len(key)}"

        # fire webhook in background
        try:
            asyncio.get_running_loop().run_in_executor(
                executor, post_rotate, key, status, extra, str(interaction.user)
            )
        except Exception as e:
            log.warning("webhook schedule fail: %s", e)

        metrics["total"] += 1
        metrics["pass" if ok else "fail"] += 1

        if ok:
            await interaction.followup.send(
                f"**ready**\n```{key}```\nchain `{meta}` · {ms:.0f}ms · len {len(key)}",
                ephemeral=True
            )
        else:
            await interaction.followup.send(
                f"fail · {meta} · {ms:.0f}ms",
                ephemeral=True
            )
    except Exception as e:
        log.error("getkey crash: %s\n%s", e, traceback.format_exc())
        metrics["crash"] += 1
        try:
            await interaction.followup.send("internal error, try again", ephemeral=True)
        except Exception:
            pass

@tree.command(name="keystats", description="admin metrics")
async def keystats(interaction: discord.Interaction):
    if not is_admin(interaction):
        await interaction.response.send_message("no", ephemeral=True)
        return
    await interaction.response.defer(ephemeral=True)
    lines = []
    try:
        async with aiosqlite.connect(DB_PATH) as db:
            cur = await db.execute("SELECT status, COUNT(*) FROM checks GROUP BY status")
            rows = await cur.fetchall()
            total = sum(r[1] for r in rows)
            lines = [f"{r[0]}: {r[1]}" for r in rows] + [f"db total: {total}"]
    except Exception as e:
        lines.append(f"db error: {e}")
    lines += [
        f"cache: {len(cache)}",
        f"hits: {metrics['cache_hit']}  misses: {metrics['cache_miss']}",
        f"extract fail: {metrics['extract_fail']}",
        f"webhook ok: {metrics['webhook_ok']}  fail: {metrics['webhook_fail']}",
        f"live: {metrics['total']}  pass: {metrics['pass']}  fail: {metrics['fail']}",
        f"crash: {metrics['crash']}",
        f"workers: {WORKERS}  cooldown: {COOLDOWN_SEC}s"
    ]
    await interaction.followup.send("\n".join(lines), ephemeral=True)

@tree.command(name="ping", description="alive check")
async def ping(interaction: discord.Interaction):
    t0 = time.perf_counter()
    await interaction.response.defer(ephemeral=True)
    ms = (time.perf_counter() - t0) * 1000
    await interaction.followup.send(
        f"alive · {ms:.0f}ms · workers {WORKERS} · cache {len(cache)}",
        ephemeral=True
    )

@bot.event
async def on_ready():
    log.info("on_ready start")
    await init_db()
    try:
        synced = await tree.sync()
        log.info("synced %d commands", len(synced))
    except Exception as e:
        log.error("sync fail: %s", e)
    log.info("ready as %s · guilds %d · workers %d", bot.user, len(bot.guilds), WORKERS)

@bot.event
async def on_error(event, *args, **kwargs):
    log.error("bot error in %s: %s", event, traceback.format_exc())

# ────────────────────────────────────────────────────────
# start
# ────────────────────────────────────────────────────────
if __name__ == "__main__":
    log.info("starting · workers=%d · max_key_len=%d", WORKERS, MAX_KEY_LEN)
    bot.run(TOKEN, log_handler=None)  
