#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Adguard-Adblock-only Builder
- Pure Domains Only (Zero Regex, Zero Headers)
- Literal De-duplication
- Low memory: SQLite on disk instead of 1.3M domains in RAM.
- Platforms kept open: المواقع الكبيرة اللي في PLATFORMS مبتتحظرش أبداً،
  فالصفحة نفسها تفتح، وإعلاناتها (ads.facebook.com مثلاً) تفضل محظورة.
- Safe De-dup: أي دومين محظور وأبوه محظور كمان بيتشال، لأن الأب بيغطيه.
- Public Suffix aware: co.uk / com.au / gov.uk ... مش بتتحسب "أب" يتشال.
- Exception (@@) wins, exactly like AdGuard does.
"""

import os
import re
import io
import gzip
import time
import zipfile
import tarfile
import ipaddress
import sqlite3
import tempfile
import shutil
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

LIST_FILE   = "list2.txt"
OUT_DIR     = "Adguard-Adblock-only"
MAX_BYTES   = 90 * 1024 * 1024
TIMEOUT     = 300
MAX_RETRIES = 3
CHUNK_SIZE  = 1024 * 1024

# ═══════════════════════════════════════════════════════════════
# 🛡️ المواقع اللي لازم تفضل مفتوحة — عدّل هنا وبس.
# ضيف الدومين الأساسي للموقع، مش السبدومين.
# ═══════════════════════════════════════════════════════════════
PLATFORMS = {
    "facebook.com", "instagram.com", "messenger.com", "whatsapp.com",
    "tiktok.com", "youtube.com", "twitter.com", "x.com", "snapchat.com",
    "telegram.org", "linkedin.com", "reddit.com", "pinterest.com",
    "discord.com", "twitch.tv", "google.com", "apple.com", "microsoft.com",
}

# طريقة حماية المواقع دي:
#   "drop"   = نشيل دومين الموقع من قائمة الحظر بس. الصفحة تفتح،
#              وإعلاناته (ads.facebook.com) تفضل محظورة.
#   "except" = نشيله ونضيف @@||facebook.com^ كمان، وكمان نشيل كل السبدومينات
#              اللي تحته. الموقع يفضل مفتوح حتى لو ليستة تانية حظرته،
#              بس ساعتها إعلاناته اللي تحته بتتفتح كمان.
PLATFORM_MODE = "drop"

# لو حبيت الحظر يكسب على الاستثناء في التطابق الحرفي، خليها False
EXCEPTION_WINS = True

DOMAIN_RE = re.compile(
    r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
    r"(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$",
    re.I,
)

SKIP_HOSTS = {
    "localhost", "localhost.localdomain", "localdomain", "broadcasthost",
    "local", "ip6-localhost", "ip6-loopback", "ip6-localnet",
    "ip6-mcastprefix", "ip6-allnodes", "ip6-allrouters", "ip6-allhosts",
    "0.0.0.0", "127.0.0.1", "::1", "255.255.255.255",
}

# ═══════════════════════════════════════════════════════════════
# Public suffixes: مستويات النطاق العامة اللي مينفعش تتشال كـ"أب"
# (co.uk, com.au, gov.eg ...). لو ناقص حاجة زودها هنا.
# ═══════════════════════════════════════════════════════════════
CC_SLD = {
    "co", "com", "net", "org", "gov", "edu", "ac", "mil", "sch", "ne", "or",
    "go", "gob", "gouv", "govt", "nic", "nom", "web", "info", "biz", "ltd",
    "plc", "me", "in", "id", "gen", "firm", "store", "arts", "rec", "res",
    "tm", "asso", "presse", "med", "k12", "int", "gv", "muni", "nhs", "police",
    "mod", "parliament", "judiciary", "dr", "lg", "cc", "lib", "npo",
}

EXTRA_SUFFIXES = {
    "nhs.uk", "police.uk", "mod.uk", "ltd.uk", "plc.uk", "me.uk", "net.uk",
    "org.uk", "sch.uk", "judiciary.uk", "parliament.uk", "pvt.k12.ma.us",
    "state.ma.us", "gen.ma.us", "k12.ak.us", "k12.ca.us",
}

def is_public_suffix(d: str) -> bool:
    if not d: return True
    labels = d.split(".")
    n = len(labels)
    if n == 1: return True
    if d in EXTRA_SUFFIXES: return True
    if n == 2:
        sld, tld = labels[0], labels[1]
        if (len(tld) == 2 and tld.isalpha()) or tld.startswith("xn--"):
            if sld in CC_SLD: return True
    return False

def parent_domains(d: str):
    """الآباء الحقيقيين للدومين، من الأقرب للأبعد، وبيقف عند مستوى النطاق العام."""
    parts = d.split(".")
    out = []
    for i in range(1, len(parts)):
        parent = ".".join(parts[i:])
        if is_public_suffix(parent): break
        out.append(parent)
    return out

def valid_domain(d: str) -> bool:
    if not d or len(d) > 253: return False
    if not DOMAIN_RE.match(d): return False
    tld = d.rsplit(".", 1)[-1]
    if len(tld) < 2: return False
    if not (tld.isalpha() or tld.startswith("xn--")): return False
    return True

def is_ip_literal(s: str) -> bool:
    t = s.strip().strip("[]")
    if not t: return False
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", t): return True
    if ":" in t:
        try:
            ipaddress.ip_address(t)
            return True
        except ValueError:
            return False
    return False

COSMETIC_MARKERS = ("##", "#@#", "#?#", "#$#", "#%#", "#@?#", "#@$#")

def is_cosmetic(s: str) -> bool:
    for marker in COSMETIC_MARKERS:
        if marker in s: return True
    return False

def is_complex_or_regex(s: str) -> bool:
    if not s: return True
    if s.startswith("/") or s.endswith("/"): return True
    core = s
    if core.startswith("@@"): core = core[2:]
    if core.startswith("||"): core = core[2:]
    elif core.startswith("|"): core = core[1:]
    # شيل السكيم قبل فحص الشرطة، عشان سطر زي http://example.com يتقري دومين
    core = re.sub(r"^[a-z][a-z0-9+.\-]*://", "", core, flags=re.I)
    core = re.sub(r'\$.*$', '', core)
    core = core.rstrip("^|")
    if "/" in core: return True
    for char in ["*", "\\", "[", "]", "(", ")", "{", "}", "?", "+", "|", "^", "$"]:
        if char in core: return True
    return False

def clean_url(raw: str) -> str:
    u = raw.strip().strip('"\'').strip()
    u = re.sub(r"[:;,\.\s]+$", "", u)
    return u

def read_urls(path):
    urls, seen = [], set()
    if not os.path.isfile(path): return urls
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"): continue
            u = clean_url(line)
            if not u.lower().startswith(("http://", "https://")): continue
            if u not in seen:
                seen.add(u)
                urls.append(u)
    return urls

def build_session():
    s = requests.Session()
    retry = Retry(total=MAX_RETRIES, backoff_factor=1.5, status_forcelist=(429, 500, 502, 503, 504), allowed_methods=frozenset(["GET", "HEAD"]))
    adapter = HTTPAdapter(max_retries=retry, pool_connections=20, pool_maxsize=20)
    s.mount("http://", adapter)
    s.mount("https://", adapter)
    s.headers.update({
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
        "Accept": "*/*", "Accept-Encoding": "gzip, deflate",
    })
    return s

def decode_bytes(data):
    for enc in ("utf-8", "utf-8-sig", "latin-1"):
        try: return data.decode(enc)
        except Exception: continue
    return data.decode("utf-8", errors="ignore")

def try_decompress(data, url, content_type):
    ct = (content_type or "").lower()
    low_url = url.lower()
    if low_url.endswith(".gz") or "gzip" in ct or data[:2] == b"\x1f\x8b":
        try: return gzip.decompress(data)
        except Exception:
            try: return gzip.decompress(data[data.find(b"\x1f\x8b"):])
            except Exception: pass
    if low_url.endswith((".tgz", ".tar.gz")):
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
                chunks = [tar.extractfile(m).read() for m in tar.getmembers() if m.isfile() and tar.extractfile(m)]
                if chunks: return b"\n".join(chunks)
        except Exception: pass
    if low_url.endswith(".zip") or "zip" in ct or data[:2] == b"PK":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                chunks = [z.read(name) for name in z.namelist() if not name.endswith("/")]
                if chunks: return b"\n".join(chunks)
        except Exception: pass
    return data

def fetch_full(session, url):
    r = None
    for verify in (True, False):
        try:
            r = session.get(url, timeout=TIMEOUT, allow_redirects=True, verify=verify, stream=True)
            r.raise_for_status()
            break
        except requests.exceptions.SSLError: continue
        except Exception: return None, 0, False
    if not r: return None, 0, False
    chunks = []
    try:
        for chunk in r.iter_content(chunk_size=CHUNK_SIZE):
            if chunk: chunks.append(chunk)
    except Exception: pass
    body = b"".join(chunks)
    if not body: return None, 0, False
    body = try_decompress(body, url, r.headers.get("Content-Type", ""))
    text = decode_bytes(body)
    head = text[:400].lstrip().lower()
    if head.startswith("<!doctype html") or head.startswith("<html"):
        if "||" not in text and "0.0.0.0" not in text: return None, 0, False
    return text, len(body), True

ADBLOCK_DOM_RE = re.compile(r"^([a-z0-9][a-z0-9.\-]*[a-z0-9])", re.I)

def clean_domain(d: str) -> str:
    if not d: return ""
    d = re.split(r"[/:?#&|]", d)[0]
    return d.strip(".").lower()

def extract_domain(s):
    if not s or len(s) > 1024: return None, None
    if s.startswith("!") or s.startswith("#") or (s.startswith("[") and s.endswith("]")): return None, None
    if is_cosmetic(s): return None, None
    if is_ip_literal(s): return None, None
    if is_complex_or_regex(s): return None, None

    allowed_flag = False
    if s.startswith("@@"):
        allowed_flag = True
        s = s[2:]

    domain = None
    if s.startswith("||"):
        m = ADBLOCK_DOM_RE.match(s[2:])
        if m: domain = m.group(1)
    elif s.startswith("|"):
        rest = re.sub(r"^https?://", "", s[1:], flags=re.I)
        m = ADBLOCK_DOM_RE.match(rest)
        if m: domain = m.group(1)
    else:
        tmp = re.sub(r"^https?://", "", s, flags=re.I)
        tmp = re.split(r"[/:?#&\s]", tmp)[0].strip(".")
        if DOMAIN_RE.match(tmp): domain = tmp

    if not domain: return None, None
    domain = clean_domain(domain)
    if not valid_domain(domain): return None, None
    return domain, allowed_flag

def write_output(con, out_dir, max_bytes, n_blocked, n_allowed):
    """نفس الهيدر ونفس التقسيم، بس القراءة من الداتابيز سطر سطر."""
    os.makedirs(out_dir, exist_ok=True)
    for f in os.listdir(out_dir):
        if f.endswith(".txt"):
            try: os.remove(os.path.join(out_dir, f))
            except OSError: pass

    total = n_blocked + n_allowed
    header = (
        "[Adblock Plus 2.0]\n"
        "! Title: Adguard Adblock only\n"
        "! Description: Pure Domains (Platforms kept open + Safe De-dup)\n"
        f"! Blocked domains: {n_blocked}\n"
        f"! Allowed domains: {n_allowed}\n"
        f"! Total domains:   {total}\n"
        "! Generated: " + time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()) + "\n!\n"
    )
    header_bytes = len(header.encode("utf-8"))

    files, idx, cur_lines, cur_size = [], 1, [], header_bytes

    def flush():
        nonlocal idx, cur_lines, cur_size
        if not cur_lines: return
        name = "blacklist.txt" if idx == 1 else f"blacklist_{idx}.txt"
        path = os.path.join(out_dir, name)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(header)
            fh.writelines(cur_lines)
        files.append(path)
        idx += 1
        cur_lines, cur_size = [], header_bytes

    def add_line(line):
        nonlocal cur_lines, cur_size
        b = len(line.encode("utf-8"))
        if cur_size + b > max_bytes and cur_lines: flush()
        cur_lines.append(line)
        cur_size += b

    for (d,) in con.execute("SELECT domain FROM d WHERE kind=0 ORDER BY domain"):
        add_line(f"||{d}^\n")
    for (d,) in con.execute("SELECT domain FROM d WHERE kind=1 ORDER BY domain"):
        add_line(f"@@||{d}^\n")

    flush()
    return files

def main():
    print("=" * 60)
    print("  Adguard-Adblock-only  |  Platforms kept open (low memory)")
    print("=" * 60)

    global PLATFORM_MODE
    if PLATFORM_MODE not in ("drop", "except"):
        print(f"  \u26a0\ufe0f PLATFORM_MODE \u063a\u064a\u0631 \u0645\u0639\u0631\u0648\u0641 ({PLATFORM_MODE!r}) \u2014 \u0647\u0633\u062a\u062e\u062f\u0645 drop")
        PLATFORM_MODE = "drop"

    platforms = set()
    for p in PLATFORMS:
        p = str(p).strip().lower().strip(".")
        if valid_domain(p):
            platforms.add(p)
        else:
            print(f"  \u26a0\ufe0f \u062a\u062c\u0627\u0647\u0644\u062a \u062f\u0648\u0645\u064a\u0646 \u0645\u0634 \u0635\u0627\u0644\u062d \u0641\u064a PLATFORMS: {p!r}")

    dbdir = tempfile.mkdtemp(prefix="adguard-build-")
    con = sqlite3.connect(os.path.join(dbdir, "domains.db"))
    con.execute("PRAGMA journal_mode=OFF")
    con.execute("PRAGMA synchronous=OFF")
    con.execute("PRAGMA cache_size=-16000")
    con.execute("PRAGMA temp_store=FILE")
    con.execute("PRAGMA mmap_size=0")
    con.execute("CREATE TABLE d(domain TEXT, kind INTEGER, PRIMARY KEY(domain, kind)) WITHOUT ROWID")
    con.execute("CREATE TABLE anc(domain TEXT, anc TEXT, PRIMARY KEY(domain, anc)) WITHOUT ROWID")

    session = build_session()
    urls = read_urls(LIST_FILE)
    print(f"\n[+] \u0639\u062f\u062f \u0627\u0644\u0631\u0648\u0627\u0628\u0637 \u0641\u064a list2.txt: {len(urls)}\n")

    batch = []

    def put(domain, kind):
        batch.append((domain, kind))
        if len(batch) >= 20000:
            con.executemany("INSERT OR IGNORE INTO d(domain, kind) VALUES(?,?)", batch)
            batch.clear()

    for i, url in enumerate(urls, 1):
        print(f"[{i}/{len(urls)}] {url}")
        text, _, _ = fetch_full(session, url)
        if not text: continue

        for line in text.splitlines():
            s = line.strip()
            if not s or len(s) > 1024: continue
            if s.startswith("!") or s.startswith("#"): continue
            if s.startswith("[") and s.endswith("]"): continue
            if is_cosmetic(s): continue

            for part in re.split(r'\s+', s):
                if not part: continue
                domain, allowed_flag = extract_domain(part)
                if not domain: continue
                put(domain, 1 if allowed_flag else 0)
    if batch:
        con.executemany("INSERT OR IGNORE INTO d(domain, kind) VALUES(?,?)", batch)
        batch.clear()
    con.commit()

    # \u0627\u0644\u0622\u0628\u0627\u0621: \u0633\u0637\u0631 \u0644\u0643\u0644 \u062f\u0648\u0645\u064a\u0646 \u0645\u0639 \u0643\u0644 \u0623\u0628 \u062d\u0642\u064a\u0642\u064a (\u0645\u0646\u063a\u064a\u0631 \u0645\u0633\u062a\u0648\u064a\u0627\u062a \u0627\u0644\u0646\u0637\u0627\u0642 \u0627\u0644\u0639\u0627\u0645\u0629)
    rows = []
    for (domain,) in con.execute("SELECT DISTINCT domain FROM d"):
        for p in parent_domains(domain):
            rows.append((domain, p))
        if len(rows) >= 20000:
            con.executemany("INSERT OR IGNORE INTO anc(domain, anc) VALUES(?,?)", rows)
            rows.clear()
    if rows:
        con.executemany("INSERT OR IGNORE INTO anc(domain, anc) VALUES(?,?)", rows)
        rows.clear()
    con.commit()
    con.execute("CREATE INDEX i_anc ON anc(anc)")
    con.commit()

    stats = {"platform_hits": 0, "covered_by_allow": 0, "redundant_blocked": 0, "redundant_allowed": 0}

    # 1. \u0627\u0644\u0645\u0648\u0627\u0642\u0639 \u0627\u0644\u0643\u0628\u064a\u0631\u0629: \u0628\u062a\u062a\u0634\u0627\u0644 \u0645\u0646 \u0627\u0644\u062d\u0638\u0631 \u0628\u0633
    con.execute("CREATE TEMP TABLE plat(domain TEXT PRIMARY KEY)")
    keep_open = set(platforms) | {"www." + p for p in platforms}
    con.executemany("INSERT OR IGNORE INTO plat(domain) VALUES(?)", [(p,) for p in keep_open])
    stats["platform_hits"] = con.execute("SELECT COUNT(*) FROM d WHERE kind=0 AND domain IN (SELECT domain FROM plat)").fetchone()[0]
    con.execute("DELETE FROM d WHERE kind=0 AND domain IN (SELECT domain FROM plat)")

    if PLATFORM_MODE == "except":
        n = con.execute("SELECT COUNT(*) FROM d WHERE kind=0 AND domain IN (SELECT anc FROM anc JOIN plat ON anc.anc=plat.domain)").fetchone()[0]
        stats["platform_hits"] += n
        con.execute("DELETE FROM d WHERE kind=0 AND domain IN (SELECT anc FROM anc JOIN plat ON anc.anc=plat.domain)")
        con.executemany("INSERT OR IGNORE INTO d(domain, kind) VALUES(?,1)", [(p,) for p in platforms])

    # 2. \u0645\u062d\u0638\u0648\u0631 \u0628\u064a\u063a\u0637\u064a\u0647 \u0627\u0633\u062a\u062b\u0646\u0627\u0621
    con.execute("CREATE TEMP TABLE cov(domain TEXT PRIMARY KEY)")
    if EXCEPTION_WINS:
        con.execute("INSERT OR IGNORE INTO cov SELECT domain FROM d WHERE kind=0 AND domain IN (SELECT domain FROM d WHERE kind=1)")
    con.execute("INSERT OR IGNORE INTO cov SELECT d.domain FROM d JOIN anc ON anc.domain=d.domain JOIN d a ON a.domain=anc.anc AND a.kind=1 WHERE d.kind=0")
    stats["covered_by_allow"] = con.execute("SELECT COUNT(*) FROM cov").fetchone()[0]
    con.execute("DELETE FROM d WHERE kind=0 AND domain IN (SELECT domain FROM cov)")
    if not EXCEPTION_WINS:
        con.execute("DELETE FROM d WHERE kind=1 AND domain IN (SELECT domain FROM d WHERE kind=0)")

    # 3. \u0627\u0644\u062a\u0648\u0641\u064a\u0631 \u0627\u0644\u0622\u0645\u0646: \u0627\u0628\u0646 \u0645\u062d\u0638\u0648\u0631 \u0648\u0623\u0628\u0648\u0647 \u0645\u062d\u0638\u0648\u0631
    con.execute("CREATE TEMP TABLE red(domain TEXT PRIMARY KEY)")
    con.execute("INSERT OR IGNORE INTO red SELECT d.domain FROM d JOIN anc ON anc.domain=d.domain JOIN d p ON p.domain=anc.anc AND p.kind=0 WHERE d.kind=0")
    stats["redundant_blocked"] = con.execute("SELECT COUNT(*) FROM red").fetchone()[0]
    con.execute("DELETE FROM d WHERE kind=0 AND domain IN (SELECT domain FROM red)")

    # 4. \u0646\u0641\u0633 \u0627\u0644\u062d\u0643\u0627\u064a\u0629 \u0644\u0644\u0633\u0645\u0627\u062d
    con.execute("CREATE TEMP TABLE reda(domain TEXT PRIMARY KEY)")
    con.execute("INSERT OR IGNORE INTO reda SELECT d.domain FROM d JOIN anc ON anc.domain=d.domain JOIN d p ON p.domain=anc.anc AND p.kind=1 WHERE d.kind=1")
    stats["redundant_allowed"] = con.execute("SELECT COUNT(*) FROM reda").fetchone()[0]
    con.execute("DELETE FROM d WHERE kind=1 AND domain IN (SELECT domain FROM reda)")
    con.commit()

    n_blocked = con.execute("SELECT COUNT(*) FROM d WHERE kind=0").fetchone()[0]
    n_allowed = con.execute("SELECT COUNT(*) FROM d WHERE kind=1").fetchone()[0]

    print("\n" + "=" * 60)
    print(f"  \U0001f6ab \u0627\u0644\u062f\u0648\u0645\u064a\u0646\u0627\u062a \u0627\u0644\u0645\u062d\u0638\u0648\u0631\u0629: {n_blocked:,}")
    print(f"  \u2705 \u0627\u0644\u062f\u0648\u0645\u064a\u0646\u0627\u062a \u0627\u0644\u0645\u0633\u0645\u0648\u062d\u0629: {n_allowed:,}")
    print(f"  \U0001f6e1\ufe0f \u0645\u0648\u0627\u0642\u0639 \u0627\u062a\u0641\u062a\u062d\u062a (PLATFORMS): {stats['platform_hits']:,}")
    print(f"  \U0001f9f9 \u0645\u062d\u0638\u0648\u0631\u064a\u0646 \u0627\u062a\u0634\u0627\u0644\u0648\u0627 \u0644\u0623\u0646 \u0627\u0633\u062a\u062b\u0646\u0627\u0621 \u0628\u064a\u063a\u0637\u064a\u0647\u0645: {stats['covered_by_allow']:,}")
    print(f"  \U0001f9f9 \u0623\u0628\u0646\u0627\u0621 \u0645\u062d\u0638\u0648\u0631\u064a\u0646 \u0627\u062a\u0634\u0627\u0644\u0648\u0627 (\u0627\u0644\u0623\u0628 \u0645\u062d\u0638\u0648\u0631): {stats['redundant_blocked']:,}")
    print(f"  \U0001f9f9 \u0627\u0633\u062a\u062b\u0646\u0627\u0621\u0627\u062a \u0645\u0643\u0631\u0631\u0629 \u0627\u062a\u0634\u0627\u0644\u062a: {stats['redundant_allowed']:,}")
    print("=" * 60)

    print("\n[+] \u0643\u062a\u0627\u0628\u0629 \u0627\u0644\u0645\u0644\u0641\u0627\u062a...")
    files = write_output(con, OUT_DIR, MAX_BYTES, n_blocked, n_allowed)
    con.close()
    shutil.rmtree(dbdir, ignore_errors=True)

    for f in files:
        size = os.path.getsize(f)
        print(f"    \u2705 {f}  ({size/1024/1024:.2f} MB)")
        print("    \U0001f50d \u0645\u0639\u0627\u064a\u0646\u0629 (\u0623\u0648\u0644 5 \u0623\u0633\u0637\u0631):")
        with open(f, "r", encoding="utf-8") as preview:
            for _ in range(5):
                print(f"       {preview.readline().strip()}")

    print("\n[\u2713] \u062e\u0644\u0635 \u0628\u0646\u062c\u0627\u062d")

if __name__ == "__main__":
    main()
