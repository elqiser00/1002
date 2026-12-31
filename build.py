#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Adguard-Adblock-only Builder
- Pure Domains Only (Zero Regex, Zero Headers)
- Literal De-duplication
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

def write_output(blocked_domains, allowed_domains, out_dir, max_bytes):
    os.makedirs(out_dir, exist_ok=True)
    for f in os.listdir(out_dir):
        if f.endswith(".txt"):
            try: os.remove(os.path.join(out_dir, f))
            except OSError: pass

    total = len(blocked_domains) + len(allowed_domains)
    header = (
        "[Adblock Plus 2.0]\n"
        "! Title: Adguard Adblock only\n"
        "! Description: Pure Domains (Platforms kept open + Safe De-dup)\n"
        f"! Blocked domains: {len(blocked_domains)}\n"
        f"! Allowed domains: {len(allowed_domains)}\n"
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

    for d in blocked_domains:
        add_line(f"||{d}^\n")

    for d in allowed_domains:
        add_line(f"@@||{d}^\n")

    flush()
    return files

def build_final_lists(blocked, allowed, platforms):
    """القانون كله في مكان واحد، وبيترجع كمان الأرقام للطبع."""
    final_blocked = set(blocked)
    final_allowed = set(allowed)
    stats = {
        "platform_hits": set(),
        "covered_by_allow": set(),
        "redundant_blocked": set(),
        "redundant_allowed": set(),
    }

    # 1. المواقع الكبيرة في PLATFORMS مبتتحظرش. بنشيلها من الحظر بس،
    #    مش بنشيل آباء أي دومين تاني — عشان محرومش نحظر شبكات إعلانات زي
    #    doubleclick.net لمجرد إن ليها سبدومينات محظورة.
    keep_open = set(platforms) | {"www." + p for p in platforms}
    stats["platform_hits"] = {d for d in final_blocked if d in keep_open}
    final_blocked -= keep_open

    if PLATFORM_MODE == "except":
        under_platform = set()
        for d in final_blocked:
            for p in parent_domains(d):
                if p in platforms:
                    under_platform.add(d)
                    break
        stats["platform_hits"] |= under_platform
        final_blocked -= under_platform
        for p in sorted(platforms):
            final_allowed.add(p)

    # 2. أي دومين محظور بيغطيه استثناء موجود مش محتاج سطر (الاستثناء بيكسب)
    for d in final_blocked:
        if EXCEPTION_WINS and d in final_allowed:
            stats["covered_by_allow"].add(d)
            continue
        for p in parent_domains(d):
            if p in final_allowed:
                stats["covered_by_allow"].add(d)
                break
    final_blocked -= stats["covered_by_allow"]
    if not EXCEPTION_WINS:
        final_allowed -= final_blocked

    # 3. التوفير الآمن: دومين محظور وأبوه محظور كمان بيتشال، الأب بيغطيه
    for d in final_blocked:
        for p in parent_domains(d):
            if p in final_blocked:
                stats["redundant_blocked"].add(d)
                break
    final_blocked -= stats["redundant_blocked"]

    # 4. نفس الحكاية للسماح: استثناء أبوه مسموح مش محتاج سطر لوحده
    for d in final_allowed:
        for p in parent_domains(d):
            if p in final_allowed:
                stats["redundant_allowed"].add(d)
                break
    final_allowed -= stats["redundant_allowed"]

    return final_blocked, final_allowed, stats

def main():
    print("=" * 60)
    print("  Adguard-Adblock-only  |  Platforms kept open")
    print("=" * 60)

    global PLATFORM_MODE
    if PLATFORM_MODE not in ("drop", "except"):
        print(f"  ⚠️ PLATFORM_MODE غير معروف ({PLATFORM_MODE!r}) — هستخدم drop")
        PLATFORM_MODE = "drop"

    platforms = set()
    for p in PLATFORMS:
        p = str(p).strip().lower().strip(".")
        if valid_domain(p):
            platforms.add(p)
        else:
            print(f"  ⚠️ تجاهلت دومين مش صالح في PLATFORMS: {p!r}")

    session = build_session()
    blocked, allowed = set(), set()

    urls = read_urls(LIST_FILE)
    print(f"\n[+] عدد الروابط في list2.txt: {len(urls)}\n")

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

                if allowed_flag:
                    allowed.add(domain)
                else:
                    blocked.add(domain)

    # ═══════════════════════════════════════════════════════
    # 🔥 تطبيق القانون على أي دومين في العالم:
    # ═══════════════════════════════════════════════════════
    final_blocked, final_allowed, stats = build_final_lists(blocked, allowed, platforms)

    final_blocked_list = sorted(final_blocked)
    final_allowed_list = sorted(final_allowed)

    print("\n" + "=" * 60)
    print(f"  🚫 الدومينات المحظورة: {len(final_blocked_list):,}")
    print(f"  ✅ الدومينات المسموحة: {len(final_allowed_list):,}")
    print(f"  🛡️ مواقع اتفتحت (PLATFORMS): {len(stats['platform_hits']):,}")
    print(f"  🧹 محظورين اتشالوا لأن استثناء بيغطيهم: {len(stats['covered_by_allow']):,}")
    print(f"  🧹 أبناء محظورين اتشالوا (الأب محظور): {len(stats['redundant_blocked']):,}")
    print(f"  🧹 استثناءات مكررة اتشالت: {len(stats['redundant_allowed']):,}")
    print("=" * 60)

    print("\n[+] كتابة الملفات...")
    files = write_output(final_blocked_list, final_allowed_list, OUT_DIR, MAX_BYTES)
    for f in files:
        size = os.path.getsize(f)
        print(f"    ✅ {f}  ({size/1024/1024:.2f} MB)")
        print("    🔍 معاينة (أول 5 أسطر):")
        with open(f, "r", encoding="utf-8") as preview:
            for _ in range(5):
                print(f"       {preview.readline().strip()}")

    print("\n[✓] خلص بنجاح")

if __name__ == "__main__":
    main()
