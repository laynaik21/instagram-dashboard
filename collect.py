"""Reads Instagram, updates the encrypted data in ./data and builds the website in ./_site.

Every run reads new posts and refreshes the numbers of old ones. Keys come only from the environment (GitHub secrets).
Logs of a public repository can be read by anyone, so this never prints handles, names or captions.
"""
import base64
import csv
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from PIL import Image, ImageOps
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

HERE = Path(__file__).resolve().parent
DATA, SITE, THUMBS = HERE / "data", HERE / "_site", HERE / "data" / "t"
IST = timezone(timedelta(hours=5, minutes=30))
GRAPH = "https://graph.facebook.com/v27.0"
APIFY = "https://api.apify.com/v2/actors/apify~instagram-scraper/run-sync-get-dataset-items"
FULL_DAYS = 65   # about once a day, posts this old are refreshed; enough to cover last month
FIRST_DAYS = 95  # the first run reads further back, so last month can be compared with the month before it
QUICK_DAYS = 7   # every run refreshes these
CALLS = 50       # requests per run. Instagram stopped us at about 60 in an hour, and the daily PDF report needs some too
KEEP_DAYS = 400  # numbers are kept this long
ROUNDS = 600_000
FIELDS = ("caption,like_count,comments_count,view_count,timestamp,permalink,media_type,media_product_type,"
          "media_url,thumbnail_url,reposts_count")
BASIC = "caption,like_count,comments_count,view_count,timestamp,permalink,media_type,media_product_type,media_url"


class Stop(Exception):
    """Affects every account: an expired key or the hourly limit."""


# ---------------------------------------------------------------- encryption

def b64(b):
    return base64.b64encode(b).decode()


def seal(key, data):
    iv = os.urandom(12)
    return iv + AESGCM(key).encrypt(iv, data, None)


def unseal(key, data):
    return AESGCM(key).decrypt(data[:12], data[12:], None)


def from_passcode(code, salt):
    return hashlib.pbkdf2_hmac("sha256", code.encode(), salt, ROUNDS)


def load_key(env):
    """A random key locks the data. The passcode locks that key, so the passcode can be changed without losing history."""
    path, code = DATA / "key.json", env["DASH_PASSCODE"]
    if path.exists():
        k = json.loads(path.read_text())
        for c in (code, env.get("DASH_OLD_PASSCODE") or None):
            if c is None:
                continue
            try:
                key = unseal(from_passcode(c, base64.b64decode(k["salt"])), base64.b64decode(k["key"]))
            except InvalidTag:
                continue
            if c != code:
                save_key(key, code)
            return key
        raise Stop("The passcode changed. Put the previous one in the secret DASH_OLD_PASSCODE and run again.")
    key = os.urandom(32)
    save_key(key, code)
    return key


def save_key(key, code):
    salt = os.urandom(16)
    (DATA / "key.json").write_text(json.dumps({"salt": b64(salt), "rounds": ROUNDS, "key": b64(seal(from_passcode(code, salt), key))}))


# ---------------------------------------------------------------- Instagram

def make_session():
    s = requests.Session()
    s.mount("https://", HTTPAdapter(max_retries=Retry(total=4, backoff_factor=2, status_forcelist=[500, 502, 503, 504],
                                                      raise_on_status=False)))
    return s


used = [0]


def ask(session, env, handle, inner):
    used[0] += 1
    r = session.get(f"{GRAPH}/{env['IG_USER_ID']}", timeout=90,
                    params={"fields": f"business_discovery.username({handle}){{{inner}}}"},
                    headers={"Authorization": f"Bearer {env['IG_ACCESS_TOKEN']}"})
    try:
        body = r.json()
    except ValueError:
        raise RuntimeError(f"unreadable reply, HTTP {r.status_code}")
    if "error" not in body:
        return body.get("business_discovery", {})
    code = body["error"].get("code")
    if code in (10, 190, 200):
        raise Stop("Instagram refused the key. It has probably expired: put a new one in the secret IG_ACCESS_TOKEN.")
    if code in (4, 17, 32, 613):
        raise Stop("LIMIT")
    e = RuntimeError(f"Instagram error {code}")
    e.code = code
    raise e


def read_official(session, env, handle, start):
    posts, after, size, fields, followers = [], None, 50, FIELDS, None
    while True:
        paging = f".after({after})" if after else ""
        try:
            d = ask(session, env, handle, f"followers_count,media{paging}.limit({size}){{{fields}}}")
        except RuntimeError as e:
            if fields == FIELDS and getattr(e, "code", None) == 100:
                fields = BASIC
                continue
            if size == 50:
                size = 20
                continue
            raise
        followers = d.get("followers_count", followers)
        media = d.get("media", {})
        items, dates = media.get("data", []), []
        for m in items:
            when = datetime.strptime(m["timestamp"], "%Y-%m-%dT%H:%M:%S%z")
            dates.append(when)
            if when < start or not m.get("permalink"):
                continue
            kind = {"IMAGE": "Photo", "CAROUSEL_ALBUM": "Carousel"}.get(m.get("media_type"), "Video")
            if m.get("media_product_type") == "REELS":
                kind = "Reel"
            pic = m.get("thumbnail_url") or (m.get("media_url") if kind in ("Photo", "Carousel") else None)
            posts.append({"u": m["permalink"], "t": int(when.timestamp()), "k": kind, "c": m.get("caption") or "",
                          "l": m.get("like_count"), "m": m.get("comments_count"), "r": m.get("reposts_count"),
                          "v": m.get("view_count"), "pic": pic})
        after = media.get("paging", {}).get("cursors", {}).get("after")
        if not items or not after or max(dates) < start:  # pinned posts can sit on top, so go by the newest
            return followers, posts


def apify(env, handle, what, limit, **more):
    r = requests.post(APIFY, timeout=320, params={"timeout": 280, "maxItems": limit},
                      json={"directUrls": [f"https://www.instagram.com/{handle}/"], "resultsType": what,
                            "resultsLimit": limit, "addParentData": False, **more},
                      headers={"Authorization": f"Bearer {env['APIFY_TOKEN']}"})
    try:
        body = r.json()
    except ValueError:
        body = None
    if r.status_code not in (200, 201) or not isinstance(body, list):
        raise RuntimeError(f"Apify gave no answer, HTTP {r.status_code}")
    if any(i.get("error") and i["error"] != "no_items" for i in body):
        raise RuntimeError("Apify could not read the account")
    return body


def read_apify(env, handle, start):
    if not env.get("APIFY_TOKEN"):
        raise RuntimeError("the secret APIFY_TOKEN is missing")
    limit, posts, seen = 150, [], set()
    items = apify(env, handle, "posts", limit, onlyPostsNewerThan=f"{start.astimezone(timezone.utc):%Y-%m-%dT%H:%M:%S.000Z}")
    for m in items:
        if not m.get("timestamp") or not m.get("url") or m["url"] in seen:
            continue
        seen.add(m["url"])
        when = datetime.fromisoformat(m["timestamp"].replace("Z", "+00:00"))
        if when < start:
            continue
        kind = "Reel" if m.get("productType") == "clips" else {"Image": "Photo", "Sidecar": "Carousel"}.get(m.get("type"), "Video")
        likes = m.get("likesCount")
        posts.append({"u": m["url"], "t": int(when.timestamp()), "k": kind, "c": m.get("caption") or "",
                      "l": likes if likes is None or likes >= 0 else None, "m": m.get("commentsCount"), "r": None,
                      "v": m.get("videoPlayCount") or m.get("videoViewCount"), "pic": m.get("displayUrl")})
    who = apify(env, handle, "details", 1)
    return (who[0].get("followersCount") if who else None), posts, len(items) < limit


def key_days(session, env):
    try:
        d = session.get(f"{GRAPH}/debug_token", timeout=30, params={"input_token": env["IG_ACCESS_TOKEN"]},
                        headers={"Authorization": f"Bearer {env['IG_ACCESS_TOKEN']}"}).json()["data"]
        ends = [d[k] for k in ("expires_at", "data_access_expires_at") if d.get(k)]
        return int((min(ends) - time.time()) // 86400) if ends else None
    except Exception:
        return None


# ---------------------------------------------------------------- merging

def read_accounts(text):
    out = []
    for row in csv.DictReader(io.StringIO(text.strip())):
        row = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items() if not isinstance(v, list)}
        handle = re.sub(r"^(https?://)?(www\.|m\.)?instagram\.com/", "", row.get("handle", ""), flags=re.I)
        handle = handle.lstrip("@").split("?")[0].split("/")[0].lower()
        if not handle:
            continue
        if row.get("report") not in ("1", "2") or not re.fullmatch(r"[a-z0-9._]+", handle):
            raise Stop("The secret ACCOUNTS has a line that is not right. Paste the whole of accounts.csv again.")
        out.append({"h": handle, "name": row.get("name") or handle, "role": row.get("role", ""),
                    "g": int(row["report"]), "apify": row.get("source", "").lower() == "apify"})
    if not out:
        raise Stop("The secret ACCOUNTS is empty. Paste the whole of accounts.csv into it.")
    return out


def engagement(p):
    return sum(p.get(k) or 0 for k in ("l", "m", "r"))


def thumb_name(link):
    return hashlib.sha256(link.encode()).hexdigest()[:20]


def merge(old, new, handle, start, complete, today):
    """Update known posts, add new ones, drop deleted ones. Each post keeps one line of numbers per day (h)."""
    found = {p["u"]: p for p in new}
    out = []
    for p in old:
        if p["a"] != handle:
            out.append(p)
        elif p["u"] not in found and not (complete and p["t"] >= start.timestamp()):
            out.append(p)
    known = {p["u"]: p for p in old if p["a"] == handle}
    for link, p in found.items():
        q = known.get(link, {"a": handle, "u": link, "h": []})
        for k in ("t", "k", "l", "m", "r", "v"):
            if p[k] is not None or k not in q:
                q[k] = p[k]
        q["c"], q["pic"] = p["c"][:900], p["pic"]
        numbers = [q["v"] or 0, engagement(q)]
        last = q["h"][-1] if q["h"] else None
        if not last or (last[0] != today and any(abs(n - o) > 0.005 * o for n, o in zip(numbers, last[1:]))):
            q["h"].append([today, *numbers])
        out.append(q)
    return out


def save_thumbs(session, key, posts, oldest):
    THUMBS.mkdir(parents=True, exist_ok=True)
    wanted = {thumb_name(p["u"]): p for p in posts if p["t"] >= oldest}
    for f in THUMBS.iterdir():
        if f.name not in wanted:
            f.unlink()

    def fetch(item):
        name, p = item
        try:
            r = session.get(p["pic"], timeout=60)
            r.raise_for_status()
            im = ImageOps.exif_transpose(Image.open(io.BytesIO(r.content))).convert("RGB")
            im.thumbnail((480, 720))
            b = io.BytesIO()
            im.save(b, "WEBP", quality=68)
            (THUMBS / name).write_bytes(seal(key, b.getvalue()))
        except Exception:  # one bad picture must not stop the update
            pass
    todo = [(n, p) for n, p in wanted.items() if p.get("pic") and not (THUMBS / n).exists()]
    with ThreadPoolExecutor(6) as pool:
        list(pool.map(fetch, todo))
    for p in posts:
        p.pop("pic", None)
        p["i"] = int((THUMBS / thumb_name(p["u"])).exists())


# ---------------------------------------------------------------- main

def update(env, key):
    path = DATA / "data.bin"
    db = json.loads(gzip.decompress(unseal(key, path.read_bytes()))) if path.exists() else {"accounts": [], "posts": []}
    now = datetime.now(IST)
    today, session = f"{now:%Y-%m-%d}", make_session()
    before = {a["h"]: a for a in db["accounts"]}
    accounts, posts = read_accounts(env["ACCOUNTS"]), db["posts"]
    for n, a in enumerate(accounts, start=1):
        old = before.get(a["h"], {})
        a.update({"f": old.get("f", []), "full": old.get("full", ""), "at": old.get("at"), "since": old.get("since"), "error": None})
        a["n"] = n

    def read(a, days):
        nonlocal posts
        first, start, complete = not a["since"], now - timedelta(days=days), True
        try:
            if a["apify"]:
                followers, new, complete = read_apify(env, a["h"], start)
            else:
                followers, new = read_official(session, env, a["h"], start)
        except (RuntimeError, requests.RequestException, KeyError, ValueError) as e:
            a["error"] = "Could not be read in the last run"
            print(f"account {a['n']}: {e if type(e) is RuntimeError else type(e).__name__}")
            return
        posts = merge(posts, new, a["h"], start, complete, today)
        a["at"], a["error"] = int(now.timestamp()), None
        if days > QUICK_DAYS or a["apify"]:
            a["full"] = today
        if first:
            a["since"] = int(start.timestamp()) if complete else min(p["t"] for p in new)
        if followers is not None:
            a["f"] = [x for x in a["f"] if x[0] != today] + [[today, followers]]
        print(f"account {a['n']}: {len(new)} posts from {days} days")

    # Paid per post, so once a day, with a longer look back on Mondays
    for a in accounts:
        if a["apify"] and (a["full"] != today or not a["since"]):
            read(a, FIRST_DAYS if not a["since"] else 35 if now.weekday() == 0 else 7)
    official = [a for a in accounts if not a["apify"]]
    waiting = [a for a in official if a["since"]]
    try:
        for a in sorted(waiting, key=lambda a: a["at"] or 0):  # new posts of every account first
            read(a, QUICK_DAYS)
        # then older posts, new accounts first and after them the ones that have waited longest
        for a in sorted(official, key=lambda a: (bool(a["since"]), a["full"])):
            if a["full"] == today and a["since"]:
                continue
            if used[0] >= CALLS:
                print("The rest of the older posts are refreshed in the next runs.")
                break
            read(a, FULL_DAYS if a["since"] else FIRST_DAYS)
    except Stop as e:
        if str(e) != "LIMIT":
            raise
        print("Instagram's hourly limit was reached. The rest is read in the next run.")
        for a in waiting:
            if a["at"] != int(now.timestamp()):
                a["error"] = "Not updated in the last run"
    for a in accounts:
        del a["n"]
    if all(a["error"] for a in accounts):
        raise Stop("No account could be read.")
    handles = {a["h"] for a in accounts}
    oldest = (now - timedelta(days=KEEP_DAYS)).timestamp()
    posts = [p for p in posts if p["a"] in handles and p["t"] >= oldest]
    save_thumbs(session, key, posts, (now - timedelta(days=FULL_DAYS)).timestamp())
    posts.sort(key=lambda p: -p["t"])
    db = {"updated": int(now.timestamp()), "key_days": key_days(session, env), "accounts": accounts, "posts": posts}
    raw = json.dumps(db, ensure_ascii=False, separators=(",", ":")).encode()
    path.write_bytes(seal(key, gzip.compress(raw, 9)))
    print(f"{len(posts)} posts saved")


def hold_back(key):
    """GitHub often starts its own schedule hours late. Skip it if an update has just run, or near the 10 am PDF report,
    because both use the same hourly Instagram limit. Updates started from the office laptop are not held back."""
    now, path = datetime.now(IST), DATA / "data.bin"
    if 9 * 60 <= now.hour * 60 + now.minute < 10 * 60 + 45:
        return "it is close to the 10 am report"
    if path.exists():
        last = json.loads(gzip.decompress(unseal(key, path.read_bytes())))["updated"]
        if now.timestamp() - last < 55 * 60:
            return "an update ran in the last hour"
    return None


def build():
    shutil.rmtree(SITE, ignore_errors=True)
    shutil.copytree(HERE / "site", SITE)
    if (DATA / "data.bin").exists():
        for name in ("key.json", "data.bin"):
            shutil.copy(DATA / name, SITE / name)
        shutil.copytree(THUMBS, SITE / "t", dirs_exist_ok=True)


def main():
    env = {k: v.strip() for k, v in os.environ.items()}
    DATA.mkdir(exist_ok=True)
    try:
        if "--build-only" not in sys.argv:
            missing = [k for k in ("IG_USER_ID", "IG_ACCESS_TOKEN", "ACCOUNTS", "DASH_PASSCODE") if not env.get(k)]
            if missing:
                raise Stop("These GitHub secrets are missing: " + ", ".join(missing))
            if len(env["DASH_PASSCODE"]) < 12:
                raise Stop("DASH_PASSCODE must have at least 12 characters, because the locked data can be downloaded by anyone.")
            key = load_key(env)
            why = hold_back(key) if env.get("STARTED_BY") == "schedule" else None
            if why:
                print(f"Not reading Instagram now: {why}.")
            else:
                update(env, key)
        build()
        return 0
    except Stop as e:
        print(f"::error::{e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
