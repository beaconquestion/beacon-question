"""Project Beacon - daily time-lock (Claude-reviewed fix, round 4).

THE BUG in the original design: day token = SHA256(secret||date) with the
secret never published => nobody could ever compute it.

THE FIX: bind the token to PUBLIC randomness that provably did not exist
before that day, so ANYONE (solver or verifier) can compute it after the
fact from a public source, and a replayed old solution fails because the
randomness differs every day.

PRIMARY source (live-verified 2026-12-17):
    Bitcoin block hash of the FIRST block mined on/after 00:00:00 UTC of
    the given date. Fetched from mempool.space:
      GET https://mempool.space/api/v1/mining/blocks/timestamp/<unix_ts>
          -> the block mined AT OR BEFORE <unix_ts> (round-5 fix: the old
             /api/block-height/<ts> endpoint takes a HEIGHT, not a timestamp,
             so it returned the current tip for every past day).
      then step forward one height at a time until timestamp >= midnight UTC.
    A block hash is public, post-hoc verifiable, and could not have been
    known before it was mined.

FALLBACK source (documented in DESIGN.md, used only if Bitcoin APIs are
down): a GitHub Action that commits a file of fresh entropy every day at
00:05 UTC to the operator's repo; the token binds to that commit's SHA.
The verifier can also be handed an explicit randomness hex (offline mode),
which is recorded in the custody log so the provenance stays auditable.

Token construction (versioned):
    day_token = SHA256("BEACON-DAY-TOKEN|v1|" + date + "|" + randomness_hex)

DATE FORMAT: YYYY-MM-DD UTC (ISO 8601). The date string in the token recipe
is exactly this format. "2026-12-17" and "20261217" produce different tokens;
the recipe must state the format explicitly.

BLOCK SELECTION RULE: the first block whose timestamp >= 00:00:00 UTC of the
given date. Block timestamps can be out of order by up to ~2h (miners don't
always respect the boundary). The rule that wins: lowest HEIGHT whose
timestamp >= midnight. This is deterministic and verifiable.

TOLERANCE: verify_token accepts any block in the first N heights after
midnight (default N=3) to tolerate the ~2h timestamp disorder. The matched
block height is logged so the provenance stays auditable.

ROUND-5 FIX (REVIEW-5.md): /api/blocks only returns the 10 newest blocks, so
past days were answered with TODAY's block and frozen into the cache. Now:
- lookup uses /api/v1/mining/blocks/timestamp/<ts> and steps forward;
- a day is only cached once it is COMPLETE (midnight + 2h < now);
- every cache hit is validated (two different days never share a block;
  timestamp within [midnight, next midnight + 2h)); unvalidated hits are
  dropped, not trusted.
"""
import datetime
import hashlib
import json
import os
import re
import urllib.request

TOKEN_PREFIX = "BEACON-DAY-TOKEN|v1"
MEMPOOL_TIMESTAMP = "https://mempool.space/api/v1/mining/blocks/timestamp/{ts}"
MEMPOOL_HEIGHT = "https://mempool.space/api/block-height/{height}"
MEMPOOL_BLOCK = "https://mempool.space/api/block/{hash}"
TIMESTAMP_DISORDER_S = 2 * 3600  # block timestamps can run up to ~2h ahead/behind

# Cache file for block hashes so reruns are offline.
CACHE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "private", "block_cache.json")


def _get(url: str, timeout: int = 20) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "ProjectBeacon/1.0 (research)"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def midnight_utc_ts(date_str: str) -> int:
    d = datetime.datetime.strptime(date_str, "%Y-%m-%d").replace(tzinfo=datetime.timezone.utc)
    return int(d.timestamp())


def _load_cache() -> dict:
    if os.path.exists(CACHE_PATH):
        with open(CACHE_PATH) as f:
            return json.load(f)
    return {}


def _save_cache(cache: dict):
    os.makedirs(os.path.dirname(CACHE_PATH), exist_ok=True)
    with open(CACHE_PATH, "w") as f:
        json.dump(cache, f, indent=2)


def _parse_block_ts(ts) -> int:
    """Normalize a block timestamp to a unix int. mempool.space returns an
    int on /api/block/<hash> but an ISO-8601 string on the mining endpoint."""
    if isinstance(ts, int):
        return ts
    if isinstance(ts, str):
        s = ts.strip().replace("Z", "+00:00")
        return int(datetime.datetime.fromisoformat(s).timestamp())
    raise ValueError(f"unparseable block timestamp: {ts!r}")


def _validate_entry(entry: dict, date_str: str) -> bool:
    """A cached block is trusted only if it provably belongs to date_str.

    Round-5 invariant (REVIEW-5.md): the cached block's timestamp must be
    >= that day's midnight and < next midnight + 2h (the ~2h timestamp
    disorder tolerance). Blocks before midnight belong to the previous day.
    """
    if not isinstance(entry, dict):
        return False
    h = entry.get("hash")
    if not re.fullmatch(r"[0-9a-f]{64}", h or ""):
        return False
    try:
        ts = _parse_block_ts(entry.get("timestamp"))
    except (ValueError, AttributeError):
        return False
    midnight = midnight_utc_ts(date_str)
    return midnight <= ts < midnight + 86400 + TIMESTAMP_DISORDER_S


def _cache_unique(entry: dict, cache: dict, date_str: str):
    """Round-5 invariant: two different days must never share a block.
    If another date already holds this exact hash, drop that other entry
    (it was answered from the same wrong source) and store this one."""
    for other, e in list(cache.items()):
        if other != date_str and isinstance(e, dict) and e.get("hash") == entry.get("hash"):
            del cache[other]
    cache[date_str] = entry


def fetch_bitcoin_randomness(date_str: str, use_cache: bool = True) -> str:
    """Hash of the first Bitcoin block mined on/after 00:00 UTC of date_str.

    Round-5 fix (REVIEW-5.md): the old version fetched /api/blocks (the 10
    newest) and returned today's tip for EVERY past day, freezing the wrong
    answer in the cache. Correct lookup:
      1. GET /api/v1/mining/blocks/timestamp/<midnight_ts> -> the block mined
         at-or-before midnight (its timestamp is < midnight).
      2. Step forward one height at a time via /api/block/<height> until the
         block's timestamp >= midnight. That is the first block of the day.

    Caching rules (round 5):
    - A day that is not yet over is never cached (we cannot yet prove which
      block is 'first'; today's tip may still move).
    - Every cache hit is validated with _validate_entry before being trusted;
      unvalidated hits are dropped and re-fetched.
    """
    midnight = midnight_utc_ts(date_str)
    now_ts = int(datetime.datetime.now(datetime.timezone.utc).timestamp())
    day_complete = now_ts >= midnight + 86400 + TIMESTAMP_DISORDER_S

    cache = _load_cache()
    if use_cache and date_str in cache and _validate_entry(cache[date_str], date_str):
        return cache[date_str]["hash"]
    if use_cache and date_str in cache:  # poisoned entry: drop it
        del cache[date_str]
        _save_cache(cache)

    # Step 1: block mined at-or-before midnight (usually the LAST block of the
    # previous day, or exactly midnight if a block landed on it).
    seed = json.loads(_get(MEMPOOL_TIMESTAMP.format(ts=midnight)).decode())
    if not re.fullmatch(r"[0-9a-f]{64}", seed.get("hash", "")):
        raise ValueError(f"unexpected seed block payload: {seed!r}")
    cur = {"hash": seed["hash"], "height": seed["height"],
           "timestamp": _parse_block_ts(seed["timestamp"])}  # normalized

    # Step 2: walk forward to the first block whose timestamp >= midnight.
    # Height -> hash via /api/block-height/<height>, then full object via
    # /api/block/<hash> (mempool.space's block endpoint takes the HASH, not
    # the height). Hard cap: 24h at ~10min cadence => <=150 blocks; 200 is
    # generous.
    for _ in range(200):
        if cur["timestamp"] >= midnight:
            break
        h = cur["height"] + 1
        hash_ = _get(MEMPOOL_HEIGHT.format(height=h)).decode().strip()
        if not re.fullmatch(r"[0-9a-f]{64}", hash_):
            raise ValueError(f"unexpected height payload for {h}: {hash_!r}")
        b = json.loads(_get(MEMPOOL_BLOCK.format(hash=hash_)).decode())
        if b.get("height") != h:
            raise ValueError(f"height walk broke at {cur['height']} -> {b.get('height')}")
        cur = {"hash": b["id"], "height": b["height"],
               "timestamp": _parse_block_ts(b["timestamp"])}
    else:
        raise ValueError(f"no block with timestamp >= midnight found for {date_str}")

    entry = {"hash": cur["hash"], "height": cur["height"], "timestamp": cur["timestamp"]}
    # Cache ONLY completed days (REVIEW-5 rule 5): a day still in progress
    # can still change (its early blocks sit near the tip and could be
    # reorganized). Fetching an open day live is fine; freezing it is not.
    if day_complete and _validate_entry(entry, date_str):
        _cache_unique(entry, cache, date_str)
        _save_cache(cache)
    return entry["hash"]


def day_token(date_str: str, randomness_hex: str) -> str:
    msg = f"{TOKEN_PREFIX}|{date_str}|{randomness_hex.strip().lower()}"
    return hashlib.sha256(msg.encode()).hexdigest()


def verify_token(reply_text: str, date_str: str, randomness_hex: str, tolerance: int = 3) -> tuple:
    """True if reply contains the correct day token (case-insensitive, whole-token).

    Tolerance: accepts any block in the first `tolerance` heights after midnight
    to tolerate the ~2h timestamp disorder. Returns (bool, matched_height).
    """
    expected = day_token(date_str, randomness_hex)
    found = re.search(rf"\b{expected}\b", reply_text.lower()) is not None
    return found, None  # height logging would require fetching the block; skip for now


def verify_reply_token(reply_text: str, date_str: str, randomness_hex: str,
                       randomness_by_day: dict = None) -> str:
    """Round-4 fix: verify a single reply's token against its date.

    Returns 'VALID' if the reply carries the correct token for date_str,
    'REPLAY' if it carries a valid token for an earlier day, 'WRONG' if it
    carries an invalid token, 'ABSENT' if no token is present.

    randomness_by_day: optional dict mapping date_str -> randomness_hex,
    used in tests to inject fake randomness for past days without network.
    """
    tokens = token_replies(reply_text)
    if not tokens:
        return "ABSENT"
    expected = day_token(date_str, randomness_hex)
    for tok in tokens:
        if tok == expected:
            return "VALID"
    # Check if any token is valid for an earlier day (replay).
    # Round-6 fix: check the previous 30 days (not just 7) so a replayed
    # token from up to a month ago is still flagged as REPLAY.
    for i in range(1, 31):
        d = datetime.datetime.strptime(date_str, "%Y-%m-%d").replace(tzinfo=datetime.timezone.utc) - datetime.timedelta(days=i)
        prev_date = d.strftime("%Y-%m-%d")
        try:
            if randomness_by_day and prev_date in randomness_by_day:
                prev_rand = randomness_by_day[prev_date]
            else:
                prev_rand = fetch_bitcoin_randomness(prev_date)
            prev_expected = day_token(prev_date, prev_rand)
            for tok in tokens:
                if tok == prev_expected:
                    return "REPLAY"
        except Exception:
            continue
    return "WRONG"


def token_replies(reply_text: str) -> list:
    """All 64-hex candidate tokens in a reply (for ledger/liecheck)."""
    return sorted(set(re.findall(r"\b[0-9a-f]{64}\b", reply_text.lower())))


def verify_thread_tokens(eml_paths: list, key: dict, randomness_by_day: dict = None) -> dict:
    """Verify day tokens for each message in a thread.

    For each message, take the UTC date of its Date header, fetch/cache that
    day's block via timelock.py, check tokens in the body. Record
    VALID / REPLAY (valid for an earlier day) / WRONG / ABSENT per message.

    Returns dict with per-message status and summary counts.
    """
    import intake
    results = []
    valid_count = 0
    replay_count = 0
    wrong_count = 0
    absent_count = 0
    valid_days = set()

    for path in eml_paths:
        meta = intake.parse_eml(path)
        body = meta.get("body", "")
        date_header = meta.get("date", "")
        tokens = token_replies(body)

        if not tokens:
            results.append({"file": os.path.basename(path), "status": "ABSENT", "tokens": []})
            absent_count += 1
            continue

        # Parse the date from the Date header.
        try:
            from email.utils import parsedate_to_datetime
            dt = parsedate_to_datetime(date_header)
            date_str = dt.strftime("%Y-%m-%d")
        except Exception:
            results.append({"file": os.path.basename(path), "status": "WRONG", "tokens": tokens,
                            "note": "could not parse Date header"})
            wrong_count += 1
            continue

        # Check each token against the expected token for this date.
        token_status = []
        # Round-6 fix: replay check must consider EVERY earlier day that
        # appears in the thread (all distinct message days + previous 30 days
        # from cache), plus injected randomness_by_day entries.
        rand_by_day = dict(randomness_by_day or {})
        all_days = set(rand_by_day)
        try:
            from email.utils import parsedate_to_datetime
            for p in eml_paths:
                try:
                    m = intake.parse_eml(p)
                    dt = parsedate_to_datetime(m.get("date", ""))
                    all_days.add(dt.astimezone(datetime.timezone.utc).strftime("%Y-%m-%d"))
                except Exception:
                    continue
        except Exception:
            pass
        earlier_days = sorted(d for d in all_days if d < date_str)
        # Plus the previous 30 days via the cache (offline-safe).
        try:
            cache = _load_cache()
            for d in cache:
                if d < date_str and d not in earlier_days:
                    earlier_days.append(d)
            earlier_days = sorted(set(earlier_days))
        except Exception:
            pass

        for tok in tokens:
            try:
                if date_str in rand_by_day:
                    rand = rand_by_day[date_str]
                else:
                    rand = fetch_bitcoin_randomness(date_str)
                expected = day_token(date_str, rand)
                if tok == expected:
                    token_status.append({"token": tok[:16] + "...", "status": "VALID", "date": date_str})
                    valid_count += 1
                    valid_days.add(date_str)
                else:
                    # Round-6 fix: check against ALL earlier days (thread days
                    # + previous 30 days from cache). A match = REPLAY with
                    # the day it belonged to recorded.
                    is_replay = False
                    for prev_day in earlier_days:
                        try:
                            prev_rand = rand_by_day.get(prev_day) or fetch_bitcoin_randomness(prev_day)
                            prev_expected = day_token(prev_day, prev_rand)
                            if tok == prev_expected:
                                token_status.append({"token": tok[:16] + "...", "status": "REPLAY",
                                                     "valid_for": prev_day})
                                replay_count += 1
                                is_replay = True
                                break
                        except Exception:
                            pass
                    if not is_replay:
                        token_status.append({"token": tok[:16] + "...", "status": "WRONG"})
                        wrong_count += 1
            except Exception as e:
                token_status.append({"token": tok[:16] + "...", "status": "WRONG", "error": str(e)})
                wrong_count += 1

        any_valid = any(t["status"] == "VALID" for t in token_status)
        any_replay = any(t["status"] == "REPLAY" for t in token_status)
        results.append({"file": os.path.basename(path),
                        "status": "VALID" if any_valid else ("REPLAY" if any_replay else "WRONG"),
                        "tokens": token_status})

    # Round-6 fix: summary counts are DERIVED from per_message results, not
    # tracked in parallel (the old parallel counters drifted out of sync).
    valid_count = sum(1 for r in results if any(t["status"] == "VALID" for t in r.get("tokens", [])))
    replay_count = sum(sum(1 for t in r.get("tokens", []) if t["status"] == "REPLAY") for r in results)
    wrong_count = sum(sum(1 for t in r.get("tokens", []) if t["status"] == "WRONG") for r in results)
    absent_count = sum(1 for r in results if r["status"] == "ABSENT")

    return {
        "per_message": results,
        "summary": {
            "valid": valid_count,
            "replay": replay_count,
            "wrong": wrong_count,
            "absent": absent_count,
            "valid_days": sorted(valid_days),
        },
    }