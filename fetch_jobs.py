#!/usr/bin/env python3
"""0xDrop v2.2: Full-open ATS + Workday + Radar + The Muse + Google Jobs (SerpApi) + Discord."""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import html
import io
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

USER_AGENT = "0xDrop-Radar/2.2 (+https://github.com/anusreen14/0xDrop)"
SITE_URL = "https://anusreen14.github.io/0xDrop/"
ATS_PATH = Path("discovered_ats.json")
OUT_PATH = Path("jobs.json")

# Verified public boards (mix of security, cloud/infra, and India/global hiring tech)
SEED_BOARDS = [
    {"ats": "greenhouse", "slug": "cloudsek", "company": "CloudSEK", "origin": "seed"},
    {"ats": "greenhouse", "slug": "rubrik", "company": "Rubrik", "origin": "seed"},
    {"ats": "greenhouse", "slug": "zscaler", "company": "Zscaler", "origin": "seed"},
    {"ats": "greenhouse", "slug": "okta", "company": "Okta", "origin": "seed"},
    {"ats": "greenhouse", "slug": "elastic", "company": "Elastic", "origin": "seed"},
    {"ats": "greenhouse", "slug": "bitwarden", "company": "Bitwarden", "origin": "seed"},
    {"ats": "greenhouse", "slug": "cloudflare", "company": "Cloudflare", "origin": "seed"},
    {"ats": "greenhouse", "slug": "datadog", "company": "Datadog", "origin": "seed"},
    {"ats": "greenhouse", "slug": "mongodb", "company": "MongoDB", "origin": "seed"},
    {"ats": "greenhouse", "slug": "databricks", "company": "Databricks", "origin": "seed"},
    {"ats": "greenhouse", "slug": "stripe", "company": "Stripe", "origin": "seed"},
    {"ats": "greenhouse", "slug": "purestorage", "company": "Pure Storage", "origin": "seed"},
    {"ats": "greenhouse", "slug": "toast", "company": "Toast", "origin": "seed"},
    {"ats": "ashby", "slug": "1password", "company": "1Password", "origin": "seed"},
    {"ats": "ashby", "slug": "supabase", "company": "Supabase", "origin": "seed"},
    {"ats": "ashby", "slug": "notion", "company": "Notion", "origin": "seed"},
]

SUPPORTED_ATS = {
    "greenhouse", "lever", "ashby", "smartrecruiters",
    "recruitee", "workable", "pinpoint", "breezy",
    "bamboohr", "rippling", "personio", "teamtailor",
    "workday",
}

# Role regexes: Cybersecurity + Connected + IT Help Desk / Customer Support + Research / QA
CYBER_RE = re.compile(
    r"\b("
    r"cyber\s?security|infosec|information\s+security|appsec|application\s+security|"
    r"soc\b|security\s+operations|vapt|penetration\s+test\w*|pentest\w*|"
    r"red\s+team|blue\s+team|purple\s+team|threat\s+(?:intel\w*|hunt\w*|analyst|research\w*)|"
    r"incident\s+response|vulnerability|devsecops|cloud\s+security|product\s+security|"
    r"network\s+security|ai\s+security|data\s+security|siem|soar|malware|"
    r"digital\s+forensics|dfir|reverse\s+engineer\w*|iam\b|identity\s+(?:and|&)\s+access|"
    r"grc\b|governance\s+risk|compliance\s+analyst|risk\s+analyst|privacy\s+(?:analyst|engineer)|"
    r"trust\s*(?:&|and)\s*safety|fraud\s+(?:analyst|specialist|associate)|it\s+audit|"
    r"security\s+(?:engineer|analyst|researcher|intern|associate|specialist|consultant|auditor|trainee|admin\w*|operations|support)|"
    r"mobile\s+security|web\s+security|api\s+security|zero\s+trust|bug\s+bounty|detection"
    r")\b",
    re.I,
)
SUPPORT_IT_RE = re.compile(
    r"\b("
    r"help\s?desk|service\s?desk|desktop\s+support|it\s+support|tech(?:nical)?\s+support|"
    r"support\s+(?:engineer|analyst|specialist|associate|technician|intern|trainee|representative|agent)|"
    r"customer\s+support(?:\s+(?:associate|specialist|representative|analyst|agent|engineer|intern|trainee))?|"
    r"application\s+support|product\s+support|escalation\s+engineer|designated\s+support|"
    r"client\s+support|platform\s+support|user\s+support|it\s+analyst|it\s+specialist|"
    r"l1\b|tier\s*1\b|noc\s+(?:analyst|engineer|intern|trainee)|network\s+operations|"
    r"it\s+(?:operations|technician|associate|assistant|intern|trainee|administrator|coordinator|engineer)|"
    r"system(?:s)?\s+(?:support|administrator|analyst|engineer)|end[\s-]user\s+(?:computing|support)|"
    r"access\s+management|onboarding\s+(?:specialist|support)|technical\s+associate|"
    r"solutions?\s+(?:analyst|associate|support)|network\s+(?:engineer|analyst|associate|intern)"
    r")\b",
    re.I,
)
RESEARCH_RE = re.compile(
    r"\b("
    r"research\s+(?:intern|assistant|associate|trainee|fellow|analyst|scientist)|"
    r"security\s+research\w*|threat\s+research\w*|vulnerability\s+research\w*|"
    r"malware\s+research\w*|cyber\s+research\w*|tech(?:nical)?\s+research\w*|"
    r"ai\s+safety|qa\b|quality\s+assurance|manual\s+(?:qa|tester|testing)|"
    r"software\s+test(?:er|ing)?|test\s+(?:engineer|analyst|intern|trainee)|"
    r"bug\s+triage|data\s+quality|sdet\s+intern|validation\s+(?:engineer|intern|analyst)"
    r")\b",
    re.I,
)
GENERIC_TECH_ENTRY_RE = re.compile(
    r"\b(intern|internship|trainee|apprentice|fresher|new\s+grad|graduate|entry[\s-]level|"
    r"junior|jr\.?|associate\s+(?:i\b|1\b|engineer|analyst|consultant)|engineer\s+i\b|analyst\s+i\b)\b",
    re.I,
)

# Exclusions (physical/non-tech noise & clearly senior/executive leadership titles)
NOISE_RE = re.compile(
    r"\b("
    r"security\s+guard|security\s+officer|armed\s+security|physical\s+security|bouncer|"
    r"loss\s+prevention|social\s+security|securities\s+(?:trader|licensing)|"
    r"telecaller|cold\s+call\w*|door[\s-]to[\s-]door|driver|delivery\s+boy|warehouse|"
    r"housekeeping|receptionist|nurse|chef|pharmacist|dental|veterinar\w*|"
    r"real\s+estate\s+agent|account\s+executive|business\s+development\s+manager"
    r")\b",
    re.I,
)
SENIOR_RE = re.compile(
    r"\b("
    r"senior|sr\.?|staff|principal|director|vp\b|vice\s+president|head\s+of|"
    r"ciso|chief\b|distinguished|iii\b|iv\b|architect|team\s+lead|tech\s+lead|"
    r"engineering\s+manager|l3\b|tier\s*3|senior\s+manager"
    r")\b",
    re.I,
)
VERY_HIGH_EXP_RE = re.compile(
    r"\b([5-9]|1[0-9])\+?\s*(?:years?|yrs?)\s+(?:of\s+)?(?:relevant\s+|work\s+|industry\s+|professional\s+)?experience\b",
    re.I,
)

# Boosters for Fresher Launchpad
INTERN_RE = re.compile(r"\b(intern|internship|trainee|apprentice|co-?op|fellowship|student)\b", re.I)
FRESHER_RE = re.compile(
    r"\b(fresher|entry[\s-]level|junior|jr\.?|new\s+grad|graduate|associate|no\s+experience|"
    r"0\s*[-–to]+\s*[123]\s*(?:years?|yrs?)|l1\b|tier\s*1|analyst\s*i\b|engineer\s*i\b|associate\s*i\b)\b",
    re.I,
)
TRAIN_RE = re.compile(
    r"\b(training\s+provided|will\s+train|on[\s-]the[\s-]job\s+training|paid\s+training|"
    r"no\s+prior\s+experience|freshers?\s+(?:welcome|can\s+apply|eligible)|open\s+to\s+freshers|"
    r"basic\s+(?:computer|linux|networking|troubleshooting)|mentorship|boot\s?camp|entry[\s-]level)\b",
    re.I,
)
LIGHT_SKILL_RE = re.compile(
    r"\b(help\s?desk|service\s?desk|desktop\s+support|technical\s+support|tech\s+support|"
    r"customer\s+support|it\s+support|l1\b|tier\s*1|noc\s+analyst|manual\s+qa|qa\s+trainee|"
    r"research\s+(?:intern|assistant|trainee)|ticketing|password\s+reset|documentation|"
    r"bug\s+triage|data\s+quality|trust\s*(?:&|and)\s*safety|it\s+assistant|"
    r"security\s+intern|soc\s+intern|soc\s+trainee|junior\s+it|support\s+associate)\b",
    re.I,
)
INDIA_RE = re.compile(
    r"\b(india|ind\b|kochi|cochin|kerala|trivandrum|thiruvananthapuram|bengaluru|bangalore|"
    r"hyderabad|chennai|pune|mumbai|noida|gurgaon|gurugram|delhi|ncr|kolkata|ahmedabad|"
    r"coimbatore|mohali|chandigarh|jaipur|indore|nagpur)\b",
    re.I,
)
REMOTE_RE = re.compile(
    r"\b(remote|work\s+from\s+home|wfh|worldwide|anywhere|global|apac|asia|telecommut\w*)\b",
    re.I,
)

# Discovery regexes for README lists
DISCOVERY_PATTERNS = [
    ("greenhouse", re.compile(r"https?://(?:boards|job-boards)(?:\.eu)?\.greenhouse\.io/([a-zA-Z0-9_-]{2,60})")),
    ("lever", re.compile(r"https?://jobs\.(?:eu\.)?lever\.co/([a-zA-Z0-9_-]{2,60})")),
    ("ashby", re.compile(r"https?://jobs\.ashbyhq\.com/([a-zA-Z0-9_.-]{2,60})")),
    ("workable", re.compile(r"https?://apply\.workable\.com/([a-zA-Z0-9_-]{2,60})")),
    ("recruitee", re.compile(r"https?://([a-zA-Z0-9_-]{2,50})\.recruitee\.com")),
    ("pinpoint", re.compile(r"https?://([a-zA-Z0-9_-]{2,50})\.pinpointhq\.com")),
    ("breezy", re.compile(r"https?://([a-zA-Z0-9_-]{2,50})\.breezy\.hr")),
    ("smartrecruiters", re.compile(r"https?://(?:jobs|careers)\.smartrecruiters\.com/([a-zA-Z0-9_-]{2,60})")),
]

CSV_BOARD_KEYWORDS = re.compile(
    r"(cyber|sec\b|security|infosec|cloud|net\b|network|soc|siem|threat|trust|privacy|"
    r"auth|identity|vuln|vpn|firewall|sentinel|crowd|snyk|wiz|razorpay|postman|browserstack|"
    r"freshworks|chargebee|swiggy|groww|cred|atlassian|twilio|gitlab|vercel|sentry|stripe|"
    r"datadog|cloudflare|mongodb|elastic|okta|bitwarden|zscaler|rubrik|support|tech|data|ai)",
    re.I,
)

# Budgets & rate-limit guards
REMOTIVE_INTERVAL_SEC = 6 * 3600    # Remotive advises max ~4 req/day
SERPAPI_MIN_INTERVAL_SEC = 8 * 3600 # 1 query x 2 pages every 8h = ~180 calls/month
SERPAPI_MONTHLY_CAP = 220           # Safety buffer under SerpApi free 250/month
NEW_WINDOW_SEC = 3.5 * 3600
MAX_STORED_JOBS = 3000
MAX_ATS_POLL_PER_RUN = 90
ATS_TIME_BUDGET_SEC = 480           # 8 min cap so GitHub Actions finishes comfortably
NEW_ALERT_CAP = 10                  # Prevent Discord spam on big bootstrap syncs

SERPAPI_QUERIES = [
    ("cybersecurity intern OR SOC analyst OR IT security fresher", "India"),
    ("IT help desk OR technical support OR L1 support fresher", "India"),
    ("cybersecurity research intern OR VAPT trainee OR AppSec", "India"),
    ("manual QA trainee OR junior IT associate OR customer support tech", "India"),
]


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def iso_now() -> str:
    return utc_now().isoformat(timespec="seconds").replace("+00:00", "Z")


def clean_text(raw: Any, limit: int = 2000) -> str:
    if not raw:
        return ""
    text = html.unescape(str(raw))
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:limit]


def safe_url(raw: Any) -> str:
    if not raw:
        return ""
    u = str(raw).strip()
    p = urllib.parse.urlparse(u)
    if p.scheme not in ("http", "https") or not p.netloc:
        return ""
    if p.netloc.lower() == "remoteok.com" and p.netloc != "remoteok.com":
        u = urllib.parse.urlunparse(p._replace(netloc="remoteok.com"))
    return u


def make_id(company: str, title: str, url: str) -> str:
    norm = re.sub(r"[^a-z0-9]+", " ", f"{company} {title}".lower()).strip()
    base = norm if len(norm) >= 6 else url.lower()
    return hashlib.sha1(base.encode("utf-8", errors="ignore")).hexdigest()[:16]


def fetch_bytes(
    url: str,
    headers: dict[str, str] | None = None,
    timeout: int = 20,
    method: str = "GET",
    body: bytes | None = None,
) -> tuple[int, bytes]:
    hdrs = {
        "User-Agent": USER_AGENT,
        "Accept": "application/json, application/xml, text/xml, text/plain, */*",
    }
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, b""
    except Exception:
        return 0, b""


def fetch_json(
    url: str,
    headers: dict[str, str] | None = None,
    timeout: int = 20,
    method: str = "GET",
    json_body: dict[str, Any] | None = None,
) -> tuple[int, Any]:
    body = None
    hdrs = dict(headers or {})
    if json_body is not None:
        body = json.dumps(json_body).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    st, data = fetch_bytes(url, headers=hdrs, timeout=timeout, method=method, body=body)
    if st != 200 or not data:
        return st, None
    try:
        return st, json.loads(data.decode("utf-8", errors="replace"))
    except Exception:
        return st, None


def classify(title: str, desc: str, location: str, allow_thin: bool = False) -> dict[str, Any] | None:
    t = title.strip()
    if not t or NOISE_RE.search(t) or SENIOR_RE.search(t):
        return None

    desc_head = desc[:2000]
    cat_cyber = bool(CYBER_RE.search(t))
    cat_support = bool(SUPPORT_IT_RE.search(t))
    cat_research = bool(RESEARCH_RE.search(t))
    is_generic_entry = bool(GENERIC_TECH_ENTRY_RE.search(t))

    # Description fallback so valid tech/security/support roles without exact title words pass
    if not (cat_cyber or cat_support or cat_research):
        if desc_head:
            if CYBER_RE.search(desc_head[:1000]) and (is_generic_entry or re.search(r"\b(engineer|analyst|specialist|developer|consultant)\b", t, re.I)):
                cat_cyber = True
            elif SUPPORT_IT_RE.search(desc_head[:1000]) and (is_generic_entry or re.search(r"\b(engineer|analyst|specialist|associate|representative|admin)\b", t, re.I)):
                cat_support = True
            elif RESEARCH_RE.search(desc_head[:1000]) and (is_generic_entry or re.search(r"\b(engineer|analyst|tester|research\w*)\b", t, re.I)):
                cat_research = True
        elif allow_thin and is_generic_entry:
            cat_support = True  # Thin Workday list row for intern/trainee/fresher

        if not (cat_cyber or cat_support or cat_research):
            return None

    is_intern = bool(INTERN_RE.search(t))
    is_fresher_title = bool(FRESHER_RE.search(t))
    very_high_exp = bool(VERY_HIGH_EXP_RE.search(desc_head))

    # Only drop 5+ yr mandatory roles unless title explicitly says intern/trainee/fresher/junior
    if very_high_exp and not (is_intern or is_fresher_title):
        return None

    if cat_cyber:
        category = "cyber"
    elif cat_research:
        category = "research"
    else:
        category = "it_support"

    tier = "intern" if is_intern else ("fresher" if (is_fresher_title or TRAIN_RE.search(desc_head)) else "early")
    loc_text = f"{location} {t}"
    is_india = bool(INDIA_RE.search(loc_text))
    is_remote = bool(REMOTE_RE.search(loc_text))
    india_or_remote = is_india or is_remote

    score = 0
    reasons: list[str] = []
    if is_intern:
        score += 35
        reasons.append("Intern / Trainee")
    if is_fresher_title:
        score += 30
        reasons.append("Entry / 0–3 yr")
    if TRAIN_RE.search(desc_head):
        score += 20
        reasons.append("Training / Entry")
    if LIGHT_SKILL_RE.search(f"{t} {desc_head[:500]}"):
        score += 25
        reasons.append("Low-Barrier / L1")
    if cat_support:
        score += 15
        reasons.append("Help Desk / Support")
    if cat_research:
        score += 15
        reasons.append("Research / QA")
    if not very_high_exp:
        score += 10
    if is_india:
        score += 20
        reasons.append("India")
    elif is_remote:
        score += 10
        reasons.append("Remote")

    score = min(100, score)
    is_launchpad = score >= 40 or is_intern or is_fresher_title or bool(LIGHT_SKILL_RE.search(t))

    return {
        "category": category,
        "tier": tier,
        "is_india": is_india,
        "is_remote": is_remote,
        "india_or_remote": india_or_remote,
        "launchpad": is_launchpad,
        "land_score": score,
        "reasons": reasons[:4],
    }


def make_job(
    *,
    feed: str,
    source: str,
    source_name: str,
    source_url: str,
    company: str,
    title: str,
    location: str,
    url: str,
    posted: str = "",
    desc: str = "",
    salary: str = "",
    store_snippet: bool = True,
    allow_thin: bool = False,
) -> dict[str, Any] | None:
    title_c = clean_text(title, 200)
    company_c = clean_text(company, 120) or "Unknown"
    loc_c = clean_text(location, 160) or "Unspecified"
    desc_c = clean_text(desc, 2200)
    clean_u = safe_url(url)
    clean_su = safe_url(source_url) or clean_u
    if not title_c or not clean_u:
        return None
    cls = classify(title_c, desc_c, loc_c, allow_thin=allow_thin)
    if not cls:
        return None
    snippet = desc_c[:220] if store_snippet else ""
    return {
        "id": make_id(company_c, title_c, clean_u),
        "feed": feed,
        "source": source,
        "source_name": source_name,
        "source_url": clean_su,
        "company": company_c,
        "title": title_c,
        "location": loc_c,
        "url": clean_u,
        "posted": str(posted or "")[:40],
        "salary": clean_text(salary, 80),
        "snippet": snippet,
        **cls,
    }


def load_ats_registry() -> tuple[dict[str, Any], list[dict[str, Any]]]:
    raw_doc: dict[str, Any] = {}
    entries: list[dict[str, Any]] = []
    if ATS_PATH.exists():
        try:
            loaded = json.loads(ATS_PATH.read_text(encoding="utf-8"))
            if isinstance(loaded, list):
                entries = [x for x in loaded if isinstance(x, dict)]
                raw_doc = {"boards": entries, "_key": "boards"}
            elif isinstance(loaded, dict):
                raw_doc = dict(loaded)
                for key in ("boards", "companies", "entries", "ats"):
                    val = loaded.get(key)
                    if isinstance(val, list) and val:
                        entries = [x for x in val if isinstance(x, dict)]
                        raw_doc["_key"] = key
                        break
        except Exception:
            raw_doc = {}

    # Always merge SEED_BOARDS into registry so verified companies are never missing
    seen = set()
    for e in entries:
        nb = normalize_board(e)
        if nb:
            seen.add((nb[0], nb[1].lower()))
    for sb in SEED_BOARDS:
        key = (sb["ats"], sb["slug"].lower())
        if key not in seen:
            entries.insert(0, dict(sb))
            seen.add(key)

    if "_key" not in raw_doc:
        raw_doc["_key"] = "boards"
    return raw_doc, entries


def save_ats_registry(raw_doc: dict[str, Any], entries: list[dict[str, Any]]) -> None:
    key = raw_doc.pop("_key", "boards")
    if not isinstance(raw_doc, dict):
        raw_doc = {}
    raw_doc[key] = entries
    raw_doc["updated_at"] = iso_now()
    ATS_PATH.write_text(json.dumps(raw_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def normalize_board(b: dict[str, Any]) -> tuple[str, str, str] | None:
    ats = str(b.get("ats") or b.get("provider") or b.get("platform") or "").lower().strip()
    slug = str(b.get("slug") or b.get("token") or b.get("board") or b.get("url") or b.get("board_url") or "").strip()
    company = str(b.get("company") or b.get("company_name") or b.get("name") or slug).strip()
    if not ats or not slug:
        return None
    if ats == "workday":
        ref = str(b.get("api_url") or b.get("board_url") or b.get("url") or slug).strip()
        return ats, ref, company
    return ats, slug, company


def parse_workday_ref(ref: str) -> tuple[str, str, str] | None:
    m = re.search(r"https?://([^./]+)\.(wd\d+)\.myworkdayjobs\.com/(?:wday/cxs/[^/]+/|([a-z]{2}-[A-Z]{2}/))?([^/?#]+)", ref, re.I)
    if m:
        return m.group(1), m.group(2), m.group(4)
    parts = [p for p in re.split(r"[|/]", ref.strip()) if p]
    if len(parts) == 3 and parts[1].lower().startswith("wd"):
        return parts[0], parts[1].lower(), parts[2]
    return None


def poll_one_ats(ats: str, slug: str, company: str) -> tuple[int, list[dict[str, Any]]]:
    """Return (http_status_like, jobs). 200 means succeeded; 429 signals backoff."""
    out: list[dict[str, Any]] = []
    if ats == "greenhouse":
        st, data = fetch_json(f"https://boards-api.greenhouse.io/v1/boards/{urllib.parse.quote(slug)}/jobs?content=true")
        if st != 200 or not isinstance(data, dict):
            return st, []
        for j in data.get("jobs") or []:
            loc = (j.get("location") or {}).get("name") if isinstance(j.get("location"), dict) else ""
            rec = make_job(
                feed="ats", source=f"ats:greenhouse:{slug}", source_name=f"Greenhouse ({company})",
                source_url=j.get("absolute_url") or f"https://boards.greenhouse.io/{slug}",
                company=company, title=j.get("title") or "", location=loc or "",
                url=j.get("absolute_url") or "", posted=j.get("updated_at") or "",
                desc=j.get("content") or "",
            )
            if rec:
                out.append(rec)
        return 200, out

    if ats == "lever":
        st, data = fetch_json(f"https://api.lever.co/v0/postings/{urllib.parse.quote(slug)}?mode=json")
        if st != 200 or not isinstance(data, list):
            return st, []
        for j in data:
            cats = j.get("categories") or {}
            loc = cats.get("location") if isinstance(cats, dict) else ""
            ts = j.get("createdAt")
            posted = dt.datetime.fromtimestamp(ts / 1000, dt.timezone.utc).isoformat().replace("+00:00", "Z") if isinstance(ts, (int, float)) else ""
            rec = make_job(
                feed="ats", source=f"ats:lever:{slug}", source_name=f"Lever ({company})",
                source_url=j.get("hostedUrl") or f"https://jobs.lever.co/{slug}",
                company=company, title=j.get("text") or "", location=loc or "",
                url=j.get("hostedUrl") or j.get("applyUrl") or "", posted=posted,
                desc=f"{j.get('descriptionPlain') or ''} {j.get('additionalPlain') or ''}",
            )
            if rec:
                out.append(rec)
        return 200, out

    if ats == "ashby":
        st, data = fetch_json(f"https://api.ashbyhq.com/posting-api/job-board/{urllib.parse.quote(slug)}")
        if st != 200 or not isinstance(data, dict):
            return st, []
        for j in data.get("jobs") or []:
            loc = j.get("location") or ""
            if j.get("isRemote"):
                loc = f"{loc} (Remote)".strip()
            rec = make_job(
                feed="ats", source=f"ats:ashby:{slug}", source_name=f"Ashby ({company})",
                source_url=j.get("jobUrl") or f"https://jobs.ashbyhq.com/{slug}",
                company=company, title=j.get("title") or "", location=loc or "Remote",
                url=j.get("jobUrl") or j.get("applyUrl") or "", posted=j.get("publishedAt") or "",
                desc=j.get("descriptionPlain") or j.get("descriptionHtml") or "",
            )
            if rec:
                out.append(rec)
        return 200, out

    if ats == "smartrecruiters":
        st, data = fetch_json(f"https://api.smartrecruiters.com/v1/companies/{urllib.parse.quote(slug)}/postings?limit=100")
        if st != 200 or not isinstance(data, dict):
            return st, []
        for j in data.get("content") or []:
            loc_obj = j.get("location") or {}
            loc = ", ".join(str(x) for x in (loc_obj.get("city"), loc_obj.get("country")) if x)
            if loc_obj.get("remote"):
                loc = f"{loc} (Remote)".strip()
            jid = j.get("id") or ""
            u = f"https://jobs.smartrecruiters.com/{slug}/{jid}" if jid else f"https://jobs.smartrecruiters.com/{slug}"
            rec = make_job(
                feed="ats", source=f"ats:smartrecruiters:{slug}", source_name=f"SmartRecruiters ({company})",
                source_url=u, company=company, title=j.get("name") or "",
                location=loc or "", url=u, posted=j.get("releasedDate") or "",
                desc=(j.get("department") or {}).get("label") or "", allow_thin=True,
            )
            if rec:
                out.append(rec)
        return 200, out

    if ats == "recruitee":
        st, data = fetch_json(f"https://{slug}.recruitee.com/api/offers/")
        if st != 200 or not isinstance(data, dict):
            return st, []
        for j in data.get("offers") or []:
            loc = j.get("location") or ("Remote" if j.get("remote") else "")
            rec = make_job(
                feed="ats", source=f"ats:recruitee:{slug}", source_name=f"Recruitee ({company})",
                source_url=j.get("careers_url") or f"https://{slug}.recruitee.com",
                company=company, title=j.get("title") or "", location=loc,
                url=j.get("careers_apply_url") or j.get("careers_url") or "",
                posted=j.get("published_at") or "", desc=j.get("description") or "",
            )
            if rec:
                out.append(rec)
        return 200, out

    if ats == "workable":
        st, data = fetch_json(f"https://apply.workable.com/api/v1/widget/accounts/{urllib.parse.quote(slug)}?details=true")
        if st != 200 or not isinstance(data, dict):
            return st, []
        for j in data.get("jobs") or []:
            loc = ", ".join(x for x in (j.get("city"), j.get("country")) if x) or ("Remote" if j.get("telecommuting") else "")
            rec = make_job(
                feed="ats", source=f"ats:workable:{slug}", source_name=f"Workable ({company})",
                source_url=j.get("url") or f"https://apply.workable.com/{slug}/",
                company=company, title=j.get("title") or "", location=loc,
                url=j.get("application_url") or j.get("url") or "",
                posted=j.get("published_on") or "", desc=j.get("description") or "",
            )
            if rec:
                out.append(rec)
        return 200, out

    if ats == "pinpoint":
        st, data = fetch_json(f"https://{slug}.pinpointhq.com/postings.json")
        if st != 200 or not isinstance(data, dict):
            return st, []
        for j in data.get("data") or []:
            loc = (j.get("location") or {}).get("name") if isinstance(j.get("location"), dict) else ""
            rec = make_job(
                feed="ats", source=f"ats:pinpoint:{slug}", source_name=f"Pinpoint ({company})",
                source_url=j.get("url") or f"https://{slug}.pinpointhq.com",
                company=company, title=j.get("title") or "", location=loc or "",
                url=j.get("url") or "", desc=j.get("description") or "",
            )
            if rec:
                out.append(rec)
        return 200, out

    if ats == "breezy":
        st, data = fetch_json(f"https://{slug}.breezy.hr/json?verbose=true")
        if st != 200 or not isinstance(data, list):
            return st, []
        for j in data:
            loc_obj = j.get("location") or {}
            loc = loc_obj.get("name") if isinstance(loc_obj, dict) else str(loc_obj)
            rec = make_job(
                feed="ats", source=f"ats:breezy:{slug}", source_name=f"Breezy ({company})",
                source_url=j.get("url") or f"https://{slug}.breezy.hr",
                company=company, title=j.get("name") or "", location=loc or "",
                url=j.get("url") or "", posted=j.get("published_date") or "",
                desc=j.get("description") or "",
            )
            if rec:
                out.append(rec)
        return 200, out

    if ats == "bamboohr":
        st, data = fetch_json(f"https://{slug}.bamboohr.com/careers/list", headers={"Accept": "application/json"})
        if st != 200 or not isinstance(data, dict):
            return st, []
        for j in data.get("result") or []:
            jid = j.get("id")
            loc_obj = j.get("location") or {}
            loc = ", ".join(x for x in (loc_obj.get("city"), loc_obj.get("state")) if x) if isinstance(loc_obj, dict) else str(loc_obj)
            u = f"https://{slug}.bamboohr.com/careers/{jid}" if jid else f"https://{slug}.bamboohr.com/careers"
            rec = make_job(
                feed="ats", source=f"ats:bamboohr:{slug}", source_name=f"BambooHR ({company})",
                source_url=u, company=company, title=j.get("jobOpeningName") or "",
                location=loc, url=u, desc=j.get("departmentLabel") or "", allow_thin=True,
            )
            if rec:
                out.append(rec)
        return 200, out

    if ats == "rippling":
        st, data = fetch_json(f"https://api.rippling.com/platform/api/ats/v1/board/{urllib.parse.quote(slug)}/jobs")
        if st != 200 or not isinstance(data, list):
            return st, []
        for j in data:
            loc = (j.get("workLocation") or {}).get("label") if isinstance(j.get("workLocation"), dict) else str(j.get("workLocation") or "")
            rec = make_job(
                feed="ats", source=f"ats:rippling:{slug}", source_name=f"Rippling ({company})",
                source_url=j.get("url") or f"https://ats.rippling.com/{slug}/jobs",
                company=company, title=j.get("name") or "", location=loc,
                url=j.get("url") or "", allow_thin=True,
            )
            if rec:
                out.append(rec)
        return 200, out

    if ats == "personio":
        st, raw = fetch_bytes(f"https://{slug}.jobs.personio.de/xml?language=en")
        if st != 200 or not raw:
            return st, []
        try:
            root = ET.fromstring(raw)
        except Exception:
            return 0, []
        for pos in root.findall(".//position"):
            pid = pos.findtext("id") or ""
            u = f"https://{slug}.jobs.personio.de/job/{pid}" if pid else f"https://{slug}.jobs.personio.de"
            rec = make_job(
                feed="ats", source=f"ats:personio:{slug}", source_name=f"Personio ({company})",
                source_url=u, company=company, title=pos.findtext("name") or "",
                location=pos.findtext("office") or "", url=u,
                posted=pos.findtext("createdAt") or "",
                desc=pos.findtext("jobDescriptions/jobDescription/value") or "",
            )
            if rec:
                out.append(rec)
        return 200, out

    if ats == "teamtailor":
        st, raw = fetch_bytes(f"https://{slug}.teamtailor.com/jobs.rss")
        if st != 200 or not raw:
            return st, []
        try:
            root = ET.fromstring(raw)
        except Exception:
            return 0, []
        for item in root.iter("item"):
            link = item.findtext("link") or ""
            rec = make_job(
                feed="ats", source=f"ats:teamtailor:{slug}", source_name=f"Teamtailor ({company})",
                source_url=link or f"https://{slug}.teamtailor.com",
                company=company, title=item.findtext("title") or "",
                location="", url=link, posted=item.findtext("pubDate") or "",
                desc=item.findtext("description") or "",
            )
            if rec:
                out.append(rec)
        return 200, out

    if ats == "workday":
        parsed = parse_workday_ref(slug)
        if not parsed:
            return 0, []
        tenant, wd, site = parsed
        api_url = f"https://{tenant}.{wd}.myworkdayjobs.com/wday/cxs/{tenant}/{site}/jobs"
        board_base = f"https://{tenant}.{wd}.myworkdayjobs.com/{site}"
        offset = 0
        total_reported = None
        for page_i in range(10):  # max 200 postings per Workday board per run
            st, data = fetch_json(
                api_url,
                method="POST",
                json_body={"appliedFacets": {}, "limit": 20, "offset": offset, "searchText": ""},
            )
            if st != 200 or not isinstance(data, dict):
                return (200 if page_i > 0 else st), out
            if page_i == 0:
                total_reported = int(data.get("total") or 0)
            rows = data.get("jobPostings") or []
            if not rows:
                break
            for j in rows:
                ep = str(j.get("externalPath") or "")
                jurl = f"https://{tenant}.{wd}.myworkdayjobs.com{ep}" if ep.startswith("/") else board_base
                rec = make_job(
                    feed="ats", source=f"ats:workday:{tenant}:{site}", source_name=f"Workday ({company})",
                    source_url=board_base, company=company, title=j.get("title") or "",
                    location=j.get("locationsText") or "", url=jurl,
                    posted=j.get("postedOn") or "", desc="", allow_thin=True,
                )
                if rec:
                    out.append(rec)
            offset += 20
            if total_reported and offset >= total_reported:
                break
            time.sleep(0.35)
        return 200, out

    return 0, []


def discover_new_ats(existing_entries: list[dict[str, Any]], max_new: int = 25) -> tuple[list[dict[str, Any]], int]:
    """Pull verified ATS boards from awesome-direct-ats-companies, storesignalhq/ats-job-boards, and GitHub search."""
    known = set()
    for e in existing_entries:
        nb = normalize_board(e)
        if nb:
            known.add((nb[0], nb[1].lower()))

    token = os.environ.get("GITHUB_TOKEN", "").strip()
    gh_hdrs = {"Accept": "application/vnd.github+json"}
    raw_hdrs = {"Accept": "application/vnd.github.raw+json"}
    if token:
        gh_hdrs["Authorization"] = f"Bearer {token}"
        raw_hdrs["Authorization"] = f"Bearer {token}"

    candidates: list[tuple[str, str, str]] = []
    seen_cand: set[tuple[str, str]] = set()

    def add_cand(ats: str, slug: str, comp: str = "") -> None:
        sl = slug.strip("/.").lower()
        if not sl or sl in ("embed", "api", "jobs", "careers", "www", "apply", "app", "help", "search"):
            return
        if ats not in SUPPORTED_ATS or ats == "workday":
            return
        key = (ats, sl)
        if key not in known and key not in seen_cand:
            seen_cand.add(key)
            candidates.append((ats, sl, comp or sl.replace("-", " ").title()))

    # 1. Curated Cybersecurity/Cloud/Tech directory (zeroghostjobs/awesome-direct-ats-companies)
    st_r, readme_bytes = fetch_bytes(
        "https://api.github.com/repos/zeroghostjobs/awesome-direct-ats-companies/readme",
        headers=raw_hdrs,
        timeout=15,
    )
    if st_r == 200 and readme_bytes:
        txt = readme_bytes.decode("utf-8", errors="ignore")
        for ats, pat in DISCOVERY_PATTERNS:
            for m in pat.finditer(txt):
                add_cand(ats, m.group(1))

    # 2. Open 31,647-board CSV (storesignalhq/ats-job-boards) filtered to security/tech/support names
    st_m, repo_meta = fetch_json("https://api.github.com/repos/storesignalhq/ats-job-boards", headers=gh_hdrs, timeout=15)
    if st_m == 200 and isinstance(repo_meta, dict) and len(candidates) < max_new * 3:
        branch = repo_meta.get("default_branch") or "main"
        st_c, csv_bytes = fetch_bytes(
            f"https://raw.githubusercontent.com/storesignalhq/ats-job-boards/{branch}/boards.csv",
            timeout=25,
        )
        if st_c == 200 and csv_bytes:
            try:
                reader = csv.DictReader(io.StringIO(csv_bytes.decode("utf-8", errors="ignore")))
                for row in reader:
                    ats = (row.get("ats") or "").strip().lower()
                    if ats not in ("greenhouse", "lever", "ashby", "smartrecruiters", "recruitee", "pinpoint"):
                        continue
                    comp = (row.get("company_name") or "").strip()
                    slug = (row.get("slug") or "").strip()
                    try:
                        open_n = int(row.get("open_jobs") or 0)
                    except Exception:
                        open_n = 0
                    if open_n >= 5 and CSV_BOARD_KEYWORDS.search(f"{comp} {slug}"):
                        add_cand(ats, slug, comp)
                    if len(candidates) >= max_new * 4:
                        break
            except Exception:
                pass

    # 3. GitHub README search for fresh security / IT support internship lists
    if len(candidates) < max_new * 2:
        for q in (
            "cybersecurity intern greenhouse in:readme",
            "infosec internships lever OR ashby in:readme",
            "IT support helpdesk intern greenhouse OR lever in:readme",
        ):
            qs = urllib.parse.urlencode({"q": q, "sort": "updated", "per_page": 3})
            st, data = fetch_json(f"https://api.github.com/search/repositories?{qs}", headers=gh_hdrs)
            if st != 200 or not isinstance(data, dict):
                continue
            for repo in data.get("items") or []:
                full = repo.get("full_name") or ""
                if not full:
                    continue
                rs, raw = fetch_bytes(
                    f"https://api.github.com/repos/{full}/readme",
                    headers=raw_hdrs,
                    timeout=12,
                )
                if rs != 200 or not raw:
                    continue
                txt = raw.decode("utf-8", errors="ignore")
                for ats, pat in DISCOVERY_PATTERNS:
                    for m in pat.finditer(txt):
                        add_cand(ats, m.group(1))
            time.sleep(0.6)

    added = 0
    for ats, slug, comp in candidates[: max_new * 2]:
        if added >= max_new:
            break
        existing_entries.append({
            "ats": ats,
            "slug": slug,
            "company": comp,
            "origin": "discovered",
            "added_at": iso_now(),
        })
        known.add((ats, slug))
        added += 1
    return existing_entries, added


def fetch_himalayas() -> tuple[bool, list[dict[str, Any]], str]:
    key = os.environ.get("HIMALAYAS_API_KEY", "").strip()
    hdrs = {"Authorization": f"Bearer {key}"} if key else {}
    out: list[dict[str, Any]] = []
    ok_any = False
    scanned = 0
    queries = ("cybersecurity", "security", "help desk", "technical support", "IT support", "QA", "research intern")
    for q in queries:
        for page in range(1, 5):  # Stop early when page returns no jobs
            qs = urllib.parse.urlencode({"q": q, "ai_training": "hide", "sort": "recent", "page": page})
            st, data = fetch_json(f"https://himalayas.app/jobs/api/search?{qs}", headers=hdrs)
            if st == 429:
                return ok_any, out, f"rate-limited (429, {scanned} scanned)"
            if st != 200 or not isinstance(data, dict):
                break
            ok_any = True
            jobs = data.get("jobs") or []
            if not jobs:
                break
            scanned += len(jobs)
            for j in jobs:
                if not isinstance(j, dict):
                    continue
                locs = j.get("locationRestrictions") or []
                loc_str = ", ".join(str(x) for x in locs if x) if isinstance(locs, list) else str(locs)
                sal = ""
                if j.get("minSalary") or j.get("maxSalary"):
                    sal = f"{j.get('currency') or ''} {j.get('minSalary') or ''}-{j.get('maxSalary') or ''}".strip(" -")
                rec = make_job(
                    feed="radar", source="himalayas", source_name="Himalayas",
                    source_url=j.get("guid") or "https://himalayas.app/jobs",
                    company=j.get("companyName") or "", title=j.get("title") or "",
                    location=loc_str or "Remote",
                    url=j.get("applicationLink") or j.get("guid") or "",
                    posted=str(j.get("pubDate") or ""),
                    desc=j.get("excerpt") or j.get("description") or "", salary=sal,
                )
                if rec:
                    out.append(rec)
            time.sleep(0.6)
    return ok_any, out, f"ok ({scanned} scanned)" if ok_any else "unreachable"


def fetch_jobicy() -> tuple[bool, list[dict[str, Any]], str]:
    out: list[dict[str, Any]] = []
    ok_any = False
    scanned = 0
    # Pull targeted industries + entry/junior + broad feed with cursor pagination
    slices = [
        {"count": 100, "industry": "cybersecurity"},
        {"count": 100, "industry": "technical-support"},
        {"count": 100, "level": "entry-level,junior"},
        {"count": 100},
    ]
    for base_params in slices:
        cursor = None
        for _ in range(3):
            params = dict(base_params)
            if cursor:
                params["cursor"] = cursor
            st, data = fetch_json("https://jobicy.com/api/v2/remote-jobs?" + urllib.parse.urlencode(params))
            if st == 429:
                return ok_any, out, f"rate-limited (429, {scanned} scanned)"
            if st != 200 or not isinstance(data, dict):
                break
            ok_any = True
            jobs = data.get("jobs") or []
            if not jobs:
                break
            scanned += len(jobs)
            for j in jobs:
                if not isinstance(j, dict):
                    continue
                sal = ""
                smin = j.get("annualSalaryMin") or j.get("salaryMin") or ""
                smax = j.get("annualSalaryMax") or j.get("salaryMax") or ""
                if smin or smax:
                    sal = f"{j.get('salaryCurrency') or ''} {smin}-{smax}".strip(" -")
                rec = make_job(
                    feed="radar", source="jobicy", source_name="Jobicy",
                    source_url=j.get("url") or "https://jobicy.com",
                    company=j.get("companyName") or "", title=j.get("jobTitle") or "",
                    location=j.get("jobGeo") or "Remote", url=j.get("url") or "",
                    posted=j.get("pubDate") or "",
                    desc=f"{j.get('jobIndustry') or ''} {j.get('jobLevel') or ''} {j.get('jobDescription') or j.get('jobExcerpt') or ''}",
                    salary=sal,
                )
                if rec:
                    out.append(rec)
            cursor = data.get("nextCursor")
            if not cursor:
                break
            time.sleep(0.5)
    return ok_any, out, f"ok ({scanned} scanned)" if ok_any else "unreachable"


def fetch_remoteok() -> tuple[bool, list[dict[str, Any]], str]:
    st, data = fetch_json("https://remoteok.com/api")
    if st != 200 or not isinstance(data, list):
        return False, [], f"http {st}"
    out: list[dict[str, Any]] = []
    scanned = 0
    for j in data:
        if not isinstance(j, dict) or not j.get("position"):
            continue
        scanned += 1
        tags = " ".join(str(t) for t in (j.get("tags") or []))
        sal = ""
        smin, smax = j.get("salary_min") or 0, j.get("salary_max") or 0
        if smin or smax:
            sal = f"${smin}-${smax}" if (smin and smax) else f"${smin or smax}"
        rec = make_job(
            feed="radar", source="remoteok", source_name="Remote OK",
            source_url=j.get("url") or "https://remoteok.com",
            company=j.get("company") or "", title=j.get("position") or "",
            location=j.get("location") or "Remote",
            url=j.get("url") or j.get("apply_url") or "",
            posted=j.get("date") or "", desc=f"{tags} {j.get('description') or ''}",
            salary=sal, store_snippet=False,  # Do not store Remote OK posting text
        )
        if rec:
            out.append(rec)
    return True, out, f"ok ({scanned} scanned)"


def fetch_workingnomads() -> tuple[bool, list[dict[str, Any]], str]:
    st, data = fetch_json("https://www.workingnomads.com/api/exposed_jobs/")
    if st != 200 or not isinstance(data, list):
        return False, [], f"http {st}"
    out: list[dict[str, Any]] = []
    for j in data:
        if not isinstance(j, dict):
            continue
        tags = j.get("tags") or ""
        if isinstance(tags, list):
            tags = " ".join(str(t) for t in tags)
        rec = make_job(
            feed="radar", source="workingnomads", source_name="Working Nomads",
            source_url=j.get("url") or "https://www.workingnomads.com",
            company=j.get("company_name") or "", title=j.get("title") or "",
            location=j.get("location") or "Remote", url=j.get("url") or "",
            posted=j.get("pub_date") or "",
            desc=f"{j.get('category_name') or ''} {tags} {j.get('description') or ''}",
        )
        if rec:
            out.append(rec)
    return True, out, f"ok ({len(data)} scanned)"


def fetch_arbeitnow() -> tuple[bool, list[dict[str, Any]], str]:
    out: list[dict[str, Any]] = []
    scanned = 0
    ok_any = False
    for page in range(1, 7):
        st, data = fetch_json(f"https://www.arbeitnow.com/api/job-board-api?page={page}")
        if st != 200 or not isinstance(data, dict):
            break
        ok_any = True
        rows = data.get("data") or []
        if not rows:
            break
        scanned += len(rows)
        for j in rows:
            if not isinstance(j, dict):
                continue
            loc = j.get("location") or ""
            if j.get("remote"):
                loc = f"{loc} (Remote)".strip()
            posted = ""
            if isinstance(j.get("created_at"), (int, float)):
                posted = dt.datetime.fromtimestamp(j["created_at"], dt.timezone.utc).isoformat().replace("+00:00", "Z")
            rec = make_job(
                feed="radar", source="arbeitnow", source_name="Arbeitnow",
                source_url=j.get("url") or "https://www.arbeitnow.com",
                company=j.get("company_name") or "", title=j.get("title") or "",
                location=loc or "Europe / Remote", url=j.get("url") or "",
                posted=posted, desc=j.get("description") or "",
            )
            if rec:
                out.append(rec)
        time.sleep(0.5)
    return ok_any, out, f"ok ({scanned} scanned)" if ok_any else "unreachable"


def fetch_themuse() -> tuple[bool, list[dict[str, Any]], str]:
    out: list[dict[str, Any]] = []
    scanned = 0
    ok_any = False
    for page in range(1, 9):
        st, data = fetch_json(f"https://www.themuse.com/api/public/jobs?page={page}")
        if st != 200 or not isinstance(data, dict):
            break
        ok_any = True
        rows = data.get("results") or []
        if not rows:
            break
        scanned += len(rows)
        for j in rows:
            if not isinstance(j, dict):
                continue
            locs = [str(l.get("name") or "") for l in (j.get("locations") or []) if isinstance(l, dict)]
            cats = " ".join(str(c.get("name") or "") for c in (j.get("categories") or []) if isinstance(c, dict))
            lvls = " ".join(str(lv.get("name") or "") for lv in (j.get("levels") or []) if isinstance(lv, dict))
            refs = j.get("refs") or {}
            comp = (j.get("company") or {}).get("name") if isinstance(j.get("company"), dict) else ""
            rec = make_job(
                feed="radar", source="themuse", source_name="The Muse",
                source_url=refs.get("landing_page") or "https://www.themuse.com/jobs",
                company=comp or "", title=j.get("name") or "",
                location=", ".join(x for x in locs if x) or "Unspecified",
                url=refs.get("landing_page") or "",
                posted=j.get("publication_date") or "",
                desc=f"{cats} {lvls} {j.get('contents') or ''}",
            )
            if rec:
                out.append(rec)
        time.sleep(0.4)
    return ok_any, out, f"ok ({scanned} scanned)" if ok_any else "unreachable"


def fetch_wwr() -> tuple[bool, list[dict[str, Any]], str]:
    st, raw = fetch_bytes("https://weworkremotely.com/remote-jobs.rss")
    if st != 200 or not raw:
        return False, [], f"http {st}"
    try:
        root = ET.fromstring(raw)
    except Exception:
        return False, [], "xml parse error"
    out: list[dict[str, Any]] = []
    scanned = 0
    for item in root.iter("item"):
        scanned += 1
        rt = item.findtext("title") or ""
        comp, sep, title = rt.partition(": ")
        if not sep:
            comp, title = "We Work Remotely", rt
        link = item.findtext("link") or ""
        rec = make_job(
            feed="radar", source="weworkremotely", source_name="We Work Remotely",
            source_url=link or "https://weworkremotely.com",
            company=comp, title=title, location=item.findtext("region") or "Remote",
            url=link, posted=item.findtext("pubDate") or "",
            desc=item.findtext("description") or "",
        )
        if rec:
            out.append(rec)
    return True, out, f"ok ({scanned} scanned)"


def fetch_remotive_throttled(meta: dict[str, Any]) -> tuple[bool, list[dict[str, Any]], str, float]:
    last_ts = float(meta.get("remotive_last_fetch") or 0)
    now_ts = time.time()
    if last_ts and (now_ts - last_ts) < REMOTIVE_INTERVAL_SEC:
        mins = int((REMOTIVE_INTERVAL_SEC - (now_ts - last_ts)) // 60)
        return False, [], f"throttled (next fetch in {mins}m)", last_ts
    st, data = fetch_json("https://remotive.com/api/remote-jobs")
    if st != 200 or not isinstance(data, dict):
        return False, [], f"http {st}", last_ts
    jobs = data.get("jobs") or []
    out: list[dict[str, Any]] = []
    for j in jobs:
        if not isinstance(j, dict):
            continue
        rec = make_job(
            feed="radar", source="remotive", source_name="Remotive",
            source_url=j.get("url") or "https://remotive.com",
            company=j.get("company_name") or "", title=j.get("title") or "",
            location=j.get("candidate_required_location") or "Remote",
            url=j.get("url") or "", posted=j.get("publication_date") or "",
            desc=f"{j.get('category') or ''} {j.get('description') or ''}",
            salary=j.get("salary") or "",
        )
        if rec:
            out.append(rec)
    return True, out, f"ok ({len(jobs)} scanned)", now_ts


def fetch_hn_hiring() -> tuple[bool, list[dict[str, Any]], str]:
    qs = urllib.parse.urlencode({"query": "Ask HN: Who is hiring?", "tags": "story", "hitsPerPage": 5})
    st, sd = fetch_json(f"https://hn.algolia.com/api/v1/search_by_date?{qs}")
    if st != 200 or not isinstance(sd, dict):
        return False, [], f"http {st}"
    sid, stitle = None, ""
    for hit in sd.get("hits") or []:
        t = hit.get("title") or ""
        if t.lower().startswith("ask hn: who is hiring?"):
            sid, stitle = hit.get("objectID"), t
            break
    if not sid:
        return False, [], "no active thread"

    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    scanned = 0
    for kw in ("security", "SOC", "support", "helpdesk", "intern", "junior", "QA", "research"):
        qc = urllib.parse.urlencode({"query": kw, "tags": f"comment,story_{sid}", "hitsPerPage": 40})
        cs, cd = fetch_json(f"https://hn.algolia.com/api/v1/search_by_date?{qc}")
        if cs != 200 or not isinstance(cd, dict):
            continue
        for hit in cd.get("hits") or []:
            oid = str(hit.get("objectID") or "")
            if not oid or oid in seen:
                continue
            seen.add(oid)
            scanned += 1
            raw_html = html.unescape(hit.get("comment_text") or "")
            text = clean_text(raw_html, 1600)
            if not text:
                continue
            company = (text.split("|")[0].strip() if "|" in text else text[:70])[:80]
            m_url = re.search(r"https?://[^\s<>\"]+", raw_html)
            apply_u = m_url.group(0).rstrip(".,);") if m_url else f"https://news.ycombinator.com/item?id={oid}"
            hn_u = f"https://news.ycombinator.com/item?id={oid}"
            rec = make_job(
                feed="radar", source="hackernews",
                source_name=f"HN ({stitle.replace('Ask HN: ', '')})",
                source_url=hn_u, company=company, title=text[:140],
                location="Remote / Global (check post)", url=apply_u,
                posted=hit.get("created_at") or "", desc=text,
            )
            if rec:
                out.append(rec)
        time.sleep(0.35)
    return True, out, f"ok ({scanned} comments scanned)"


def fetch_serpapi_google_jobs(
    meta: dict[str, Any],
    existing_gj_count: int,
) -> tuple[bool, list[dict[str, Any]], str, dict[str, Any]]:
    api_key = os.environ.get("SERPAPI_KEY", "").strip()
    month = utc_now().strftime("%Y-%m")
    state = {
        "serpapi_month": month,
        "serpapi_calls_month": int(meta.get("serpapi_calls_month") or 0) if meta.get("serpapi_month") == month else 0,
        "serpapi_last_fetch": float(meta.get("serpapi_last_fetch") or 0),
        "serpapi_q_idx": int(meta.get("serpapi_q_idx") or 0),
    }
    if not api_key:
        return False, [], "skipped (no SERPAPI_KEY secret)", state
    if state["serpapi_calls_month"] >= SERPAPI_MONTHLY_CAP:
        return False, [], f"quota-capped ({state['serpapi_calls_month']}/{SERPAPI_MONTHLY_CAP})", state

    # Bootstrap once across all 4 queries if fewer than 20 Google Jobs are stored yet
    bootstrap = existing_gj_count < 20 and state["serpapi_calls_month"] < 16
    if not bootstrap and state["serpapi_last_fetch"] and (time.time() - state["serpapi_last_fetch"]) < SERPAPI_MIN_INTERVAL_SEC:
        mins = int((SERPAPI_MIN_INTERVAL_SEC - (time.time() - state["serpapi_last_fetch"])) // 60)
        return False, [], f"throttled (next in {mins}m; {state['serpapi_calls_month']}/{SERPAPI_MONTHLY_CAP} mo)", state

    queries_to_run = len(SERPAPI_QUERIES) if bootstrap else 1
    max_pages = 2
    out: list[dict[str, Any]] = []
    ok_any = False
    last_err = ""

    for _ in range(queries_to_run):
        if state["serpapi_calls_month"] >= SERPAPI_MONTHLY_CAP:
            break
        q_idx = state["serpapi_q_idx"] % len(SERPAPI_QUERIES)
        q_text, q_loc = SERPAPI_QUERIES[q_idx]
        next_token = None
        for _p in range(max_pages):
            if state["serpapi_calls_month"] >= SERPAPI_MONTHLY_CAP:
                break
            params: dict[str, str] = {
                "engine": "google_jobs",
                "q": q_text,
                "location": q_loc,
                "hl": "en",
                "gl": "in",
                "api_key": api_key,
            }
            if next_token:
                params["next_page_token"] = next_token
            # Note: deprecated `chips` and `ltype` intentionally omitted to return all open jobs
            st, data = fetch_json("https://serpapi.com/search.json?" + urllib.parse.urlencode(params), timeout=25)
            state["serpapi_last_fetch"] = time.time()
            if st != 200 or not isinstance(data, dict) or data.get("error"):
                last_err = f"http {st}" if st != 200 else str(data.get("error") or "api error")[:60]
                break
            state["serpapi_calls_month"] += 1
            ok_any = True
            for j in data.get("jobs_results") or []:
                if not isinstance(j, dict):
                    continue
                opts = j.get("apply_options") or []
                apply_u = opts[0].get("link") if opts and isinstance(opts[0], dict) else (j.get("share_link") or "")
                ext = j.get("detected_extensions") or {}
                rec = make_job(
                    feed="radar", source="google_jobs", source_name="Google Jobs (SerpApi)",
                    source_url=j.get("share_link") or apply_u,
                    company=j.get("company_name") or "", title=j.get("title") or "",
                    location=j.get("location") or q_loc, url=apply_u,
                    posted=ext.get("posted_at") or "", desc=j.get("description") or "",
                    salary=ext.get("salary") or "",
                )
                if rec:
                    out.append(rec)
            next_token = (data.get("serpapi_pagination") or {}).get("next_page_token")
            if not next_token:
                break
            time.sleep(0.5)
        state["serpapi_q_idx"] = (q_idx + 1) % len(SERPAPI_QUERIES)

    if ok_any:
        mode = "bootstrap" if bootstrap else "rotated"
        return True, out, f"ok {mode} ({state['serpapi_calls_month']}/{SERPAPI_MONTHLY_CAP} mo)", state
    return False, [], f"error: {last_err or 'no results'}", state


def post_discord(webhook_url: str, payload: dict[str, Any]) -> int:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        webhook_url,
        data=body,
        headers={"Content-Type": "application/json", "User-Agent": USER_AGENT},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status
    except urllib.error.HTTPError as e:
        if e.code == 429:
            try:
                err_body = json.loads(e.read().decode("utf-8", errors="ignore"))
                wait = min(15.0, float(err_body.get("retry_after") or 2.0))
            except Exception:
                wait = 2.0
            time.sleep(wait)
            try:
                with urllib.request.urlopen(req, timeout=15) as resp2:
                    return resp2.status
            except urllib.error.HTTPError as e2:
                return e2.code
        return e.code
    except Exception:
        return 0


def send_discord_alerts(new_jobs: list[dict[str, Any]], test_ping: bool = False) -> str:
    webhook = os.environ.get("DISCORD_WEBHOOK_URL", "").strip()
    if not webhook:
        return "skipped (no DISCORD_WEBHOOK_URL secret)"
    p = urllib.parse.urlparse(webhook)
    if p.scheme != "https" or not p.netloc.endswith(("discord.com", "discordapp.com")) or "/api/webhooks/" not in p.path:
        return "skipped (invalid Discord webhook URL)"

    if test_ping and not new_jobs:
        st = post_discord(webhook, {
            "username": "0xDrop Radar",
            "content": f"**0xDrop test ping successful** — dashboard live at {SITE_URL}",
        })
        return f"test ping http {st}"

    if not new_jobs:
        return "no new jobs to alert"

    ranked = sorted(
        new_jobs,
        key=lambda x: (x.get("india_or_remote", False), x.get("launchpad", False), x.get("land_score", 0)),
        reverse=True,
    )
    to_send = ranked[:NEW_ALERT_CAP]
    embeds = []
    total_chars = 0
    for j in to_send:
        color = 0x10B981 if j.get("launchpad") else (0x22D3EE if j.get("feed") == "ats" else 0xF59E0B)
        tag_parts = [str(j.get("category") or "").replace("_", " ").upper()]
        if j.get("launchpad"):
            tag_parts.append(f"LAUNCHPAD {j.get('land_score', 0)}")
        if j.get("is_india"):
            tag_parts.append("INDIA")
        elif j.get("is_remote"):
            tag_parts.append("REMOTE")
        title = f"{j['title']} — {j['company']}"[:250]
        desc = f"**{j['location']}** · {' · '.join(tag_parts)}\nSource: {j['source_name']}"[:400]
        if total_chars + len(title) + len(desc) > 5400:
            break
        total_chars += len(title) + len(desc)
        embeds.append({"title": title, "url": j["url"], "description": desc, "color": color})

    extra_note = f" (showing top {len(embeds)})" if len(new_jobs) > len(embeds) else ""
    header = f"**0xDrop Sync:** {len(new_jobs)} new open role(s){extra_note} · [Open Dashboard]({SITE_URL})"
    st = post_discord(webhook, {"username": "0xDrop Radar", "content": header, "embeds": embeds})
    if st == 404:
        return "webhook returned 404 (stopped)"
    return f"sent {len(embeds)}/{len(new_jobs)} alerts (http {st})"


def backfill_legacy_job(pj: dict[str, Any], now_iso: str) -> dict[str, Any] | None:
    """Upgrade any v1 jobs already inside jobs.json so none vanish from the v2 dashboard."""
    title = clean_text(pj.get("title") or pj.get("role") or "", 200)
    url = safe_url(pj.get("url") or pj.get("apply_url") or pj.get("link") or "")
    company = clean_text(pj.get("company") or pj.get("org") or "Unknown", 120)
    loc = clean_text(pj.get("location") or "Unspecified", 160)
    if not title or not url:
        return None
    jid = pj.get("id") or make_id(company, title, url)
    src = str(pj.get("source") or pj.get("ats") or "legacy").strip()
    feed = pj.get("feed")
    if feed not in ("ats", "radar"):
        radar_prefixes = ("himalayas", "jobicy", "remoteok", "workingnomads", "arbeitnow", "themuse", "weworkremotely", "remotive", "hackernews", "google_jobs")
        feed = "radar" if src.startswith(radar_prefixes) else "ats"
    cls = classify(title, str(pj.get("snippet") or pj.get("description") or ""), loc, allow_thin=True)
    return {
        "id": jid,
        "feed": feed,
        "source": src,
        "source_name": pj.get("source_name") or src,
        "source_url": safe_url(pj.get("source_url") or url) or url,
        "company": company,
        "title": title,
        "location": loc,
        "url": url,
        "posted": str(pj.get("posted") or pj.get("posted_at") or "")[:40],
        "salary": clean_text(pj.get("salary") or "", 80),
        "snippet": "" if src == "remoteok" else clean_text(pj.get("snippet") or "", 220),
        "category": pj.get("category") or (cls["category"] if cls else "cyber"),
        "tier": pj.get("tier") or (cls["tier"] if cls else "early"),
        "is_india": bool(pj.get("is_india")) if "is_india" in pj else bool(INDIA_RE.search(f"{loc} {title}")),
        "is_remote": bool(pj.get("is_remote")) if "is_remote" in pj else bool(REMOTE_RE.search(f"{loc} {title}")),
        "india_or_remote": bool(pj.get("india_or_remote")) if "india_or_remote" in pj else bool(INDIA_RE.search(f"{loc} {title}") or REMOTE_RE.search(f"{loc} {title}")),
        "launchpad": bool(pj.get("launchpad")) if "launchpad" in pj else (cls["launchpad"] if cls else False),
        "land_score": int(pj.get("land_score")) if "land_score" in pj else (cls["land_score"] if cls else 25),
        "reasons": pj.get("reasons") if isinstance(pj.get("reasons"), list) else (cls["reasons"] if cls else []),
        "first_seen": pj.get("first_seen") or now_iso,
        "last_seen": pj.get("last_seen") or now_iso,
        "missed_runs": int(pj.get("missed_runs") or 0),
        "active": bool(pj.get("active", True)),
    }


def load_previous() -> tuple[list[dict[str, Any]], dict[str, Any]]:
    if not OUT_PATH.exists():
        return [], {}
    try:
        doc = json.loads(OUT_PATH.read_text(encoding="utf-8"))
        if isinstance(doc, list):
            return [x for x in doc if isinstance(x, dict)], {}
        if isinstance(doc, dict):
            return [x for x in (doc.get("jobs") or []) if isinstance(x, dict)], (doc.get("meta") or {})
    except Exception:
        pass
    return [], {}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--no-discovery", action="store_true")
    parser.add_argument("--test-discord", action="store_true")
    args = parser.parse_args()

    now_dt = utc_now()
    now_iso = iso_now()

    prev_raw, prev_meta = load_previous()
    prev_by_id: dict[str, dict[str, Any]] = {}
    for raw_j in prev_raw:
        upgraded = backfill_legacy_job(raw_j, now_iso)
        if upgraded:
            prev_by_id[upgraded["id"]] = upgraded

    existing_gj_count = sum(1 for x in prev_by_id.values() if x.get("source") == "google_jobs")

    raw_ats_doc, ats_entries = load_ats_registry()
    discovered_added = 0
    if not args.no_discovery:
        ats_entries, discovered_added = discover_new_ats(ats_entries, max_new=25)
    save_ats_registry(raw_ats_doc, ats_entries)

    health: dict[str, dict[str, Any]] = {}
    ok_sources: set[str] = set()
    fresh_hits: list[dict[str, Any]] = []

    # 1. Poll ATS registry (seed boards first, capped by count & time budget)
    ordered_entries = sorted(ats_entries, key=lambda e: 0 if e.get("origin") == "seed" else 1)
    ats_ok = 0
    ats_jobs = 0
    ats_t0 = time.time()
    rate_limited_providers: set[str] = set()
    polled = 0
    for entry in ordered_entries[:MAX_ATS_POLL_PER_RUN]:
        if time.time() - ats_t0 > ATS_TIME_BUDGET_SEC:
            break
        nb = normalize_board(entry)
        if not nb:
            continue
        ats, slug, company = nb
        if ats not in SUPPORTED_ATS or ats in rate_limited_providers:
            continue
        polled += 1
        st, jobs = poll_one_ats(ats, slug, company)
        if st == 429:
            rate_limited_providers.add(ats)
            continue
        if st == 200:
            src_id = f"ats:{ats}:{slug}" if ats != "workday" else (jobs[0]["source"] if jobs else "")
            if src_id:
                ok_sources.add(src_id)
            ats_ok += 1
            ats_jobs += len(jobs)
            fresh_hits.extend(jobs)
        time.sleep(0.9 if ats == "workable" else 0.25)
    health["ats_boards"] = {
        "count": ats_jobs,
        "status": f"ok ({ats_ok}/{polled} polled, {len(ats_entries)} in registry, +{discovered_added} discovered)",
    }

    # 2. Poll public Radar feeds
    for key, fn in (
        ("himalayas", fetch_himalayas),
        ("jobicy", fetch_jobicy),
        ("remoteok", fetch_remoteok),
        ("weworkremotely", fetch_wwr),
        ("workingnomads", fetch_workingnomads),
        ("arbeitnow", fetch_arbeitnow),
        ("themuse", fetch_themuse),
        ("hackernews", fetch_hn_hiring),
    ):
        try:
            ok, jobs, msg = fn()
        except Exception as exc:
            ok, jobs, msg = False, [], f"error: {exc.__class__.__name__}"
        if ok:
            ok_sources.add(key)
            fresh_hits.extend(jobs)
        health[key] = {"count": len(jobs), "status": msg}

    # 3. Throttled Remotive
    rem_ok, rem_jobs, rem_msg, rem_ts = fetch_remotive_throttled(prev_meta)
    if rem_ok:
        ok_sources.add("remotive")
        fresh_hits.extend(rem_jobs)
    health["remotive"] = {"count": len(rem_jobs), "status": rem_msg}

    # 4. Google Jobs via SerpApi (no deprecated chips, paginated, auto-bootstraps)
    gj_ok, gj_jobs, gj_msg, gj_state = fetch_serpapi_google_jobs(prev_meta, existing_gj_count)
    if gj_ok:
        ok_sources.add("google_jobs")
        fresh_hits.extend(gj_jobs)
    health["google_jobs"] = {"count": len(gj_jobs), "status": gj_msg}

    # 5. Persistent merge (never wipes existing jobs)
    merged: dict[str, dict[str, Any]] = dict(prev_by_id)
    seen_this_run: set[str] = set()
    new_jobs: list[dict[str, Any]] = []

    for j in fresh_hits:
        jid = j["id"]
        if jid in seen_this_run:
            continue
        seen_this_run.add(jid)
        if jid in merged:
            old = merged[jid]
            j["first_seen"] = old.get("first_seen") or now_iso
            j["last_seen"] = now_iso
            j["missed_runs"] = 0
            j["active"] = True
            if not j.get("salary") and old.get("salary"):
                j["salary"] = old["salary"]
            if not j.get("posted") and old.get("posted"):
                j["posted"] = old["posted"]
            merged[jid] = j
        else:
            j["first_seen"] = now_iso
            j["last_seen"] = now_iso
            j["missed_runs"] = 0
            j["active"] = True
            merged[jid] = j
            new_jobs.append(j)

    for jid, job in list(merged.items()):
        if jid in seen_this_run:
            continue
        if (job.get("source") or "") in ok_sources:
            missed = int(job.get("missed_runs") or 0) + 1
            job["missed_runs"] = missed
            if missed >= 2:
                job["active"] = False
        job.setdefault("active", True)

    final_list: list[dict[str, Any]] = []
    for job in merged.values():
        try:
            fs_dt = dt.datetime.fromisoformat(str(job.get("first_seen") or now_iso).replace("Z", "+00:00"))
            job["is_new"] = (now_dt - fs_dt).total_seconds() <= NEW_WINDOW_SEC
        except Exception:
            job["is_new"] = False
        final_list.append(job)

    final_list.sort(
        key=lambda x: (
            bool(x.get("active", True)),
            bool(x.get("india_or_remote", False)),
            bool(x.get("is_new", False)),
            int(x.get("land_score", 0)),
            str(x.get("first_seen", "")),
        ),
        reverse=True,
    )
    if len(final_list) > MAX_STORED_JOBS:
        final_list = final_list[:MAX_STORED_JOBS]

    # 6. Discord alerts (capped so a big bootstrap sync doesn't spam)
    discord_status = send_discord_alerts(new_jobs, test_ping=args.test_discord)
    health["discord"] = {"count": len(new_jobs), "status": discord_status}

    payload = {
        "updated_at": now_iso,
        "counts": {
            "total": len(final_list),
            "active": sum(1 for x in final_list if x.get("active", True)),
            "new_3h": sum(1 for x in final_list if x.get("is_new")),
            "ats": sum(1 for x in final_list if x.get("feed") == "ats"),
            "radar": sum(1 for x in final_list if x.get("feed") == "radar"),
            "launchpad": sum(1 for x in final_list if x.get("launchpad")),
        },
        "source_health": health,
        "meta": {
            "remotive_last_fetch": rem_ts,
            **gj_state,
        },
        "jobs": final_list,
    }
    OUT_PATH.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Saved {len(final_list)} jobs ({len(new_jobs)} brand-new this run) -> {OUT_PATH}")
    for k, v in health.items():
        print(f"  - {k}: {v['count']} ({v['status']})")


if __name__ == "__main__":
    main()
