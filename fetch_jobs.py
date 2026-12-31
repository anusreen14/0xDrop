#!/usr/bin/env python3
"""0xDrop v2: Unified ATS + Radar + Google Jobs (SerpApi) + Fresher Launchpad + Discord alerts."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import html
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

USER_AGENT = "0xDrop-Radar/2.1 (+https://github.com/anusreen14/0xDrop)"
SITE_URL = "https://anusreen14.github.io/0xDrop/"
ATS_PATH = Path("discovered_ats.json")
OUT_PATH = Path("jobs.json")

# Fallback seed boards if discovered_ats.json is missing/empty
SEED_BOARDS = [
    {"ats": "greenhouse", "slug": "cloudsek", "company": "CloudSEK", "origin": "seed"},
    {"ats": "greenhouse", "slug": "rubrik", "company": "Rubrik", "origin": "seed"},
    {"ats": "ashby", "slug": "1password", "company": "1Password", "origin": "seed"},
    {"ats": "ashby", "slug": "supabase", "company": "Supabase", "origin": "seed"},
    {"ats": "ashby", "slug": "notion", "company": "Notion", "origin": "seed"},
]

SUPPORTED_ATS = {
    "greenhouse", "lever", "ashby", "smartrecruiters",
    "recruitee", "workable", "pinpoint", "breezy",
    "bamboohr", "rippling", "personio", "teamtailor",
}

# Role matching regexes: Cybersecurity + Connected + IT Help Desk/Support + Research
CYBER_RE = re.compile(
    r"\b("
    r"cyber\s?security|infosec|information\s+security|appsec|application\s+security|"
    r"soc\s+analyst|security\s+operations|vapt|penetration\s+test\w*|pentest\w*|"
    r"red\s+team|blue\s+team|purple\s+team|threat\s+(?:intel\w*|hunt\w*|analyst)|"
    r"incident\s+response|vulnerability|devsecops|cloud\s+security|product\s+security|"
    r"network\s+security|siem|soar|malware|digital\s+forensics|dfir|reverse\s+engineer\w*|"
    r"iam\b|identity\s+and\s+access|grc\b|governance\s+risk|compliance\s+analyst|"
    r"risk\s+analyst|privacy\s+analyst|trust\s*(?:&|and)\s*safety|fraud\s+analyst|"
    r"security\s+(?:engineer|analyst|researcher|intern|associate|specialist|consultant|auditor|trainee|admin\w*)|"
    r"mobile\s+security|web\s+security|api\s+security|zero\s+trust|bug\s+bounty|it\s+audit"
    r")\b",
    re.I,
)
SUPPORT_IT_RE = re.compile(
    r"\b("
    r"help\s?desk|service\s?desk|desktop\s+support|it\s+support|tech(?:nical)?\s+support|"
    r"support\s+(?:engineer|analyst|specialist|associate|technician|intern|trainee)|"
    r"application\s+support|product\s+support|customer\s+support\s+engineer|"
    r"l1\s+(?:support|analyst|engineer|soc|noc)|tier\s*1\s+(?:support|analyst|help)|"
    r"noc\s+(?:analyst|engineer|intern|trainee)|network\s+operations|"
    r"it\s+(?:operations|technician|associate|assistant|intern|trainee|specialist|administrator)|"
    r"system(?:s)?\s+support|end[\s-]user\s+(?:computing|support)|access\s+management\s+analyst|"
    r"onboarding\s+(?:specialist|support)|technical\s+associate"
    r")\b",
    re.I,
)
RESEARCH_RE = re.compile(
    r"\b("
    r"research\s+(?:intern|assistant|associate|trainee|fellow|analyst)|"
    r"security\s+research\w*|threat\s+research\w*|vulnerability\s+research\w*|"
    r"malware\s+research\w*|cyber\s+research\w*|tech(?:nical)?\s+research\w*|"
    r"ai\s+safety\s+(?:intern|research\w*|analyst)|qa\s+(?:intern|trainee|fresher|associate)|"
    r"manual\s+(?:qa|tester|testing)|software\s+test(?:er|ing)?\s+(?:intern|trainee|fresher)|"
    r"junior\s+qa|bug\s+triage|data\s+quality\s+(?:analyst|intern|associate)"
    r")\b",
    re.I,
)

# Exclude physical/non-tech noise and senior-only postings
NOISE_RE = re.compile(
    r"\b("
    r"security\s+guard|security\s+officer|armed\s+security|physical\s+security|bouncer|"
    r"loss\s+prevention|social\s+security|securities\s+(?:trader|licensing)|"
    r"telecaller|cold\s+call\w*|door[\s-]to[\s-]door|driver|delivery\s+boy|warehouse|"
    r"housekeeping|receptionist|nurse|chef|account\s+executive|business\s+development\s+manager"
    r")\b",
    re.I,
)
SENIOR_RE = re.compile(
    r"\b("
    r"senior|sr\.?|staff|principal|lead|manager|director|vp\b|vice\s+president|"
    r"head\s+of|architect|ciso|distinguished|iii\b|iv\b|team\s+lead|tech\s+lead|"
    r"expert|specialist\s+[345]|l3\b|tier\s*3"
    r")\b",
    re.I,
)
HIGH_EXP_RE = re.compile(
    r"\b([3-9]|1[0-9])\+?\s*(?:years?|yrs?)\s+(?:of\s+)?(?:relevant\s+|work\s+|industry\s+|professional\s+)?experience\b",
    re.I,
)

# Fresher / low-skill / fast-to-land boosters
INTERN_RE = re.compile(r"\b(intern|internship|trainee|apprentice|co-?op|fellowship|student)\b", re.I)
FRESHER_RE = re.compile(
    r"\b(fresher|entry[\s-]level|junior|jr\.?|new\s+grad|graduate|associate|no\s+experience|"
    r"0\s*[-–to]+\s*[12]\s*(?:years?|yrs?)|l1\b|tier\s*1|analyst\s*i\b|engineer\s*i\b)\b",
    re.I,
)
TRAIN_RE = re.compile(
    r"\b(training\s+provided|will\s+train|on[\s-]the[\s-]job\s+training|paid\s+training|"
    r"no\s+prior\s+experience|freshers?\s+(?:welcome|can\s+apply|eligible)|open\s+to\s+freshers|"
    r"basic\s+(?:computer|linux|networking|troubleshooting)|mentorship|boot\s?camp)\b",
    re.I,
)
LIGHT_SKILL_RE = re.compile(
    r"\b(help\s?desk|service\s?desk|desktop\s+support|technical\s+support|tech\s+support|"
    r"it\s+support|customer\s+support\s+engineer|l1\b|tier\s*1|noc\s+analyst|manual\s+qa|"
    r"qa\s+trainee|research\s+(?:intern|assistant|trainee)|ticketing|password\s+reset|"
    r"documentation|bug\s+triage|data\s+quality|trust\s*(?:&|and)\s*safety|it\s+assistant|"
    r"security\s+intern|soc\s+intern|soc\s+trainee|junior\s+it)\b",
    re.I,
)
INDIA_RE = re.compile(
    r"\b(india|kochi|cochin|kerala|trivandrum|thiruvananthapuram|bengaluru|bangalore|"
    r"hyderabad|chennai|pune|mumbai|noida|gurgaon|gurugram|delhi|ncr|kolkata|ahmedabad|coimbatore)\b",
    re.I,
)
REMOTE_RE = re.compile(r"\b(remote|work\s+from\s+home|wfh|worldwide|anywhere|global|apac|asia)\b", re.I)

# Discovery URL regexes for GitHub README lists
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

# Throttles and caps
REMOTIVE_INTERVAL_SEC = 6 * 3600    # Remotive advises max ~4 req/day
SERPAPI_MIN_INTERVAL_SEC = 4 * 3600 # ~6 calls/day = ~180/month
SERPAPI_MONTHLY_CAP = 220           # Buffer under free 250/month tier
NEW_WINDOW_SEC = 3.5 * 3600         # Highlights jobs found in latest 3-hour cycle
MAX_STORED_JOBS = 1500              # Keeps repo lightweight long-term
NEW_ALERT_FIRST_RUN_CAP = 10        # Prevents Discord flood on initial run

SERPAPI_QUERIES = [
    ("cybersecurity intern OR SOC analyst fresher", "India"),
    ("IT help desk OR technical support L1 fresher", "India"),
    ("cybersecurity research intern OR VAPT trainee", "India"),
    ("manual QA trainee OR IT support associate no experience", "India"),
]


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def iso_now() -> str:
    return utc_now().isoformat(timespec="seconds").replace("+00:00", "Z")


def clean_text(raw: Any, limit: int = 1400) -> str:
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


def fetch_bytes(url: str, headers: dict[str, str] | None = None, timeout: int = 20) -> tuple[int, bytes]:
    hdrs = {
        "User-Agent": USER_AGENT,
        "Accept": "application/json, application/xml, text/xml, text/plain, */*",
    }
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, b""
    except Exception:
        return 0, b""


def fetch_json(url: str, headers: dict[str, str] | None = None, timeout: int = 20) -> tuple[int, Any]:
    st, data = fetch_bytes(url, headers=headers, timeout=timeout)
    if st != 200 or not data:
        return st, None
    try:
        return st, json.loads(data.decode("utf-8", errors="replace"))
    except Exception:
        return st, None


def classify(title: str, desc: str, location: str) -> dict[str, Any] | None:
    t = title.strip()
    if not t or NOISE_RE.search(t) or SENIOR_RE.search(t):
        return None

    desc_head = desc[:1800]
    cat_cyber = bool(CYBER_RE.search(t))
    cat_support = bool(SUPPORT_IT_RE.search(t))
    cat_research = bool(RESEARCH_RE.search(t))

    # Fall back to description only if title has intern/fresher/junior/associate/analyst/engineer signal
    if not (cat_cyber or cat_support or cat_research):
        if INTERN_RE.search(t) or FRESHER_RE.search(t):
            if CYBER_RE.search(desc_head[:900]):
                cat_cyber = True
            elif SUPPORT_IT_RE.search(desc_head[:900]):
                cat_support = True
            elif RESEARCH_RE.search(desc_head[:900]):
                cat_research = True
        if not (cat_cyber or cat_support or cat_research):
            return None

    # Exclude roles explicitly demanding 3+ years unless title explicitly says intern/trainee/fresher
    is_intern = bool(INTERN_RE.search(t))
    is_fresher_title = bool(FRESHER_RE.search(t))
    has_high_exp = bool(HIGH_EXP_RE.search(desc_head))
    if has_high_exp and not (is_intern or "fresher" in t.lower() or "trainee" in t.lower()):
        return None

    # Determine primary category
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

    # Compute Launchpad score (easy-to-land, low-skill, fresher-friendly tech roles)
    score = 0
    reasons: list[str] = []
    if is_intern:
        score += 35
        reasons.append("Intern / Trainee")
    if is_fresher_title:
        score += 30
        reasons.append("Entry / 0–2 yr")
    if TRAIN_RE.search(desc_head):
        score += 25
        reasons.append("Training Provided")
    if LIGHT_SKILL_RE.search(f"{t} {desc_head[:500]}"):
        score += 25
        reasons.append("Low-Barrier / L1")
    if cat_support:
        score += 15
        reasons.append("Help Desk / Support")
    if cat_research:
        score += 15
        reasons.append("Research / QA")
    if not has_high_exp and (is_intern or is_fresher_title or LIGHT_SKILL_RE.search(t)):
        score += 10
    if is_india:
        score += 20
        reasons.append("India")
    elif is_remote:
        score += 10
        reasons.append("Remote")

    score = min(100, score)
    is_launchpad = score >= 45 or (is_intern and (cat_support or cat_research or cat_cyber))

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
) -> dict[str, Any] | None:
    title_c = clean_text(title, 200)
    company_c = clean_text(company, 120) or "Unknown"
    loc_c = clean_text(location, 160) or "Unspecified"
    desc_c = clean_text(desc, 2000)
    clean_u = safe_url(url)
    clean_su = safe_url(source_url) or clean_u
    if not title_c or not clean_u:
        return None
    cls = classify(title_c, desc_c, loc_c)
    if not cls:
        return None
    # Remote OK attribution rule: do not store posting text
    snippet = desc_c[:220] if store_snippet else ""
    return {
        "id": make_id(company_c, title_c, clean_u),
        "feed": feed,  # "ats" or "radar" (Launchpad is cross-feed via launchpad=True)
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
    """Load discovered_ats.json supporting legacy list or dict schemas without losing entries."""
    raw_doc: dict[str, Any] = {}
    entries: list[dict[str, Any]] = []
    if ATS_PATH.exists():
        try:
            loaded = json.loads(ATS_PATH.read_text(encoding="utf-8"))
            if isinstance(loaded, list):
                entries = [x for x in loaded if isinstance(x, dict)]
                raw_doc = {"boards": entries}
            elif isinstance(loaded, dict):
                raw_doc = loaded
                for key in ("boards", "companies", "entries", "ats"):
                    val = loaded.get(key)
                    if isinstance(val, list) and val:
                        entries = [x for x in val if isinstance(x, dict)]
                        raw_doc["_key"] = key
                        break
        except Exception:
            raw_doc = {}
    if not entries:
        entries = list(SEED_BOARDS)
        raw_doc = {"boards": entries, "_key": "boards"}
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
    slug = str(b.get("slug") or b.get("token") or b.get("board") or "").strip()
    company = str(b.get("company") or b.get("name") or slug).strip()
    if not ats or not slug:
        return None
    return ats, slug, company


def poll_one_ats(ats: str, slug: str, company: str) -> tuple[bool, list[dict[str, Any]]]:
    """Return (ok, jobs). ok=True only when HTTP 200 succeeded."""
    out: list[dict[str, Any]] = []
    if ats == "greenhouse":
        st, data = fetch_json(f"https://boards-api.greenhouse.io/v1/boards/{urllib.parse.quote(slug)}/jobs?content=true")
        if st != 200 or not isinstance(data, dict):
            return False, []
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
        return True, out

    if ats == "lever":
        st, data = fetch_json(f"https://api.lever.co/v0/postings/{urllib.parse.quote(slug)}?mode=json")
        if st != 200 or not isinstance(data, list):
            return False, []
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
        return True, out

    if ats == "ashby":
        st, data = fetch_json(f"https://api.ashbyhq.com/posting-api/job-board/{urllib.parse.quote(slug)}")
        if st != 200 or not isinstance(data, dict):
            return False, []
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
        return True, out

    if ats == "smartrecruiters":
        st, data = fetch_json(f"https://api.smartrecruiters.com/v1/companies/{urllib.parse.quote(slug)}/postings?limit=100")
        if st != 200 or not isinstance(data, dict):
            return False, []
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
                desc=(j.get("department") or {}).get("label") or "",
            )
            if rec:
                out.append(rec)
        return True, out

    if ats == "recruitee":
        st, data = fetch_json(f"https://{slug}.recruitee.com/api/offers/")
        if st != 200 or not isinstance(data, dict):
            return False, []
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
        return True, out

    if ats == "workable":
        st, data = fetch_json(f"https://apply.workable.com/api/v1/widget/accounts/{urllib.parse.quote(slug)}?details=true")
        if st != 200 or not isinstance(data, dict):
            return False, []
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
        return True, out

    if ats == "pinpoint":
        st, data = fetch_json(f"https://{slug}.pinpointhq.com/postings.json")
        if st != 200 or not isinstance(data, dict):
            return False, []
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
        return True, out

    if ats == "breezy":
        st, data = fetch_json(f"https://{slug}.breezy.hr/json?verbose=true")
        if st != 200 or not isinstance(data, list):
            return False, []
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
        return True, out

    if ats == "bamboohr":
        st, data = fetch_json(f"https://{slug}.bamboohr.com/careers/list", headers={"Accept": "application/json"})
        if st != 200 or not isinstance(data, dict):
            return False, []
        for j in data.get("result") or []:
            jid = j.get("id")
            loc_obj = j.get("location") or {}
            loc = ", ".join(x for x in (loc_obj.get("city"), loc_obj.get("state")) if x) if isinstance(loc_obj, dict) else str(loc_obj)
            u = f"https://{slug}.bamboohr.com/careers/{jid}" if jid else f"https://{slug}.bamboohr.com/careers"
            rec = make_job(
                feed="ats", source=f"ats:bamboohr:{slug}", source_name=f"BambooHR ({company})",
                source_url=u, company=company, title=j.get("jobOpeningName") or "",
                location=loc, url=u, desc=j.get("departmentLabel") or "",
            )
            if rec:
                out.append(rec)
        return True, out

    if ats == "rippling":
        st, data = fetch_json(f"https://api.rippling.com/platform/api/ats/v1/board/{urllib.parse.quote(slug)}/jobs")
        if st != 200 or not isinstance(data, list):
            return False, []
        for j in data:
            loc = (j.get("workLocation") or {}).get("label") if isinstance(j.get("workLocation"), dict) else str(j.get("workLocation") or "")
            rec = make_job(
                feed="ats", source=f"ats:rippling:{slug}", source_name=f"Rippling ({company})",
                source_url=j.get("url") or f"https://ats.rippling.com/{slug}/jobs",
                company=company, title=j.get("name") or "", location=loc,
                url=j.get("url") or "",
            )
            if rec:
                out.append(rec)
        return True, out

    if ats == "personio":
        st, raw = fetch_bytes(f"https://{slug}.jobs.personio.de/xml?language=en")
        if st != 200 or not raw:
            return False, []
        try:
            root = ET.fromstring(raw)
        except Exception:
            return False, []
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
        return True, out

    if ats == "teamtailor":
        st, raw = fetch_bytes(f"https://{slug}.teamtailor.com/jobs.rss")
        if st != 200 or not raw:
            return False, []
        try:
            root = ET.fromstring(raw)
        except Exception:
            return False, []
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
        return True, out

    return False, []


def discover_new_ats(existing_entries: list[dict[str, Any]], max_new: int = 8) -> tuple[list[dict[str, Any]], int]:
    """Discover new public ATS boards from GitHub README internship lists."""
    known = set()
    for e in existing_entries:
        nb = normalize_board(e)
        if nb:
            known.add((nb[0], nb[1].lower()))

    token = os.environ.get("GITHUB_TOKEN", "").strip()
    hdrs = {"Accept": "application/vnd.github+json"}
    if token:
        hdrs["Authorization"] = f"Bearer {token}"

    queries = [
        "cybersecurity intern greenhouse in:readme",
        "infosec internships lever OR ashby in:readme",
        "IT support helpdesk intern greenhouse OR lever in:readme",
    ]
    candidates: list[tuple[str, str]] = []
    seen_cand: set[tuple[str, str]] = set()
    for q in queries:
        qs = urllib.parse.urlencode({"q": q, "sort": "updated", "per_page": 3})
        st, data = fetch_json(f"https://api.github.com/search/repositories?{qs}", headers=hdrs)
        if st != 200 or not isinstance(data, dict):
            continue
        for repo in data.get("items") or []:
            full = repo.get("full_name") or ""
            branch = repo.get("default_branch") or "main"
            if not full:
                continue
            rs, raw = fetch_bytes(f"https://raw.githubusercontent.com/{full}/{branch}/README.md", timeout=12)
            if rs != 200 or not raw:
                continue
            txt = raw.decode("utf-8", errors="ignore")
            for ats, pat in DISCOVERY_PATTERNS:
                for m in pat.finditer(txt):
                    slug = m.group(1).strip("/.").lower()
                    if slug in ("embed", "api", "jobs", "careers", "www", "apply", "app", "help"):
                        continue
                    key = (ats, slug)
                    if key not in known and key not in seen_cand:
                        seen_cand.add(key)
                        candidates.append((ats, slug))
        time.sleep(0.8)

    added = 0
    for ats, slug in candidates[: max_new * 2]:
        if added >= max_new:
            break
        ok, _ = poll_one_ats(ats, slug, slug.replace("-", " ").title())
        if ok:
            existing_entries.append({
                "ats": ats,
                "slug": slug,
                "company": slug.replace("-", " ").title(),
                "origin": "discovered",
                "added_at": iso_now(),
            })
            known.add((ats, slug))
            added += 1
        time.sleep(0.6)
    return existing_entries, added


def fetch_himalayas() -> tuple[bool, list[dict[str, Any]], str]:
    key = os.environ.get("HIMALAYAS_API_KEY", "").strip()
    hdrs = {"Authorization": f"Bearer {key}"} if key else {}
    out: list[dict[str, Any]] = []
    ok_any = False
    scanned = 0
    for q in ("security", "help desk", "technical support", "research intern"):
        qs = urllib.parse.urlencode({"q": q, "ai_training": "hide", "sort": "recent", "page": 1})
        st, data = fetch_json(f"https://himalayas.app/jobs/api/search?{qs}", headers=hdrs)
        if st == 429:
            return ok_any, out, f"rate-limited (429, {scanned} scanned)"
        if st != 200 or not isinstance(data, dict):
            continue
        ok_any = True
        jobs = data.get("jobs") or []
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
        time.sleep(1.0)
    return ok_any, out, f"ok ({scanned} scanned)" if ok_any else "unreachable"


def fetch_jobicy() -> tuple[bool, list[dict[str, Any]], str]:
    st, data = fetch_json("https://jobicy.com/api/v2/remote-jobs?count=100")
    if st != 200 or not isinstance(data, dict):
        return False, [], f"http {st}"
    jobs = data.get("jobs") or []
    out: list[dict[str, Any]] = []
    for j in jobs:
        if not isinstance(j, dict):
            continue
        sal = ""
        if j.get("annualSalaryMin") or j.get("annualSalaryMax") or j.get("salaryMin") or j.get("salaryMax"):
            smin = j.get("annualSalaryMin") or j.get("salaryMin") or ""
            smax = j.get("annualSalaryMax") or j.get("salaryMax") or ""
            sal = f"{j.get('salaryCurrency') or ''} {smin}-{smax}".strip(" -")
        rec = make_job(
            feed="radar", source="jobicy", source_name="Jobicy",
            source_url=j.get("url") or "https://jobicy.com",
            company=j.get("companyName") or "", title=j.get("jobTitle") or "",
            location=j.get("jobGeo") or "Remote", url=j.get("url") or "",
            posted=j.get("pubDate") or "",
            desc=j.get("jobDescription") or j.get("jobExcerpt") or "", salary=sal,
        )
        if rec:
            out.append(rec)
    return True, out, f"ok ({len(jobs)} scanned)"


def fetch_remoteok() -> tuple[bool, list[dict[str, Any]], str]:
    st, data = fetch_json("https://remoteok.com/api")
    if st != 200 or not isinstance(data, list):
        return False, [], f"http {st}"
    out: list[dict[str, Any]] = []
    scanned = 0
    for j in data:
        # Index 0 is Remote OK's legal notice object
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
    for page in (1, 2):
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
        time.sleep(0.8)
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
    st, data = fetch_json("https://remotive.com/api/remote-jobs?limit=100")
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
    for kw in ("security", "support", "helpdesk", "research intern"):
        qc = urllib.parse.urlencode({"query": kw, "tags": f"comment,story_{sid}", "hitsPerPage": 35})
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
        time.sleep(0.4)
    return True, out, f"ok ({scanned} comments scanned)"


def fetch_serpapi_google_jobs(meta: dict[str, Any]) -> tuple[bool, list[dict[str, Any]], str, dict[str, Any]]:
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
    if state["serpapi_last_fetch"] and (time.time() - state["serpapi_last_fetch"]) < SERPAPI_MIN_INTERVAL_SEC:
        mins = int((SERPAPI_MIN_INTERVAL_SEC - (time.time() - state["serpapi_last_fetch"])) // 60)
        return False, [], f"throttled (next call in {mins}m; {state['serpapi_calls_month']}/{SERPAPI_MONTHLY_CAP} mo)", state

    q_idx = state["serpapi_q_idx"] % len(SERPAPI_QUERIES)
    q_text, q_loc = SERPAPI_QUERIES[q_idx]
    params = urllib.parse.urlencode({
        "engine": "google_jobs",
        "q": q_text,
        "location": q_loc,
        "hl": "en",
        "gl": "in",
        "chips": "date_posted:week",
        "api_key": api_key,
    })
    st, data = fetch_json(f"https://serpapi.com/search.json?{params}", timeout=25)
    state["serpapi_last_fetch"] = time.time()
    if st != 200 or not isinstance(data, dict) or data.get("error"):
        err = f"http {st}" if st != 200 else str(data.get("error") or "api error")[:60]
        return False, [], f"error: {err}", state

    state["serpapi_calls_month"] += 1
    state["serpapi_q_idx"] = (q_idx + 1) % len(SERPAPI_QUERIES)
    out: list[dict[str, Any]] = []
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
    return True, out, f"ok q#{q_idx + 1} ({state['serpapi_calls_month']}/{SERPAPI_MONTHLY_CAP} mo)", state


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

    # Sort best Launchpad + India/Remote jobs first; cap total embeds per run
    ranked = sorted(
        new_jobs,
        key=lambda x: (x.get("india_or_remote", False), x.get("launchpad", False), x.get("land_score", 0)),
        reverse=True,
    )
    to_send = ranked[:20]
    sent_chunks = 0
    for i in range(0, len(to_send), 10):
        chunk = to_send[i : i + 10]
        embeds = []
        total_chars = 0
        for j in chunk:
            color = 0x10B981 if j.get("launchpad") else (0x22D3EE if j.get("feed") == "ats" else 0xF59E0B)
            tag_parts = [j.get("category", "").replace("_", " ").upper()]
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
        header = (
            f"**0xDrop Sync:** {len(new_jobs)} new role(s) found · [Open Dashboard]({SITE_URL})"
            if i == 0 else ""
        )
        st = post_discord(webhook, {"username": "0xDrop Radar", "content": header, "embeds": embeds})
        if st == 404:
            return "webhook returned 404 (stopped to avoid invalid-request ban)"
        sent_chunks += 1
        time.sleep(1.2)
    return f"sent {min(len(new_jobs), 20)} alerts in {sent_chunks} msg(s)"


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

    prev_jobs, prev_meta = load_previous()
    first_run = len(prev_jobs) == 0
    prev_by_id: dict[str, dict[str, Any]] = {}
    for pj in prev_jobs:
        jid = pj.get("id")
        if jid:
            prev_by_id[jid] = pj

    raw_ats_doc, ats_entries = load_ats_registry()
    discovered_added = 0
    if not args.no_discovery:
        ats_entries, discovered_added = discover_new_ats(ats_entries, max_new=8)
    save_ats_registry(raw_ats_doc, ats_entries)

    health: dict[str, dict[str, Any]] = {}
    ok_sources: set[str] = set()
    fresh_hits: list[dict[str, Any]] = []

    # 1. Poll ATS registry
    ats_ok_count = 0
    ats_job_count = 0
    for entry in ats_entries:
        nb = normalize_board(entry)
        if not nb:
            continue
        ats, slug, company = nb
        if ats not in SUPPORTED_ATS:
            continue
        ok, jobs = poll_one_ats(ats, slug, company)
        src_id = f"ats:{ats}:{slug}"
        if ok:
            ok_sources.add(src_id)
            ats_ok_count += 1
            ats_job_count += len(jobs)
            fresh_hits.extend(jobs)
        time.sleep(0.35)
    health["ats_boards"] = {
        "count": ats_job_count,
        "status": f"ok ({ats_ok_count}/{len(ats_entries)} boards live, +{discovered_added} discovered)",
    }

    # 2. Poll public Radar feeds
    for key, fn in (
        ("himalayas", fetch_himalayas),
        ("jobicy", fetch_jobicy),
        ("remoteok", fetch_remoteok),
        ("weworkremotely", fetch_wwr),
        ("workingnomads", fetch_workingnomads),
        ("arbeitnow", fetch_arbeitnow),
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

    # 4. Throttled SerpApi Google Jobs
    gj_ok, gj_jobs, gj_msg, gj_state = fetch_serpapi_google_jobs(prev_meta)
    if gj_ok:
        ok_sources.add("google_jobs")
        fresh_hits.extend(gj_jobs)
    health["google_jobs"] = {"count": len(gj_jobs), "status": gj_msg}

    # 5. Persistent merge (keep existing jobs!)
    now_dt = utc_now()
    now_iso = iso_now()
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

    # Mark missing jobs only if their source actually succeeded this run
    for jid, job in list(merged.items()):
        if jid in seen_this_run:
            continue
        src = job.get("source") or ""
        if src in ok_sources:
            missed = int(job.get("missed_runs") or 0) + 1
            job["missed_runs"] = missed
            if missed >= 2:
                job["active"] = False
        job.setdefault("active", True)
        job.setdefault("first_seen", now_iso)
        job.setdefault("last_seen", job["first_seen"])

    # Compute is_new flag (< 3.5h since first_seen)
    final_list: list[dict[str, Any]] = []
    for job in merged.values():
        try:
            fs_dt = dt.datetime.fromisoformat(str(job.get("first_seen") or now_iso).replace("Z", "+00:00"))
            job["is_new"] = (now_dt - fs_dt).total_seconds() <= NEW_WINDOW_SEC
        except Exception:
            job["is_new"] = False
        final_list.append(job)

    # Keep newest + active + high Launchpad roles first; prune only oldest inactive past 1500
    final_list.sort(
        key=lambda x: (
            bool(x.get("active", True)),
            bool(x.get("is_new", False)),
            bool(x.get("india_or_remote", False)),
            int(x.get("land_score", 0)),
            str(x.get("first_seen", "")),
        ),
        reverse=True,
    )
    if len(final_list) > MAX_STORED_JOBS:
        final_list = final_list[:MAX_STORED_JOBS]

    # 6. Discord alerts for genuinely new jobs
    alert_batch = new_jobs[:NEW_ALERT_FIRST_RUN_CAP] if first_run else new_jobs
    discord_status = send_discord_alerts(alert_batch, test_ping=args.test_discord)
    health["discord"] = {"count": len(alert_batch), "status": discord_status}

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
