#!/usr/bin/env python3
"""0xDrop: stdlib-only open-world cybersecurity internship & entry-level discovery engine."""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import urllib.robotparser
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
from typing import Any

try:
    from zoneinfo import ZoneInfo

    IST = ZoneInfo("Asia/Kolkata")
except Exception:
    IST = timezone(timedelta(hours=5, minutes=30))

USER_AGENT = "0xDrop-Bot/1.0 (cybersecurity internship discovery; polite reader)"
ROBOTS_TOKEN = "0xdrop-bot"
MIN_INTERVAL_SEC = 1.0
EIGHTFOLD_INTERVAL_SEC = 15.0
MAX_BODY_BYTES = 3_000_000
MAX_ROBOTS_BYTES = 500_000
MAX_REDIRECTS = 5
PRUNE_AFTER_FAILURES = 5
KEEP_ON_TRANSIENT_RUNS = 2
MAX_DISCOVERED_PER_RUN = 12
WORKDAY_MAX_PAGES = 4
WORKDAY_MAX_DETAILS = 15

REGISTRY_PATH = "discovered_ats.json"
JOBS_PATH = "jobs.json"

CHALLENGE_MARKERS = (
    "cf_chl_opt",
    "<title>just a moment...</title>",
    "attention required! | cloudflare",
    "/_incapsula_resource",
    "px-captcha",
    "please verify you are a human",
    "<title>access denied</title>",
)

TRACKING_PARAMS = {
    "gh_src",
    "ref",
    "source",
    "src",
    "trk",
    "fbclid",
    "gclid",
}

# --- Security, level, track, and eligibility regexes ---

SECURITY_POSITIVE_RE = re.compile(
    r"\b("
    r"cyber\s?security|infosec|information security|application security|appsec|"
    r"product security|prodsec|cloud security|network security|security engineer|"
    r"security analyst|security researcher|security operations|secops|soc\b|"
    r"soc analyst|blue team|red team|purple team|penetration test\w*|pentest\w*|"
    r"offensive security|defensive security|ethical hack\w*|vulnerability\s+\w+|"
    r"vapt|threat\s+(?:intel\w*|hunt\w*|research\w*|detection)|detection engineer|"
    r"incident response|dfir|forensics|malware|reverse engineer\w*|siem|soar|"
    r"iam\b|identity\s+(?:and|&)\s+access|devsecops|grc\b|security compliance|"
    r"security governance|security risk|cryptograph\w*|zero trust|endpoint security|"
    r"noc\s*/\s*soc|exploit|bug bounty|security intern"
    r")\b",
    re.I,
)

SECURITY_FALSE_POSITIVE_RE = re.compile(
    r"\b("
    r"physical security|security guard|security officer|patrol|armed|food safety|"
    r"social security|environmental health|ehs|safety officer|loss prevention|"
    r"national security|immigration|bond security|securities trading|equity securities|"
    r"fixed income|mortgage"
    r")\b",
    re.I,
)

INTERN_RE = re.compile(
    r"\b(intern|internship|co-?op|apprentice\w*|industrial training|summer analyst|"
    r"winter analyst|security trainee)\b",
    re.I,
)

ENTRY_RE = re.compile(
    r"\b(new grad\w*|graduate|entry[- ]level|fresher\w*|junior|jr\.?|associate|"
    r"early career|level\s*1|tier\s*1|l1\b|trainee|analyst\s*i\b|engineer\s*i\b|"
    r"0\s*(?:-|–|to)\s*[012]\s*(?:years?|yrs?))\b",
    re.I,
)

SENIOR_EXCLUDE_RE = re.compile(
    r"\b(senior|sr\.?|staff|principal|lead\b(?!\s*gen)|manager|director|vp\b|"
    r"vice president|chief|ciso|head of|architect|distinguished|fellow|"
    r"iii\b|iv\b)\b",
    re.I,
)

HIGH_YEARS_RE = re.compile(
    r"(?:minimum|at least|requires?|\b)([4-9]|1\d)\s*\+?\s*(?:years?|yrs?)\s+"
    r"(?:of\s+)?(?:[\w-]+\s+){0,3}?experience",
    re.I,
)

INDIA_LOC_RE = re.compile(
    r"\b(india|bengaluru|bangalore|hyderabad|chennai|pune|mumbai|noida|"
    r"gurugram|gurgaon|delhi|kolkata|kochi|cochin|thiruvananthapuram|trivandrum|"
    r"coimbatore|ahmedabad|jaipur|indore|bhopal|kerala|tamil nadu|karnataka|"
    r"telangana|maharashtra|andhra pradesh)\b",
    re.I,
)

REMOTE_RE = re.compile(
    r"\b(remote|anywhere|worldwide|work from home|wfh|distributed|global remote)\b",
    re.I,
)

NON_INDIA_ONLY_RE = re.compile(
    r"\b(us only|usa only|u\.s\. only|united states only|uk only|eu only|"
    r"canada only|emea only|apac excluding india|must reside in the us|"
    r"must be located in the united states)\b",
    re.I,
)

TRACK_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("AppSec", re.compile(r"\b(appsec|application security|web security|sast|dast|devsecops|owasp|product security|prodsec)\b", re.I)),
    ("SOC / Blue Team", re.compile(r"\b(soc\b|security operations|secops|blue team|siem|soar|monitoring|l1\b|detection|triage)\b", re.I)),
    ("Red Team / Pentest", re.compile(r"\b(red team|pentest\w*|penetration|offensive|vapt|ethical hack\w*|exploit|adversary)\b", re.I)),
    ("Cloud Security", re.compile(r"\b(cloud security|aws security|gcp security|azure security|kubernetes security|k8s security|cspm|cnapp|container security)\b", re.I)),
    ("DFIR / Threat Intel", re.compile(r"\b(dfir|incident response|forensics|threat intel\w*|threat hunt\w*|malware|reverse engineer\w*)\b", re.I)),
    ("GRC", re.compile(r"\b(grc\b|governance|compliance|risk|audit|iso\s?27001|soc\s?2|privacy|third[- ]party risk)\b", re.I)),
    ("IAM / Product Sec", re.compile(r"\b(iam\b|identity|access management|okta|sso|oauth|zero trust|pam\b|cryptograph\w*)\b", re.I)),
    ("Network Security", re.compile(r"\b(network security|firewall|ids|ips|waf|noc|ddos|vpn|netsec)\b", re.I)),
]

# --- Open-world discovery regexes ---

ATS_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("greenhouse", re.compile(r"https?://(?:job-boards|boards)(?:\.eu)?\.greenhouse\.io/([A-Za-z0-9_-]{2,64})", re.I)),
    ("lever", re.compile(r"https?://jobs(?:\.eu)?\.lever\.co/([A-Za-z0-9._-]{2,64})", re.I)),
    ("ashby", re.compile(r"https?://jobs\.ashbyhq\.com/([A-Za-z0-9._-]{2,64})", re.I)),
    ("workday", re.compile(r"https?://([a-z0-9-]+)\.(wd\d+)\.myworkdayjobs\.com/(?:[a-z]{2}-[A-Z]{2}/)?([A-Za-z0-9_-]{2,80})", re.I)),
    ("smartrecruiters", re.compile(r"https?://jobs\.smartrecruiters\.com/([A-Za-z0-9._-]{2,64})", re.I)),
    ("oracle", re.compile(r"https?://([a-z0-9.-]+\.oraclecloud\.com)/hcmUI/CandidateExperience/[a-z]{2}/sites/([A-Za-z0-9_-]{2,64})", re.I)),
    ("eightfold", re.compile(r"https?://([a-z0-9.-]+\.eightfold\.ai)/careers", re.I)),
    ("keka", re.compile(r"https?://([a-z0-9-]+)\.keka\.com/careers/api/embedjobs/default/active/([0-9a-f-]{36})", re.I)),
]

IGNORED_DISCOVERY_SLUGS = {
    "embed",
    "api",
    "jobs",
    "careers",
    "static",
    "favicon.ico",
    "robots.txt",
}

DISCOVERY_GITHUB_QUERIES = [
    "cybersecurity+intern+greenhouse+in:readme",
    "infosec+internships+lever+OR+ashby+in:readme",
    "security+internship+list+2026+in:readme",
]


class _TextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in ("script", "style", "noscript"):
            self._skip += 1
        elif tag in ("p", "br", "li", "div", "h1", "h2", "h3", "h4", "tr"):
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag in ("script", "style", "noscript") and self._skip > 0:
            self._skip -= 1

    def handle_data(self, data: str) -> None:
        if self._skip == 0:
            self.parts.append(data)

    def text(self) -> str:
        raw = "".join(self.parts)
        lines = [re.sub(r"[ \t]+", " ", line).strip() for line in raw.splitlines()]
        return "\n".join(line for line in lines if line)


def html_to_text(raw: str) -> str:
    if not raw:
        return ""
    parser = _TextExtractor()
    try:
        parser.feed(html.unescape(raw))
        return parser.text()
    except Exception:
        return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html.unescape(raw))).strip()


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def fmt_ist(dt: datetime | None = None) -> str:
    target = dt or now_utc()
    return target.astimezone(IST).strftime("%Y-%m-%d %H:%M IST")


def safe_url(url: str | None) -> str:
    if not url:
        return ""
    u = url.strip()
    parsed = urllib.parse.urlsplit(u)
    if parsed.scheme in ("http", "https") and parsed.netloc:
        return u
    return ""


def canonical_url(url: str) -> str:
    parsed = urllib.parse.urlsplit(url)
    host = parsed.netloc.lower().removeprefix("www.")
    path = parsed.path.rstrip("/").lower()
    qs = []
    for k, v in urllib.parse.parse_qsl(parsed.query, keep_blank_values=False):
        kl = k.lower()
        if kl.startswith("utm_") or kl.startswith("lever-source") or kl in TRACKING_PARAMS:
            continue
        qs.append((k, v))
    qs.sort()
    query = urllib.parse.urlencode(qs)
    return urllib.parse.urlunsplit(("", host, path, query, ""))


def parse_timestamp(val: Any) -> str | None:
    if val is None or val == "":
        return None
    if isinstance(val, (int, float)):
        secs = val / 1000.0 if val > 1e11 else float(val)
        try:
            return datetime.fromtimestamp(secs, tz=timezone.utc).isoformat()
        except Exception:
            return None
    s = str(val).strip()
    if s.isdigit() and len(s) in (10, 13):
        return parse_timestamp(int(s))
    s_norm = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", s).replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(s_norm)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()
    except Exception:
        m = re.search(r"(20\d{2}-\d{2}-\d{2})", s)
        return f"{m.group(1)}T00:00:00+00:00" if m else None


def atomic_write_json(path: str, payload: dict[str, Any]) -> None:
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.replace(tmp, path)


class SourceError(Exception):
    def __init__(self, message: str, blocked: bool = False, http_status: int | None = None) -> None:
        super().__init__(message)
        self.blocked = blocked
        self.http_status = http_status


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


class PoliteClient:
    """robots.txt-aware, rate-limited stdlib HTTP client."""

    def __init__(self) -> None:
        self._last_hit: dict[str, float] = {}
        self._robots: dict[str, urllib.robotparser.RobotFileParser | str | None] = {}
        self._delays: dict[str, float] = {}
        self._opener = urllib.request.build_opener(_NoRedirect())

    def _wait(self, host: str, min_override: float | None = None) -> None:
        delay = max(min_override or MIN_INTERVAL_SEC, self._delays.get(host, 0.0))
        prev = self._last_hit.get(host, 0.0)
        sleep_for = (prev + delay) - time.monotonic()
        if sleep_for > 0:
            time.sleep(sleep_for)
        self._last_hit[host] = time.monotonic()

    def _check_robots(self, url: str) -> None:
        parsed = urllib.parse.urlsplit(url)
        if parsed.path == "/robots.txt":
            return
        origin = f"{parsed.scheme}://{parsed.netloc}"
        host = parsed.netloc.lower()
        if origin not in self._robots:
            rp_url = f"{origin}/robots.txt"
            self._wait(host, min_override=0.5)
            req = urllib.request.Request(rp_url, headers={"User-Agent": USER_AGENT})
            try:
                with self._opener.open(req, timeout=15) as resp:
                    ctype = resp.headers.get("Content-Type", "").lower()
                    body = resp.read(MAX_ROBOTS_BYTES).decode("utf-8", errors="replace")
                    if "text/html" in ctype or body.lstrip().lower().startswith(("<!doctype html", "<html")):
                        self._robots[origin] = "blocked"
                    else:
                        rp = urllib.robotparser.RobotFileParser()
                        rp.parse(body.splitlines())
                        cd = rp.crawl_delay(ROBOTS_TOKEN) or rp.crawl_delay("*")
                        if cd is not None:
                            self._delays[host] = max(self._delays.get(host, 0.0), min(float(cd), 30.0))
                        self._robots[origin] = rp
            except urllib.error.HTTPError as e:
                if e.code in (401, 403):
                    self._robots[origin] = "blocked"
                elif 300 <= e.code < 400:
                    loc = e.headers.get("Location", "")
                    if "/robots.txt" in loc:
                        self._robots[origin] = None
                    else:
                        self._robots[origin] = "blocked"
                elif 400 <= e.code < 500:
                    self._robots[origin] = None
                else:
                    self._robots[origin] = None
            except Exception:
                self._robots[origin] = None

        entry = self._robots[origin]
        if entry == "blocked":
            raise SourceError(f"robots.txt blocked or HTML wall on {origin}", blocked=True)
        if isinstance(entry, urllib.robotparser.RobotFileParser):
            path_q = urllib.parse.urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
            if not entry.can_fetch(ROBOTS_TOKEN, path_q):
                raise SourceError(f"Disallowed by robots.txt: {path_q}", blocked=True)

    def request(
        self,
        url: str,
        method: str = "GET",
        body_bytes: bytes | None = None,
        headers: dict[str, str] | None = None,
        min_interval: float | None = None,
        skip_robots: bool = False,
    ) -> tuple[int, str, str]:
        current = url
        for _hop in range(MAX_REDIRECTS + 1):
            parsed = urllib.parse.urlsplit(current)
            if parsed.scheme not in ("http", "https") or not parsed.netloc:
                raise SourceError(f"Unsafe URL scheme: {current}", blocked=True)
            if not skip_robots:
                self._check_robots(current)

            host = parsed.netloc.lower()
            hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json, text/html, */*;q=0.8"}
            if headers:
                hdrs.update(headers)

            for attempt in range(3):
                self._wait(host, min_override=min_interval)
                req = urllib.request.Request(current, data=body_bytes, headers=hdrs, method=method)
                try:
                    with self._opener.open(req, timeout=25) as resp:
                        raw = resp.read(MAX_BODY_BYTES)
                        text = raw.decode("utf-8", errors="replace")
                        ctype = resp.headers.get("Content-Type", "").lower()
                        if "html" in ctype:
                            head = text[:60_000].lower()
                            if any(marker in head for marker in CHALLENGE_MARKERS):
                                raise SourceError(f"Challenge page returned by {host}", blocked=True, http_status=resp.status)
                        return resp.status, ctype, text
                except urllib.error.HTTPError as e:
                    if e.code in (301, 302, 303, 307, 308):
                        loc = e.headers.get("Location")
                        if not loc:
                            raise SourceError(f"Redirect {e.code} missing Location", http_status=e.code)
                        current = urllib.parse.urljoin(current, loc)
                        break
                    if e.code in (401, 403):
                        raise SourceError(f"HTTP {e.code} from {host} (not bypassed)", blocked=True, http_status=e.code)
                    if e.code == 429 or e.code >= 500:
                        if attempt < 2:
                            ra = e.headers.get("Retry-After")
                            wait = min(int(ra), 30) if (ra and ra.isdigit()) else min(2 ** (attempt + 1), 15)
                            time.sleep(wait)
                            continue
                    raise SourceError(f"HTTP {e.code} from {host}", http_status=e.code)
                except SourceError:
                    raise
                except Exception as exc:
                    if attempt < 2:
                        time.sleep(2 * (attempt + 1))
                        continue
                    raise SourceError(f"Network error for {host}: {exc}")
            else:
                continue
        raise SourceError(f"Too many redirects for {url}")

    def get_json(self, url: str, headers: dict[str, str] | None = None, min_interval: float | None = None, skip_robots: bool = False) -> Any:
        code, _ctype, body = self.request(url, headers=headers, min_interval=min_interval, skip_robots=skip_robots)
        if code != 200:
            raise SourceError(f"Unexpected HTTP {code}", http_status=code)
        try:
            return json.loads(body)
        except Exception as exc:
            raise SourceError(f"Invalid JSON from {url}: {exc}")

    def post_json(self, url: str, payload: dict[str, Any], headers: dict[str, str] | None = None) -> Any:
        hdrs = {"Content-Type": "application/json", "Accept": "application/json"}
        if headers:
            hdrs.update(headers)
        code, _ctype, body = self.request(url, method="POST", body_bytes=json.dumps(payload).encode("utf-8"), headers=hdrs)
        if code != 200:
            raise SourceError(f"Unexpected HTTP {code}", http_status=code)
        try:
            return json.loads(body)
        except Exception as exc:
            raise SourceError(f"Invalid JSON from {url}: {exc}")


# --- Classification ---

def is_security_role(title: str, department: str, description: str) -> bool:
    t_and_d = f"{title} {department}"
    if SECURITY_FALSE_POSITIVE_RE.search(title):
        return False
    if SECURITY_POSITIVE_RE.search(t_and_d):
        return True
    # Only fall back to description if title looks technical/analyst/intern
    if re.search(r"\b(intern|trainee|analyst|engineer|researcher|associate|specialist)\b", title, re.I):
        hits = len(SECURITY_POSITIVE_RE.findall(description[:3000]))
        return hits >= 3
    return False


def classify_level(title: str, emp_type: str, description: str) -> str | None:
    if INTERN_RE.search(title) or "intern" in (emp_type or "").lower():
        return "Internship"
    if SENIOR_EXCLUDE_RE.search(title):
        return None
    if ENTRY_RE.search(title):
        return "Entry-Level"
    m = HIGH_YEARS_RE.search(description[:4000])
    if m:
        return None
    if re.search(r"\b(0\s*(?:-|–|to)\s*[012]\s*(?:years?|yrs?)|fresher|entry[- ]level|new grad)\b", description[:2500], re.I):
        return "Entry-Level"
    return None


def classify_tracks(title: str, department: str, description: str) -> list[str]:
    blob = f"{title} {department} {description[:2000]}"
    found = [name for name, pat in TRACK_RULES if pat.search(blob)]
    return found[:3] if found else ["General Security"]


def classify_eligibility(location: str, is_remote: bool, description: str) -> tuple[str, bool]:
    loc_low = (location or "").lower()
    in_india = bool(INDIA_LOC_RE.search(loc_low))
    rem = is_remote or bool(REMOTE_RE.search(loc_low))
    desc_head = description[:2500]
    non_india_only = bool(NON_INDIA_ONLY_RE.search(loc_low) or NON_INDIA_ONLY_RE.search(desc_head))

    if in_india and rem:
        return "India Remote", True
    if in_india:
        return "India", True
    if rem and not non_india_only:
        return "Global Remote", True
    return "Global", False


def build_job(
    entry: dict[str, Any],
    native_id: str,
    title: str,
    department: str,
    location: str,
    is_remote: bool,
    emp_type: str,
    posted_at: Any,
    apply_url: str,
    description_raw: str,
    board_url: str,
) -> dict[str, Any] | None:
    title = title.strip()
    url = safe_url(apply_url)
    if not title or not url:
        return None
    desc = html_to_text(description_raw)
    if not is_security_role(title, department, desc):
        return None
    level = classify_level(title, emp_type, desc)
    if not level:
        return None

    eligibility, india_eligible = classify_eligibility(location, is_remote, desc)
    tracks = classify_tracks(title, department, desc)
    canon = canonical_url(url)
    job_id = hashlib.sha1(f"{entry['id']}:{native_id}:{canon}".encode("utf-8")).hexdigest()[:16]
    snippet = re.sub(r"\s+", " ", desc)[:260].strip()

    return {
        "id": job_id,
        "company": entry["company"],
        "company_id": entry["id"],
        "platform": entry["platform"],
        "title": title,
        "level": level,
        "tracks": tracks,
        "eligibility": eligibility,
        "india_eligible": india_eligible,
        "location": location.strip() or ("Remote" if is_remote else "Unspecified"),
        "remote": is_remote or bool(REMOTE_RE.search(location)),
        "employment_type": emp_type.strip() or ("Internship" if level == "Internship" else "Full-time"),
        "posted_at": parse_timestamp(posted_at),
        "apply_url": url,
        "canonical_url": canon,
        "board_url": board_url,
        "snippet": snippet,
    }


# --- ATS Adapters ---

def board_url_for(entry: dict[str, Any]) -> str:
    p, cfg = entry["platform"], entry["config"]
    if p == "greenhouse":
        return f"https://job-boards.greenhouse.io/{cfg['slug']}"
    if p == "lever":
        host = "jobs.eu.lever.co" if "eu." in cfg.get("host", "") else "jobs.lever.co"
        return f"https://{host}/{cfg['slug']}"
    if p == "ashby":
        return f"https://jobs.ashbyhq.com/{cfg['slug']}"
    if p == "workday":
        return f"https://{cfg['tenant']}.{cfg['pod']}.myworkdayjobs.com/{cfg['site']}"
    if p == "smartrecruiters":
        return f"https://jobs.smartrecruiters.com/{cfg['slug']}"
    if p == "oracle":
        return f"https://{cfg['host']}/hcmUI/CandidateExperience/en/sites/{cfg['site']}/jobs"
    if p == "eightfold":
        return f"{cfg['base'].rstrip('/')}/careers?domain={urllib.parse.quote(cfg['domain'])}&location={urllib.parse.quote(cfg.get('location', 'India'))}"
    if p == "keka":
        base = cfg["feed"].split("/careers/")[0]
        return f"{base}/careers"
    return ""


def fetch_greenhouse(entry: dict[str, Any], client: PoliteClient) -> list[dict[str, Any]]:
    slug = entry["config"]["slug"]
    data = client.get_json(f"https://boards-api.greenhouse.io/v1/boards/{urllib.parse.quote(slug)}/jobs?content=true")
    burl = board_url_for(entry)
    out = []
    for item in data.get("jobs", []):
        loc_parts = []
        if isinstance(item.get("location"), dict) and item["location"].get("name"):
            loc_parts.append(item["location"]["name"])
        for off in item.get("offices") or []:
            if off.get("name") and off["name"] not in loc_parts:
                loc_parts.append(off["name"])
        dept = ", ".join(d.get("name", "") for d in (item.get("departments") or []) if d.get("name"))
        emp = ""
        for meta in item.get("metadata") or []:
            name = str(meta.get("name", "")).lower()
            if name in ("employment type", "time type", "job type") and meta.get("value"):
                emp = str(meta["value"])
                break
        loc = " | ".join(loc_parts)
        job = build_job(
            entry,
            str(item.get("id", "")),
            str(item.get("title", "")),
            dept,
            loc,
            bool(REMOTE_RE.search(loc)),
            emp,
            item.get("first_published") or item.get("updated_at"),
            str(item.get("absolute_url", "")),
            str(item.get("content", "")),
            burl,
        )
        if job:
            out.append(job)
    return out


def fetch_lever(entry: dict[str, Any], client: PoliteClient) -> list[dict[str, Any]]:
    cfg = entry["config"]
    host = cfg.get("host", "api.lever.co")
    data = client.get_json(f"https://{host}/v0/postings/{urllib.parse.quote(cfg['slug'])}?mode=json")
    if not isinstance(data, list):
        raise SourceError("Lever response was not a list")
    burl = board_url_for(entry)
    out = []
    for item in data:
        cats = item.get("categories") or {}
        locs = [cats.get("location", "")] + list(cats.get("allLocations") or [])
        loc = "; ".join(dict.fromkeys(x.strip() for x in locs if x and str(x).strip()))
        if item.get("country") and str(item["country"]).upper() == "IN" and "india" not in loc.lower():
            loc = f"{loc}, India" if loc else "India"
        desc_parts = [str(item.get("descriptionPlain") or item.get("description") or "")]
        for lst in item.get("lists") or []:
            desc_parts.append(str(lst.get("text", "")))
            desc_parts.append(str(lst.get("content", "")))
        desc_parts.append(str(item.get("additionalPlain") or item.get("additional") or ""))
        is_rem = str(item.get("workplaceType", "")).lower() == "remote" or bool(REMOTE_RE.search(loc))
        job = build_job(
            entry,
            str(item.get("id", "")),
            str(item.get("text", "")),
            str(cats.get("department") or cats.get("team") or ""),
            loc,
            is_rem,
            str(cats.get("commitment", "")),
            item.get("createdAt"),
            str(item.get("hostedUrl") or item.get("applyUrl") or ""),
            "\n".join(desc_parts),
            burl,
        )
        if job:
            out.append(job)
    return out


def fetch_ashby(entry: dict[str, Any], client: PoliteClient) -> list[dict[str, Any]]:
    slug = entry["config"]["slug"]
    data = client.get_json(f"https://api.ashbyhq.com/posting-api/job-board/{urllib.parse.quote(slug)}")
    burl = board_url_for(entry)
    out = []
    for item in data.get("jobs", []):
        if item.get("isListed") is False:
            continue
        locs = [str(item.get("location", ""))]
        for s in item.get("secondaryLocations") or []:
            if s.get("location"):
                locs.append(str(s["location"]))
        postal = ((item.get("address") or {}).get("postalAddress") or {}).get("addressCountry")
        if postal:
            locs.append(str(postal))
        loc = " | ".join(dict.fromkeys(x.strip() for x in locs if x.strip()))
        is_rem = bool(item.get("isRemote")) or str(item.get("workplaceType", "")).lower() == "remote" or bool(REMOTE_RE.search(loc))
        emp_map = {"FullTime": "Full-time", "PartTime": "Part-time", "Intern": "Internship", "Contract": "Contract", "Temporary": "Temporary"}
        emp = emp_map.get(str(item.get("employmentType", "")), str(item.get("employmentType", "")))
        job = build_job(
            entry,
            str(item.get("id", "")),
            str(item.get("title", "")),
            str(item.get("department") or item.get("team") or ""),
            loc,
            is_rem,
            emp,
            item.get("publishedAt"),
            str(item.get("jobUrl") or item.get("applyUrl") or ""),
            str(item.get("descriptionHtml") or item.get("descriptionPlain") or ""),
            burl,
        )
        if job:
            out.append(job)
    return out


def fetch_workday(entry: dict[str, Any], client: PoliteClient) -> list[dict[str, Any]]:
    cfg = entry["config"]
    base = f"https://{cfg['tenant']}.{cfg['pod']}.myworkdayjobs.com"
    search_url = f"{base}/wday/cxs/{cfg['tenant']}/{cfg['site']}/jobs"
    burl = board_url_for(entry)
    seen_paths: set[str] = set()
    candidates: list[dict[str, Any]] = []

    for query in ("security", "cyber"):
        offset = 0
        for _page in range(WORKDAY_MAX_PAGES):
            body = {"appliedFacets": {}, "limit": 20, "offset": offset, "searchText": query}
            data = client.post_json(search_url, body)
            postings = data.get("jobPostings") or []
            if not postings:
                break
            for post in postings:
                ep = str(post.get("externalPath", ""))
                if not ep or ep in seen_paths:
                    continue
                seen_paths.add(ep)
                title = str(post.get("title", ""))
                if is_security_role(title, "", "") and (INTERN_RE.search(title) or not SENIOR_EXCLUDE_RE.search(title)):
                    candidates.append(post)
            offset += len(postings)
            if offset >= int(data.get("total") or 0):
                break

    out = []
    for post in candidates[:WORKDAY_MAX_DETAILS]:
        ep = str(post["externalPath"])
        detail_url = f"{base}/wday/cxs/{cfg['tenant']}/{cfg['site']}{ep}"
        try:
            detail = client.get_json(detail_url).get("jobPostingInfo") or {}
        except SourceError:
            detail = {}
        loc = str(detail.get("location") or post.get("locationsText") or "")
        add_locs = detail.get("additionalLocations") or []
        if add_locs:
            loc = " | ".join([loc] + [str(x) for x in add_locs if x])
        country = ((detail.get("country") or {}).get("descriptor")) or ""
        if country and country.lower() not in loc.lower():
            loc = f"{loc}, {country}".strip(", ")
        rem_text = str(detail.get("remoteType") or "")
        is_rem = "remote" in rem_text.lower() or bool(REMOTE_RE.search(loc))
        apply_url = str(detail.get("externalUrl") or f"{base}/{cfg['site']}{ep}")
        job = build_job(
            entry,
            ep.replace("/", "~"),
            str(detail.get("title") or post.get("title") or ""),
            "",
            loc,
            is_rem,
            str(detail.get("timeType") or ""),
            detail.get("startDate") or post.get("postedOn"),
            apply_url,
            str(detail.get("jobDescription") or ""),
            burl,
        )
        if job:
            out.append(job)
    return out


def fetch_smartrecruiters(entry: dict[str, Any], client: PoliteClient) -> list[dict[str, Any]]:
    slug = entry["config"]["slug"]
    url = f"https://api.smartrecruiters.com/v1/companies/{urllib.parse.quote(slug)}/postings?q=security&limit=100&offset=0"
    data = client.get_json(url)
    burl = board_url_for(entry)
    out = []
    for item in data.get("content") or []:
        loc_obj = item.get("location") or {}
        loc = ", ".join(str(x) for x in (loc_obj.get("city"), loc_obj.get("region"), loc_obj.get("country")) if x)
        is_rem = bool(loc_obj.get("remote")) or bool(REMOTE_RE.search(loc))
        jid = str(item.get("id", ""))
        apply_url = f"https://jobs.smartrecruiters.com/{slug}/{jid}"
        desc_str = " ".join(
            str(((item.get("jobAd") or {}).get("sections") or {}).get(k, {}).get("text", ""))
            for k in ("jobDescription", "qualifications")
        )
        job = build_job(
            entry,
            jid,
            str(item.get("name", "")),
            str((item.get("department") or {}).get("label", "")),
            loc,
            is_rem,
            str((item.get("typeOfEmployment") or {}).get("label", "")),
            item.get("releasedDate"),
            apply_url,
            desc_str or str(item.get("name", "")),
            burl,
        )
        if job:
            out.append(job)
    return out


def fetch_oracle(entry: dict[str, Any], client: PoliteClient) -> list[dict[str, Any]]:
    cfg = entry["config"]
    host, site = cfg["host"], cfg["site"]
    url = (
        f"https://{host}/hcmRestApi/resources/latest/recruitingCEJobRequisitions"
        f"?onlyData=true&expand=requisitionList.secondaryLocations"
        f"&finder=findReqs;siteNumber={urllib.parse.quote(site)},keyword=security,limit=25,offset=0,sortBy=POSTING_DATES_DESC"
    )
    data = client.get_json(url)
    items = data.get("items") or []
    reqs = items[0].get("requisitionList", []) if items else []
    burl = board_url_for(entry)
    out = []
    for r in reqs:
        rid = str(r.get("Id", ""))
        locs = [str(r.get("PrimaryLocation", ""))]
        for s in r.get("secondaryLocations") or []:
            if s.get("Name"):
                locs.append(str(s["Name"]))
        loc = " | ".join(dict.fromkeys(x.strip() for x in locs if x.strip()))
        apply_url = f"https://{host}/hcmUI/CandidateExperience/en/sites/{site}/job/{rid}"
        desc = " ".join(str(r.get(k, "")) for k in ("ShortDescriptionStr", "ExternalDescriptionStr"))
        job = build_job(
            entry,
            rid,
            str(r.get("Title", "")),
            str(r.get("JobFamily", "")),
            loc,
            bool(REMOTE_RE.search(loc)),
            str(r.get("JobSchedule") or r.get("WorkerType") or ""),
            r.get("PostedDate"),
            apply_url,
            desc,
            burl,
        )
        if job:
            out.append(job)
    return out


def fetch_eightfold(entry: dict[str, Any], client: PoliteClient) -> list[dict[str, Any]]:
    cfg = entry["config"]
    base = cfg["base"].rstrip("/")
    domain = cfg["domain"]
    loc_q = cfg.get("location", "India")
    url = (
        f"{base}/api/pcsx/search?domain={urllib.parse.quote(domain)}"
        f"&query=security&location={urllib.parse.quote(loc_q)}&start=0&num=10"
    )
    data = client.get_json(url, min_interval=EIGHTFOLD_INTERVAL_SEC)
    positions = ((data.get("data") or {}).get("positions")) or data.get("positions") or []
    burl = board_url_for(entry)
    out = []
    for pos in positions:
        pid = str(pos.get("id", ""))
        locs = pos.get("locations") or ([pos["location"]] if pos.get("location") else [])
        loc = " | ".join(str(x) for x in locs if x)
        pub = pos.get("canonicalPositionUrl") or f"{base}/careers/job/{pid}"
        wm = str(pos.get("workLocationOption") or "")
        is_rem = "remote" in wm.lower() or bool(REMOTE_RE.search(loc))
        job = build_job(
            entry,
            pid,
            str(pos.get("name") or pos.get("title") or ""),
            str(pos.get("department") or ""),
            loc,
            is_rem,
            "",
            pos.get("t_create") or pos.get("postedTs"),
            str(pub),
            str(pos.get("job_description") or pos.get("name") or ""),
            burl,
        )
        if job:
            out.append(job)
    return out


def fetch_keka(entry: dict[str, Any], client: PoliteClient) -> list[dict[str, Any]]:
    feed = entry["config"]["feed"]
    base = feed.split("/careers/")[0]
    data = client.get_json(feed)
    items = data if isinstance(data, list) else data.get("jobs", data.get("data", []))
    burl = board_url_for(entry)
    out = []
    for item in items or []:
        jid = str(item.get("id", ""))
        locs = []
        for jl in item.get("jobLocations") or []:
            parts = [jl.get("city"), jl.get("name"), jl.get("countryName")]
            s = ", ".join(str(x) for x in parts if x)
            if s:
                locs.append(s)
        loc = " | ".join(dict.fromkeys(locs)) or "India"
        skills = " ".join(str(s) for s in (item.get("skillNames") or []))
        desc = f"{item.get('description', '')}\n{skills}"
        job = build_job(
            entry,
            jid,
            str(item.get("title", "")),
            str(item.get("departmentName", "")),
            loc,
            bool(REMOTE_RE.search(loc)),
            str(item.get("jobType", "")),
            item.get("publishedOn"),
            f"{base}/careers/jobdetails/{jid}",
            desc,
            burl,
        )
        if job:
            out.append(job)
    return out


ADAPTERS = {
    "greenhouse": fetch_greenhouse,
    "lever": fetch_lever,
    "ashby": fetch_ashby,
    "workday": fetch_workday,
    "smartrecruiters": fetch_smartrecruiters,
    "oracle": fetch_oracle,
    "eightfold": fetch_eightfold,
    "keka": fetch_keka,
}


# --- Open-World Discovery ---

def extract_ats_candidates(text: str) -> list[dict[str, Any]]:
    found: dict[str, dict[str, Any]] = {}
    for platform, pat in ATS_PATTERNS:
        for m in pat.finditer(text):
            if platform in ("greenhouse", "lever", "ashby", "smartrecruiters"):
                slug = m.group(1).strip("/.,)")
                if slug.lower() in IGNORED_DISCOVERY_SLUGS:
                    continue
                cfg = {"slug": slug}
                if platform == "lever":
                    cfg["host"] = "api.eu.lever.co" if "eu.lever.co" in m.group(0).lower() else "api.lever.co"
                eid = f"{platform}:{slug.lower()}"
                comp = slug.replace("-", " ").replace("_", " ").title()
            elif platform == "workday":
                tenant, pod, site = m.group(1).lower(), m.group(2).lower(), m.group(3)
                cfg = {"tenant": tenant, "pod": pod, "site": site}
                eid = f"workday:{tenant}"
                comp = tenant.replace("-", " ").title()
            elif platform == "oracle":
                host, site = m.group(1).lower(), m.group(2)
                cfg = {"host": host, "site": site}
                eid = f"oracle:{host.split('.')[0]}"
                comp = host.split(".")[0].title()
            elif platform == "eightfold":
                host = m.group(1).lower()
                dom = host.replace(".eightfold.ai", ".com")
                cfg = {"base": f"https://{host}", "domain": dom, "location": "India"}
                eid = f"eightfold:{dom.split('.')[0]}"
                comp = dom.split(".")[0].title()
            elif platform == "keka":
                acct, board_id = m.group(1).lower(), m.group(2).lower()
                cfg = {"feed": f"https://{acct}.keka.com/careers/api/embedjobs/default/active/{board_id}"}
                eid = f"keka:{acct}"
                comp = acct.title()
            else:
                continue
            found.setdefault(eid, {"id": eid, "company": comp, "platform": platform, "config": cfg})
    return list(found.values())


def discover_new_entries(
    existing_ids: set[str],
    client: PoliteClient,
    log: list[str],
) -> list[dict[str, Any]]:
    """Keyless public repo README discovery + optional EXTRA_DISCOVERY_URLS feeds."""
    candidate_map: dict[str, dict[str, Any]] = {}
    gh_headers = {"Accept": "application/vnd.github+json"}
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        gh_headers["Authorization"] = f"Bearer {token}"

    extra_urls = [u.strip() for u in os.environ.get("EXTRA_DISCOVERY_URLS", "").split(",") if u.strip()]
    for u in extra_urls[:10]:
        try:
            _code, _ct, body = client.request(u)
            extracted = extract_ats_candidates(body)
            for cand in extracted:
                if cand["id"] not in existing_ids:
                    candidate_map[cand["id"]] = cand
            log.append(f"Discovery feed {u}: scanned, {len(extracted)} ATS links seen.")
        except SourceError as exc:
            log.append(f"Discovery feed skipped ({u}): {exc}")

    for q in DISCOVERY_GITHUB_QUERIES:
        api_url = f"https://api.github.com/search/repositories?q={q}&sort=updated&per_page=5"
        try:
            res = client.get_json(api_url, headers=gh_headers, min_interval=2.0, skip_robots=True)
            repos = res.get("items") or []
            for repo in repos[:4]:
                full = repo.get("full_name")
                branch = repo.get("default_branch", "main")
                if not full:
                    continue
                raw_url = f"https://raw.githubusercontent.com/{full}/{branch}/README.md"
                try:
                    _code, _ct, md = client.request(raw_url, min_interval=1.0, skip_robots=True)
                    for cand in extract_ats_candidates(md):
                        if cand["id"] not in existing_ids:
                            candidate_map[cand["id"]] = cand
                except SourceError:
                    continue
            log.append(f"GitHub discovery '{q}': checked {min(len(repos), 4)} repos.")
        except SourceError as exc:
            log.append(f"GitHub discovery '{q}' skipped: {exc}")

    verified: list[dict[str, Any]] = []
    for cand in list(candidate_map.values())[:MAX_DISCOVERED_PER_RUN]:
        adapter = ADAPTERS.get(cand["platform"])
        if not adapter:
            continue
        try:
            _ = adapter(cand, client)
            cand.update(
                {
                    "origin": "discovered",
                    "status": "healthy",
                    "consecutive_failures": 0,
                    "discovered_at_ist": fmt_ist(),
                }
            )
            verified.append(cand)
            log.append(f"Verified & added new ATS: {cand['id']}")
        except SourceError as exc:
            log.append(f"Discarded candidate {cand['id']}: {exc}")
    return verified


# --- Main Pipeline ---

def load_json(path: str, default: dict[str, Any]) -> dict[str, Any]:
    if not os.path.exists(path):
        return default
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def add_manual_url(registry: dict[str, Any], raw_url: str, client: PoliteClient) -> None:
    cands = extract_ats_candidates(raw_url)
    if not cands:
        print(f"No supported ATS pattern found in: {raw_url}", file=sys.stderr)
        sys.exit(1)
    cand = cands[0]
    existing = {e["id"] for e in registry.get("entries", [])}
    if cand["id"] in existing:
        print(f"Already registered: {cand['id']}")
        return
    adapter = ADAPTERS[cand["platform"]]
    jobs = adapter(cand, client)
    cand.update({"origin": "manual", "status": "healthy", "consecutive_failures": 0, "discovered_at_ist": fmt_ist()})
    registry["entries"].append(cand)
    registry["updated_at_ist"] = fmt_ist()
    atomic_write_json(REGISTRY_PATH, registry)
    print(f"Added {cand['id']} ({len(jobs)} matching security intern/entry jobs found).")


def run_sync(no_discovery: bool = False, recheck_pruned: bool = False) -> None:
    client = PoliteClient()
    started = now_utc()
    run_log: list[str] = [f"Sync started at {fmt_ist(started)}"]

    registry = load_json(REGISTRY_PATH, {"schema_version": 1, "entries": []})
    prev_jobs_doc = load_json(JOBS_PATH, {"jobs": []})
    prev_by_company: dict[str, list[dict[str, Any]]] = {}
    for j in prev_jobs_doc.get("jobs", []):
        prev_by_company.setdefault(j.get("company_id", ""), []).append(j)

    entries: list[dict[str, Any]] = registry.get("entries", [])
    existing_ids = {e["id"] for e in entries}

    newly_discovered: list[dict[str, Any]] = []
    if not no_discovery:
        newly_discovered = discover_new_entries(existing_ids, client, run_log)
        entries.extend(newly_discovered)

    feed_health: list[dict[str, Any]] = []
    all_jobs: list[dict[str, Any]] = []
    seen_canon: set[str] = set()

    for entry in entries:
        eid = entry["id"]
        platform = entry["platform"]
        if entry.get("status") == "pruned" and not recheck_pruned:
            feed_health.append(
                {
                    "id": eid,
                    "company": entry["company"],
                    "platform": platform,
                    "origin": entry.get("origin", "seed"),
                    "status": "pruned",
                    "matched_jobs": 0,
                    "failures": entry.get("consecutive_failures", 0),
                    "board_url": board_url_for(entry),
                    "note": entry.get("last_error", "Auto-pruned after repeated failures"),
                }
            )
            continue

        adapter = ADAPTERS.get(platform)
        if not adapter:
            continue

        try:
            jobs = adapter(entry, client)
            entry["status"] = "healthy" if jobs else "empty"
            entry["consecutive_failures"] = 0
            entry["last_success_ist"] = fmt_ist()
            entry["last_error"] = ""
            for j in jobs:
                ck = j["canonical_url"]
                if ck not in seen_canon:
                    seen_canon.add(ck)
                    all_jobs.append(j)
            feed_health.append(
                {
                    "id": eid,
                    "company": entry["company"],
                    "platform": platform,
                    "origin": entry.get("origin", "seed"),
                    "status": entry["status"],
                    "matched_jobs": len(jobs),
                    "failures": 0,
                    "board_url": board_url_for(entry),
                    "note": f"{len(jobs)} matching role(s)",
                }
            )
        except SourceError as exc:
            fails = int(entry.get("consecutive_failures", 0)) + 1
            entry["consecutive_failures"] = fails
            entry["last_error"] = str(exc)[:240]
            if fails >= PRUNE_AFTER_FAILURES:
                entry["status"] = "pruned"
                run_log.append(f"Auto-pruned {eid} after {fails} failures: {exc}")
            elif exc.blocked:
                entry["status"] = "blocked"
            else:
                entry["status"] = "error"

            # Retain previous postings briefly during transient failures
            if fails <= KEEP_ON_TRANSIENT_RUNS:
                for old in prev_by_company.get(eid, []):
                    ck = old.get("canonical_url", old.get("apply_url", ""))
                    if ck and ck not in seen_canon:
                        seen_canon.add(ck)
                        all_jobs.append(old)

            feed_health.append(
                {
                    "id": eid,
                    "company": entry["company"],
                    "platform": platform,
                    "origin": entry.get("origin", "seed"),
                    "status": entry["status"],
                    "matched_jobs": 0,
                    "failures": fails,
                    "board_url": board_url_for(entry),
                    "note": entry["last_error"],
                }
            )
        except Exception as exc:
            fails = int(entry.get("consecutive_failures", 0)) + 1
            entry["consecutive_failures"] = fails
            entry["last_error"] = str(exc)[:240]
            entry["status"] = "pruned" if fails >= PRUNE_AFTER_FAILURES else "error"
            feed_health.append(
                {
                    "id": eid,
                    "company": entry["company"],
                    "platform": platform,
                    "origin": entry.get("origin", "seed"),
                    "status": entry["status"],
                    "matched_jobs": 0,
                    "failures": fails,
                    "board_url": board_url_for(entry),
                    "note": entry["last_error"],
                }
            )

    # Sort: India-eligible first, Internships first, newest posted first
    all_jobs.sort(
        key=lambda j: (
            0 if j.get("india_eligible") else 1,
            0 if j.get("level") == "Internship" else 1,
            j.get("posted_at") or "0000-00-00",
        ),
        reverse=False,
    )
    # Re-sort cleanly so posted_at is descending within buckets
    all_jobs.sort(key=lambda j: j.get("posted_at") or "", reverse=True)
    all_jobs.sort(key=lambda j: (0 if j.get("india_eligible") else 1, 0 if j.get("level") == "Internship" else 1))

    ended = now_utc()
    healthy = sum(1 for f in feed_health if f["status"] in ("healthy", "empty"))
    pruned = sum(1 for f in feed_health if f["status"] == "pruned")
    run_log.append(
        f"Sync completed at {fmt_ist(ended)}: {len(all_jobs)} drops across "
        f"{healthy}/{len(feed_health)} reachable feeds, +{len(newly_discovered)} discovered, {pruned} pruned."
    )

    registry["entries"] = entries
    registry["updated_at_ist"] = fmt_ist(ended)
    atomic_write_json(REGISTRY_PATH, registry)

    jobs_doc = {
        "schema_version": 1,
        "synced_at_utc": ended.isoformat(),
        "synced_at_ist": fmt_ist(ended),
        "stats": {
            "total_jobs": len(all_jobs),
            "internships": sum(1 for j in all_jobs if j["level"] == "Internship"),
            "entry_level": sum(1 for j in all_jobs if j["level"] == "Entry-Level"),
            "india_eligible": sum(1 for j in all_jobs if j.get("india_eligible")),
            "registry_total": len(entries),
            "healthy_feeds": healthy,
            "newly_discovered": len(newly_discovered),
            "pruned_feeds": pruned,
        },
        "discovery_log": run_log[-40:],
        "feed_health": feed_health,
        "jobs": all_jobs,
    }
    atomic_write_json(JOBS_PATH, jobs_doc)
    print(run_log[-1])


def main() -> None:
    parser = argparse.ArgumentParser(description="0xDrop discovery & ATS verification")
    parser.add_argument("--no-discovery", action="store_true", help="Skip open-world discovery phase")
    parser.add_argument("--recheck-pruned", action="store_true", help="Retry previously pruned registries")
    parser.add_argument("--add", type=str, help="Manually verify & add an ATS careers URL")
    args = parser.parse_args()

    if args.add:
        reg = load_json(REGISTRY_PATH, {"schema_version": 1, "entries": []})
        add_manual_url(reg, args.add, PoliteClient())
        return
    run_sync(no_discovery=args.no_discovery, recheck_pruned=args.recheck_pruned)


if __name__ == "__main__":
    main()
