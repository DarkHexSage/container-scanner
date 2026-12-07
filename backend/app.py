"""Container image vulnerability scanner (Trivy) — public-demo hardened.

Safety model:
  * Images are always pulled from a REMOTE registry (--image-src remote). The app has
    no Docker socket, so it can never see or scan images that live on this server.
  * Image references are strictly validated and passed after "--", so user input can
    never be parsed as a Trivy option (argument injection).
  * Only allowlisted public registries (REGISTRY_ALLOWLIST) may be contacted (no SSRF).
  * Size cap per image, one scan at a time, and a per-IP hourly quota protect disk/CPU.
"""
import hashlib
import json
import os
import re
import subprocess
import threading
import time
from collections import OrderedDict, defaultdict, deque
from datetime import datetime

from flask import Flask, jsonify, request
from werkzeug.middleware.proxy_fix import ProxyFix

app = Flask(__name__)
# Behind Caddy -> nginx. nginx forwards Caddy's X-Forwarded-For, so trust exactly one hop.
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024  # requests are tiny JSON

# ---------------------------------------------------------------------------
# Settings (env-overridable)
# ---------------------------------------------------------------------------
REGISTRY_ALLOWLIST = {r.strip().lower() for r in os.getenv(
    "REGISTRY_ALLOWLIST",
    "docker.io,index.docker.io,registry-1.docker.io,ghcr.io,quay.io,gcr.io,"
    "mirror.gcr.io,public.ecr.aws,registry.k8s.io,mcr.microsoft.com,registry.gitlab.com",
).split(",") if r.strip()}
MAX_IMAGE_SIZE = os.getenv("MAX_IMAGE_SIZE", "1GB")
SCAN_TIMEOUT = int(os.getenv("SCAN_TIMEOUT_SECONDS", "300"))
MAX_CONCURRENT_SCANS = int(os.getenv("MAX_CONCURRENT_SCANS", "1"))
SCANS_PER_IP_PER_HOUR = int(os.getenv("SCANS_PER_IP_PER_HOUR", "10"))
CACHE_EXPIRY = int(os.getenv("CACHE_EXPIRY_SECONDS", "3600"))
CACHE_MAX_ENTRIES = int(os.getenv("CACHE_MAX_ENTRIES", "50"))
TRIVY_CACHE_DIR = os.getenv("TRIVY_CACHE_DIR", "/cache")

# ---------------------------------------------------------------------------
# State (single gunicorn worker + threads, so this is shared by all requests)
# ---------------------------------------------------------------------------
SCAN_CACHE: "OrderedDict[str, dict]" = OrderedDict()
SCAN_CACHE_LOCK = threading.Lock()
SCAN_SLOTS = threading.BoundedSemaphore(MAX_CONCURRENT_SCANS)
_ip_hits: dict = defaultdict(deque)
_ip_lock = threading.Lock()

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}


@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Cache-Control"] = "no-store"
    return resp


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------
_COMPONENT = r"[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*"
_PATH_RE = re.compile(rf"^{_COMPONENT}(?:/{_COMPONENT})*$")
_TAG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")
_DIGEST_RE = re.compile(r"^sha256:[a-f0-9]{64}$")
_REGISTRY_RE = re.compile(r"^[a-z0-9]+(?:[.-][a-z0-9]+)*$")


class InvalidImage(ValueError):
    pass


def normalize_image(ref: str) -> str:
    """Validate an image reference and return it in fully-qualified form.

    Raises InvalidImage with a user-facing message.
    """
    if not isinstance(ref, str):
        raise InvalidImage("Image name must be a string")
    ref = ref.strip()
    if not ref or len(ref) > 255:
        raise InvalidImage("Image name is required (max 255 characters)")
    if ref.startswith("-") or any(c.isspace() for c in ref):
        raise InvalidImage("Invalid image format")

    digest = None
    if "@" in ref:
        ref, digest = ref.split("@", 1)
        if not _DIGEST_RE.match(digest):
            raise InvalidImage("Invalid digest (expected sha256:<64 hex>)")

    # Docker rule: the first component is a registry if it has a '.' or ':' or is 'localhost'
    registry = "docker.io"
    parts = ref.split("/")
    if len(parts) > 1 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        registry = parts[0].lower()
        ref = "/".join(parts[1:])
    if ":" in registry:
        raise InvalidImage("Registries with a custom port are not allowed")
    if not _REGISTRY_RE.match(registry):
        raise InvalidImage("Invalid registry name")
    if registry not in REGISTRY_ALLOWLIST:
        raise InvalidImage(f"Registry '{registry}' is not allowed. "
                           f"Allowed: {', '.join(sorted(REGISTRY_ALLOWLIST))}")

    tag = None
    last = ref.rsplit("/", 1)[-1]
    if ":" in last:
        ref, tag = ref.rsplit(":", 1)
        if not _TAG_RE.match(tag):
            raise InvalidImage("Invalid tag")
    if not _PATH_RE.match(ref):
        raise InvalidImage("Invalid image name (use lowercase, e.g. nginx:1.27 or ghcr.io/org/app:tag)")

    if registry in ("docker.io", "index.docker.io", "registry-1.docker.io") and "/" not in ref:
        ref = f"library/{ref}"
    if not tag and not digest:
        tag = "latest"

    out = f"{registry}/{ref}"
    if tag:
        out += f":{tag}"
    if digest:
        out += f"@{digest}"
    return out


def _client_ip() -> str:
    return request.remote_addr or "unknown"


def _consume_quota(ip: str) -> bool:
    now = time.monotonic()
    with _ip_lock:
        q = _ip_hits[ip]
        while q and now - q[0] > 3600:
            q.popleft()
        if len(q) >= SCANS_PER_IP_PER_HOUR:
            return False
        q.append(now)
        if len(_ip_hits) > 10000:
            for k in [k for k, v in _ip_hits.items() if not v]:
                del _ip_hits[k]
        return True


# ---------------------------------------------------------------------------
# Cache
# ---------------------------------------------------------------------------
def _cache_get(key: str):
    with SCAN_CACHE_LOCK:
        entry = SCAN_CACHE.get(key)
        if not entry:
            return None
        age = (datetime.now() - datetime.fromisoformat(entry["scan_time"])).total_seconds()
        if age > CACHE_EXPIRY:
            del SCAN_CACHE[key]
            return None
        SCAN_CACHE.move_to_end(key)
        return entry, round(age / 3600, 1)


def _cache_put(key: str, entry: dict):
    with SCAN_CACHE_LOCK:
        SCAN_CACHE[key] = entry
        SCAN_CACHE.move_to_end(key)
        while len(SCAN_CACHE) > CACHE_MAX_ENTRIES:
            SCAN_CACHE.popitem(last=False)


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({"status": "healthy"}), 200


@app.route("/api/scan", methods=["POST"])
def scan_image():
    """Scan an image. Body: {"image": "nginx:latest"}"""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "No JSON data provided"}), 400
    return _scan(data.get("image"))


@app.route("/api/scan-registry", methods=["POST"])
def scan_registry():
    """Body: {"registry": "docker.io", "namespace": "library", "image": "nginx", "tag": "latest"}"""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "No JSON data provided"}), 400
    image = data.get("image")
    if not image:
        return jsonify({"error": "Image name is required"}), 400
    parts = [str(data.get("registry", "docker.io")), str(data.get("namespace", "library")), str(image)]
    return _scan("/".join(parts) + ":" + str(data.get("tag", "latest")))


@app.route("/api/scan-status", methods=["GET"])
def scan_status():
    """Trivy installation/version info"""
    return jsonify(_get_trivy_status()), 200


def _scan(raw_image):
    try:
        image = normalize_image(raw_image)
    except InvalidImage as e:
        return jsonify({"error": str(e)}), 400

    key = hashlib.sha256(image.encode()).hexdigest()
    cached = _cache_get(key)
    if cached:
        entry, age_h = cached
        return jsonify({**entry, "image": image, "status": "completed",
                        "cached": True, "cache_age_hours": age_h}), 200

    if not _consume_quota(_client_ip()):
        return jsonify({"error": f"Limit of {SCANS_PER_IP_PER_HOUR} new scans per hour reached. "
                                 "Cached results are still available."}), 429

    if not SCAN_SLOTS.acquire(blocking=False):
        return jsonify({"error": "Scanner is busy with another image. Try again in a minute."}), 503
    try:
        result = _run_trivy_scan(image)
    finally:
        SCAN_SLOTS.release()

    if result.get("error"):
        code = 400 if result.get("status") in ("not_found", "too_large") else 500
        return jsonify(result), code

    entry = {
        "scan_time": datetime.now().isoformat(),
        "vulnerabilities": result["vulnerabilities"],
        "summary": result["summary"],
        "warning": result.get("warning"),
    }
    _cache_put(key, entry)
    return jsonify({**entry, "image": image, "status": "completed",
                    "cached": False, "cache_age_hours": None}), 200


# ---------------------------------------------------------------------------
# Trivy
# ---------------------------------------------------------------------------
def _get_trivy_status() -> dict:
    try:
        v = subprocess.run(["trivy", "--version"], capture_output=True, text=True, timeout=10)
        return {"installed": v.returncode == 0,
                "version": v.stdout.strip() if v.returncode == 0 else "Unknown"}
    except FileNotFoundError:
        return {"installed": False, "error": "Trivy not installed"}
    except Exception as e:
        return {"installed": False, "error": type(e).__name__}


def _friendly_error(stderr: str) -> dict:
    s = stderr.lower()
    if "exceeds" in s and "size" in s:
        return {"error": f"Image is larger than the {MAX_IMAGE_SIZE} limit of this demo.", "status": "too_large"}
    if any(x in s for x in ("database", "db error", "vulnerability db", "trivy-db")):
        return {"error": "Vulnerability database is updating. Please try again shortly.",
                "status": "db_update_needed"}
    if any(x in s for x in ("manifest unknown", "not found", "name unknown", "unauthorized",
                            "access denied", "denied:")):
        return {"error": "Image not found, or it is private. Only public images can be scanned.",
                "status": "not_found"}
    return {"error": "Scan failed. Check the image name and try again.", "status": "scan_failed"}


def _run_trivy_scan(image: str) -> dict:
    cmd = [
        "trivy", "image",
        "--format", "json",
        "--scanners", "vuln",
        "--severity", "CRITICAL,HIGH,MEDIUM,LOW,UNKNOWN",
        "--pkg-types", "os,library",
        "--detection-priority", "comprehensive",
        "--image-src", "remote",            # never touch local images
        "--max-image-size", MAX_IMAGE_SIZE,
        "--timeout", f"{SCAN_TIMEOUT}s",
        "--cache-dir", TRIVY_CACHE_DIR,
        "--exit-code", "0",
        "--quiet",
        "--",                               # everything after this is the image, never a flag
        image,
    ]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=SCAN_TIMEOUT + 30)
    except subprocess.TimeoutExpired:
        return {"error": f"Scan timed out (>{SCAN_TIMEOUT}s). Try a smaller image.", "status": "timeout"}
    except FileNotFoundError:
        return {"error": "Trivy is not installed", "status": "trivy_not_found"}

    if result.returncode != 0:
        app.logger.warning("trivy failed for %s: %s", image, result.stderr[-2000:])
        return _friendly_error(result.stderr)

    try:
        trivy_output = json.loads(result.stdout)
    except json.JSONDecodeError:
        return {"error": "Failed to parse Trivy output", "status": "parse_error"}

    vulnerabilities = []
    summary = {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0, "total": 0}

    for result_item in trivy_output.get("Results") or []:
        for vuln in result_item.get("Vulnerabilities") or []:
            severity = (vuln.get("Severity") or "UNKNOWN").upper()
            vulnerabilities.append({
                "id": vuln.get("VulnerabilityID"),
                "title": vuln.get("Title"),
                "description": vuln.get("Description"),
                "severity": severity,
                "package": vuln.get("PkgName"),
                "version": vuln.get("InstalledVersion"),
                "fixed_version": vuln.get("FixedVersion"),
                "references": vuln.get("References", []),
                "cwe": vuln.get("CweIDs", []),
                "cvss": vuln.get("CVSS"),
                "published_date": vuln.get("PublishedDate"),
                "source": result_item.get("Type", "os"),
            })
            key = severity.lower() if severity.lower() in summary else "unknown"
            summary[key] += 1
            summary["total"] += 1

    vulnerabilities.sort(key=lambda x: (SEVERITY_ORDER.get(x["severity"], 5), x["id"] or ""))

    warning = None
    if not vulnerabilities:
        os_info = (trivy_output.get("Metadata") or {}).get("OS") or {}
        if os_info.get("EOSL"):
            warning = (f"{os_info.get('Family', 'OS')} {os_info.get('Name', '')} is end-of-life: "
                       "no advisory data is published for it, so 0 findings does NOT mean it is safe.")

    return {"vulnerabilities": vulnerabilities, "summary": summary, "warning": warning, "error": None}


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
