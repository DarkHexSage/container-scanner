# 🔐 Container Security Scanner

[![Python](https://img.shields.io/badge/Python-3.11+-blue?logo=python&logoColor=white)](https://www.python.org)
[![Flask](https://img.shields.io/badge/Flask-3.0.0-black?logo=flask&logoColor=white)](https://flask.palletsprojects.com)
[![React](https://img.shields.io/badge/React-18.2-61dafb?logo=react&logoColor=white)](https://react.dev)
[![Docker](https://img.shields.io/badge/Docker-Compose-2496ed?logo=docker&logoColor=white)](https://www.docker.com)
[![Trivy](https://img.shields.io/badge/Trivy-0.68+-1652f0?logo=aqua&logoColor=white)](https://github.com/aquasecurity/trivy)
[![License](https://img.shields.io/badge/License-MIT-green)](LICENSE)
[![Status](https://img.shields.io/badge/Status-Production%20Ready-brightgreen)]()

A blazingly fast vulnerability scanner for Docker container images powered by Trivy with caching, beautiful UI, and production-grade performance.

---

## 📑 Table of Contents

- [Features](#-features)
- [Quick Start](#-quick-start)
- [Tech Stack](#-tech-stack)
- [Test Images](#-test-images)
- [Performance](#-performance)
- [API Reference](#-api-reference)
- [Configuration](#-configuration)
- [How It Works](#-how-it-works)
- [Security](#-security)
- [Recommendations](#-recommendations)
- [Demo](#-demo)
- [License](#-license)

---

## ✨ Features

- **Real-time Scanning** - Detect CVEs, misconfigurations, and exposed secrets instantly
- **Severity Classification** - CRITICAL, HIGH, MEDIUM, LOW with CVSS scores
- **Smart Caching** - Sub-500ms scans for repeated images (1 hour expiry)
- **Complete Metadata** - CVE IDs, CWE numbers, publication dates, and references
- **EOL Detection** - Warnings for end-of-life OS versions
- **Pagination** - Shows 50 vulns per page (prevents browser crashes on 9k+ vulns)
- **Production Ready** - Single-CPU optimized with Gunicorn workers
- **Beautiful UI** - Dark-themed, responsive interface with animations
- **Thread-Safe** - Concurrent request handling with proper locking

---

## 🚀 Quick Start

### Public deploy behind Caddy (one command)
Requires an existing Caddy container serving your domains (default name `stocky-caddy-1`) and a DNS A record for the new domain.
```bash
./deploy.sh containerscanner.example.com
```
The script:
1. Builds and starts the stack. The first build downloads the Trivy vulnerability DB, which takes a few minutes.
2. Connects Caddy to the `ctscanner_default` network.
3. Appends a site block to your Caddyfile (after taking a backup).
4. Validates the Caddyfile and reloads Caddy.

Open `https://containerscanner.example.com`. It redirects to `/container-scanner/`.

```bash
# API
curl -X POST https://containerscanner.example.com/container-scanner/api/scan \
  -H "Content-Type: application/json" -d '{"image": "ubuntu:22.04"}'
```

### Local only
```bash
docker compose -f docker-compose.yml -f docker-compose.local.yml up -d --build
open http://localhost:3000/container-scanner/
```

### Layout
```
Caddy (TLS) ──> frontend nginx :3000 ──┬─> /container-scanner/       React UI
                                       └─> /container-scanner/api/ ─> backend :5000/api/ ─> Trivy ─> public registry
```
No container publishes a port to the host, and **no Docker socket is mounted**.

---

## 📊 Tech Stack

### Frontend
| Component | Technology | Version |
|-----------|-----------|---------|
| Framework | React | 18.2.0 |
| HTTP Client | Axios | 1.6.0 |
| Styling | CSS3 | Custom Dark Theme |
| Build Tool | React Scripts | 5.0.1 |

### Backend
| Component | Technology | Version |
|-----------|-----------|---------|
| Framework | Flask | 3.0.0 |
| Server | Gunicorn | 21.2.0 |
| CORS | Flask-CORS | 4.0.0 |
| Caching | In-Memory (Thread-Safe, 1hr expiry) | - |

### Scanner & Infrastructure
| Component | Technology | Details |
|-----------|-----------|---------|
| Scanner | Trivy | 0.68+ |
| Detection | Comprehensive Mode | Upstream + Vendor |
| Container Runtime | Docker & Compose | 3.8+ |
| Database | Trivy Vulnerability DB | Auto-Updated Daily |
| Optimization | Single-CPU | 0.75 CPU backend, 0.25 CPU frontend |

---

## 🧪 Test Images

### ✅ Modern & Secure (0-30 vulns)

```
alpine:3.20              ✅  2-5 vulns       ⭐ BEST
debian:12                ✅  5-15 vulns      ⭐ BEST
ubuntu:22.04             ✅  5-15 vulns      👍 EXCELLENT
nginx:latest             ✅  2-10 vulns      👍 GOOD
python:3.12-alpine       ✅  8-20 vulns      👍 GOOD
node:22-alpine           ✅  3-10 vulns      👍 GOOD
golang:1.22-alpine       ✅  2-8 vulns       👍 GOOD
```

### ⚠️ Older But Maintained (20-100 vulns)

```
ubuntu:20.04             ⚠️   5-15 vulns      Still Supported
debian:11                ⚠️   10-30 vulns     Stable
rocky:9                  ⚠️   15-40 vulns     Good
centos:8                 ⚠️   20-50 vulns     Okay
```

### 🔴 EOL/Dangerous (Shows Warning)

```
ubuntu:18.04             🔴  20-40 vulns      ⚠️ EOL April 2023
centos:7                 🔴  50-100 vulns     ⚠️ EOL June 2024
debian:10                🔴  30-80 vulns      ⚠️ EOL Sept 2024
ubuntu:20.04 (old)       🔴  5-15 vulns       ⚠️ EOL April 2025
```

### 💀 Critical - Do NOT Use

```
ubuntu:16.04             ❌  No Data          EOL April 2021
python:3.6               ❌  ~9,000 vulns     Completely Broken
debian:8                 ❌  100-200 vulns    Severely Vulnerable
php:5.6                  ❌  300+ vulns       Pre-Historic
```

---

## ⚡ Performance

| Scenario | Time | Notes |
|----------|------|-------|
| **First Scan** | 30-90s | Downloads image + pre-warms database |
| **Cached Scan** | <500ms | In-memory result, instant response |
| **Cache Expiry** | 1 hour | Auto-refreshes after 1 hour |
| **Database Update** | Auto | Trivy DB updates daily automatically |
| **Concurrent Requests** | 2 workers | Handles multiple scans simultaneously |
| **Pagination** | 50 vulns/page | Prevents browser crashes |

---

## 🔧 API Reference

### Scan Image

**Endpoint:** `POST /api/scan`

**Request:**
```json
{
  "image": "ubuntu:22.04"
}
```

**Response:**
```json
{
  "image": "ubuntu:22.04",
  "scan_time": "2025-01-06T22:50:00Z",
  "cached": false,
  "cache_age_hours": null,
  "vulnerabilities": [
    {
      "id": "CVE-2025-4802",
      "severity": "MEDIUM",
      "package": "libc6",
      "version": "2.31-0ubuntu9.17",
      "fixed_version": "2.31-0ubuntu9.18",
      "cvss": {"redhat": {"V3Score": 7}},
      "cwe": ["CWE-426"],
      "published_date": "2025-05-16"
    }
  ],
  "summary": {
    "critical": 0,
    "high": 1,
    "medium": 3,
    "low": 5,
    "unknown": 0,
    "total": 9
  },
  "warning": null,
  "status": "completed"
}
```

### Health Check

**Endpoint:** `GET /api/health`

**Response:**
```json
{
  "status": "healthy"
}
```

---

## 📋 Configuration

Set these in `.env` (all optional), then run `docker compose up -d`:

| Variable | Default | Meaning |
|---|---|---|
| `MAX_IMAGE_SIZE` | `1GB` | Images larger than this are refused |
| `SCANS_PER_IP_PER_HOUR` | `10` | New (non-cached) scans per visitor |
| `MAX_CONCURRENT_SCANS` | `1` | Scans running at the same time; others get "busy" |
| `SCAN_TIMEOUT_SECONDS` | `300` | Per-scan timeout |
| `REGISTRY_ALLOWLIST` | Docker Hub, ghcr.io, quay.io, gcr.io, public.ecr.aws, registry.k8s.io, mcr.microsoft.com, registry.gitlab.com | Registries that may be contacted |

Cached results (1 hour) are always served, even after a visitor's quota is used up.

---

## 📝 How It Works

```
1. User submits image in UI
   ↓
2. Frontend sends POST to /api/scan
   ↓
3. Backend checks in-memory cache
   ├─ Hit (not expired)  → Return cached result (<500ms)
   └─ Miss or Expired    → Continue to step 4
   ↓
4. Launch Trivy scan subprocess
   ├─ --detection-priority comprehensive
   ├─ --severity CRITICAL,HIGH,MEDIUM,LOW,UNKNOWN
   └─ --vuln-type os,library
   ↓
5. Trivy compares packages against vulnerability DB
   ↓
6. Parse JSON results
   ├─ Extract CVE metadata
   ├─ Sort by severity
   └─ Detect EOL OS versions
   ↓
7. Cache result in memory (1 hour expiry)
   ↓
8. Return to frontend with cache age metadata
   ↓
9. UI displays results with pagination (50 per page)
```

---

## 🔒 Security

- ✅ **No Docker socket.** Images are always pulled from a remote registry (`--image-src remote`), so the app can't see or scan images stored on the host, and a compromise of the app doesn't mean root on the host.
- ✅ **No argument injection.** Image references are strictly validated, and Trivy gets them after `--`, so input like `--input=/etc/shadow` can never become a Trivy option.
- ✅ **Registry allowlist.** Custom registries, raw IPs and custom ports are refused, so the scanner can't be pointed at internal services (no SSRF).
- ✅ **Resource limits:** image size cap, one scan at a time, a per-IP hourly quota, and CPU/memory/PID limits.
- ✅ **Hardened container:** non-root, read-only filesystem, all capabilities dropped. Trivy is pinned (0.76.2) and copied from the official image.
- ✅ **Same-origin API:** no CORS needed. Errors don't leak scanner internals.
- ✅ **Thread-safe, size-capped cache.** Results are cleared on restart.
- ✅ **Pagination** keeps the browser from running out of memory on large reports.

---

## 🎯 Recommendations

### Production Images ✅

```
✅ ubuntu:22.04         - LTS, 10 years support
✅ debian:12            - Latest stable
✅ alpine:3.20          - Minimal, well-maintained
✅ rocky:9              - RHEL-compatible
```

### Avoid ❌

```
❌ ubuntu:16.04/18.04   - EOL, no security updates
❌ debian:8/9           - Severely outdated
❌ python:3.6           - Completely broken (~9k vulns)
❌ php:5.6              - Pre-historic
```

---

## 🎬 Demo

Check out the demo video showing the scanner in action:

[Demo Video](https://github.com/user-attachments/assets/2c78d4bd-e462-438f-be4b-f150c7a955dd)

Features demonstrated:
- Real-time scanning
- Cache hits and age display
- Vulnerability pagination
- EOL warnings
- Beautiful dark UI

---

## 📄 License

MIT License - See LICENSE file for details

---

## 🙏 Acknowledgments

- **Trivy** - Aqua Security's excellent vulnerability scanner
- **Flask** - Lightweight Python framework
- **React** - Modern frontend library
- **Docker** - Container platform

---
