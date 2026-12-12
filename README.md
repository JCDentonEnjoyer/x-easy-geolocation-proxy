<p align="center">
  <img src="assets/xeasy-logo.svg" alt="X-Easy Logo" width="84" height="84">
</p>

<h1 align="center">X-Easy Geoblocking Proxy</h1>

<p align="center">
  <strong>Simple incoming Geo-blocking with a Web UI — without breaking Let's Encrypt.</strong>
</p>

<p align="center">
  <a href="https://github.com/JCDentonEnjoyer/x-easy-geolocation-proxy/actions/workflows/docker-publish.yml">
    <img src="https://github.com/JCDentonEnjoyer/x-easy-geolocation-proxy/actions/workflows/docker-publish.yml/badge.svg" alt="Build & Publish">
  </a>
  <a href="https://github.com/JCDentonEnjoyer/x-easy-geolocation-proxy/pkgs/container/x-easy-geolocation-proxy">
    <img src="https://img.shields.io/badge/GHCR-amd64%20%7C%20arm64-DF6A24?style=flat" alt="GHCR Multi-Arch">
  </a>
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/License-MIT-7B6F64?style=flat" alt="MIT License">
  </a>
</p>

---

**X-Easy Geoblocking Proxy** is a lightweight, self-hosted Docker proxy that sits directly in front of your existing reverse proxy (**Nginx Proxy Manager**, Nginx, Traefik, Caddy, HAProxy, etc.) and filters incoming **HTTP (`80`)** and **HTTPS (`443`)** traffic by country.

- **Let's Encrypt keeps working automatically:** HTTP-01 challenges (`/.well-known/acme-challenge/<token>`) bypass Geo-blocking cleanly (with strict RFC 8555 validation & header stripping), and HTTPS uses pure **Layer-4 TLS passthrough** so your reverse proxy keeps full control over all SSL certificates.
- **Built to be genuinely easy to use:** Drop in the container, open the Web UI on port `8181`, pick your allowed or blocked countries, done. No accounts, no API keys, no config file juggling, and zero restarts when changing rules.
- **A solid coarse first layer of defense:** Geo-blocking isn't a silver bullet — it doesn't replace strong passwords, firewalls, or updates — but if your services are only used from one or a few countries, blocking the rest of the world cuts out a huge chunk of automated bot scans, credential stuffing, and exploit probes before they ever reach your reverse proxy.

### Why this exists

This project started out of simple frustration: tools like **Nginx Proxy Manager** don't ship with built-in Geo-blocking, and almost every Geo-blocking proxy or reverse-proxy workaround out there either **(1) had no Web GUI** (requiring manual Nginx modules, Lua scripts, or MaxMind accounts) or **(2) accidentally geo-blocked Let's Encrypt** whenever it tried to renew certificates from US/global validation servers. X-Easy Geoblocking Proxy solves both in one tiny, self-contained Docker container.

<p align="center">
  <img src="assets/ui-preview.png" alt="X-Easy Geoblocking Proxy Web UI" width="900">
</p>

---

## Installation

Pre-built multi-architecture images (`linux/amd64` and `linux/arm64`) are published automatically to GitHub Container Registry:

```text
ghcr.io/jcdentonenjoyer/x-easy-geolocation-proxy:latest
```

### Option 1: Docker Compose / Portainer Stack (Recommended)

This is the easiest way to install in **Portainer** (*Stacks → Add stack*), **Dockge**, or with `docker compose up -d`.

```yaml
services:
  x-easy-geolocation-proxy:
    image: ghcr.io/jcdentonenjoyer/x-easy-geolocation-proxy:latest
    container_name: x-easy-geolocation-proxy
    restart: unless-stopped
    read_only: true
    tmpfs:
      - /tmp:size=128M,noexec,nosuid
    cap_drop:
      - ALL
    cap_add:
      - NET_BIND_SERVICE
      - DAC_OVERRIDE
    security_opt:
      - no-new-privileges:true
    ports:
      # Step 1: Keep 80 & 443 commented out during initial setup so your existing reverse proxy stays online.
      # Step 4: Uncomment these two lines after moving your reverse proxy off 80 & 443, then redeploy:
      # - "80:80"
      # - "443:443"
      - "8181:8181"   # Web UI (LAN / VPN only — do NOT expose port 8181 to the internet)
    extra_hosts:
      - "host.docker.internal:host-gateway"
    environment:
      - UPSTREAM_HOST=host.docker.internal
      - UPSTREAM_HTTP_PORT=8080
      - UPSTREAM_HTTPS_PORT=8443
      - ADMIN_PASSWORD=change-this-to-a-strong-password
      - DEFAULT_MODE=allowlist       # allowlist or blocklist
      - DEFAULT_COUNTRIES=GB         # e.g. GB or DE,AT,CH
      - TZ=UTC
    volumes:
      - ./data:/data
```

#### Putting it in front of an existing reverse proxy (4 quick steps, zero port conflicts)

1. **Deploy the stack above as-is** (with `80:80` and `443:443` still commented out). Your existing reverse proxy stays online while port `8181` starts up.
2. **Open the Web UI** at `http://<YOUR-SERVER-IP>:8181`, sign in, pick your countries, and add any optional per-host rules.
3. **Free ports `80` and `443` on your reverse proxy** (e.g. Nginx Proxy Manager):
   - **Quick way (same host):** Change your reverse proxy's ports from `80:80` / `443:443` to **`8080:80`** and **`8443:443`** and redeploy it *(make sure your firewall only forwards `80` and `443` externally — never `8080`/`8443`)*.
   - **Cleanest way (shared Docker network):** Put both containers on the same Docker network, **remove** `80`/`443` from your reverse proxy completely, and set Upstream in the UI (**System**) to your reverse proxy's container name with ports `80` and `443`.
   - Click **Test upstream connectivity** in the **System** tab to verify both ports respond `OK`.
4. **Uncomment `- "80:80"` and `- "443:443"`** in the stack and redeploy. Done — all incoming HTTP/HTTPS traffic now passes through X-Easy Geoblocking Proxy!

---

### Option 2: Direct `docker run` Command

If you prefer running Docker directly from the terminal without Compose:

**1. Initial run (UI only, while your existing reverse proxy still uses 80/443):**
```bash
docker run -d \
  --name x-easy-geolocation-proxy \
  --restart unless-stopped \
  --read-only \
  --tmpfs /tmp:size=128M,noexec,nosuid \
  --cap-drop ALL \
  --cap-add NET_BIND_SERVICE \
  --cap-add DAC_OVERRIDE \
  --security-opt no-new-privileges:true \
  --add-host=host.docker.internal:host-gateway \
  -p 8181:8181 \
  -e UPSTREAM_HOST=host.docker.internal \
  -e UPSTREAM_HTTP_PORT=8080 \
  -e UPSTREAM_HTTPS_PORT=8443 \
  -e ADMIN_PASSWORD="change-this-to-a-strong-password" \
  -e DEFAULT_MODE=allowlist \
  -e DEFAULT_COUNTRIES=GB \
  -v x_easy_geoblock_data:/data \
  ghcr.io/jcdentonenjoyer/x-easy-geolocation-proxy:latest
```

**2. Once configured and your reverse proxy has been moved to `8080`/`8443`**, recreate with ports `80` and `443` attached (your saved settings persist in the `x_easy_geoblock_data` volume):
```bash
docker rm -f x-easy-geolocation-proxy

docker run -d \
  --name x-easy-geolocation-proxy \
  --restart unless-stopped \
  --read-only \
  --tmpfs /tmp:size=128M,noexec,nosuid \
  --cap-drop ALL \
  --cap-add NET_BIND_SERVICE \
  --cap-add DAC_OVERRIDE \
  --security-opt no-new-privileges:true \
  --add-host=host.docker.internal:host-gateway \
  -p 80:80 \
  -p 443:443 \
  -p 8181:8181 \
  -e UPSTREAM_HOST=host.docker.internal \
  -e UPSTREAM_HTTP_PORT=8080 \
  -e UPSTREAM_HTTPS_PORT=8443 \
  -e ADMIN_PASSWORD="change-this-to-a-strong-password" \
  -v x_easy_geoblock_data:/data \
  ghcr.io/jcdentonenjoyer/x-easy-geolocation-proxy:latest
```

---

## Features & Security Highlights

- **Global + Per-Host Rules:** Set a default country allowlist or blocklist and override specific domains (`app01.example.com`), comma-separated host groups, or wildcards (`*.example.com`) — enforced on both HTTP `Host` headers and HTTPS TLS SNI.
- **Let's Encrypt Ready:** Strict RFC 8555 HTTP-01 bypass on port 80 (strips non-essential client headers like `Cookie`, `Authorization`, `X-Original-URL`, blocks path traversal/query smuggling/upgrades). Optional TLS-ALPN-01 (`acme-tls/1`) is available for Caddy/Traefik and kept **off by default** for Nginx/NPM safety.
- **Hardened Against Evasion & Abuse:**
  - Reassembles TCP-fragmented and multi-record TLS ClientHellos up to 16 KB and fails closed if a restrictive host rule is active and SNI is missing/incomplete.
  - Silent TCP drop on blocked Port 80 traffic by default (configurable to `403 Forbidden`).
  - Zero management APIs exposed on Ports `80` or `443` — the Web UI lives exclusively on Port `8181`.
  - Connection limits, header size caps, Slowloris timeouts, CSRF & brute-force rate limiting, and a `read_only` container filesystem with `cap_drop: ALL`.
- **Live Traffic Log & 1-Click Actions:** Bounded 500-event in-memory ring buffer with instant search (IP, host, path, country) and 1-click permanent IP blocking straight from the log.
- **Zero-Account GeoIP Database:** Ships with a bundled free IPv4 + IPv6 Country MMDB (DB-IP Lite), automatic weekly update checks (with IPLocate fallback), custom URL support (e.g. MaxMind GeoLite2), and manual `.mmdb` upload.
- **Real Client IPs:** Port 80 forwards clean `X-Forwarded-For` / `X-Real-IP` headers (and strips spoofed proxy headers by default). Port 443 works out of the box and optionally supports **PROXY Protocol v1/v2** for real client IPs in downstream HTTPS logs.

---

## Environment Variables

All routing and Geo-blocking rules can be changed live in the Web UI after first start (persisted to `/data/config.json`).

| Variable | Default | Description |
| :--- | :--- | :--- |
| `ADMIN_PASSWORD` | *(empty)* | Password for the Web UI on port `8181`. Strongly recommended; leave empty only on trusted private networks. |
| `UPSTREAM_HOST` | `host.docker.internal` | Hostname, container name, or IP of your downstream reverse proxy. |
| `UPSTREAM_HTTP_PORT` | `8080` | Downstream reverse proxy HTTP port (`80` when using a shared Docker network). |
| `UPSTREAM_HTTPS_PORT` | `8443` | Downstream reverse proxy HTTPS port (`443` when using a shared Docker network). |
| `DEFAULT_MODE` | `allowlist` | Initial policy on first start (`allowlist` or `blocklist`). |
| `DEFAULT_COUNTRIES` | `GB` | Initial comma-separated ISO-3166-1 alpha-2 country codes (e.g. `GB`, `DE,AT,CH`, `US`). |
| `GEOIP_UPDATE_URL` | *(empty)* | Optional custom `.mmdb`, `.mmdb.gz`, or `.tar.gz` download URL. |
| `HTTP_PORT` / `HTTPS_PORT` / `UI_PORT` | `80` / `443` / `8181` | Container listening ports. |
| `TZ` | `UTC` | Timezone for container logs. |

---

## Development Note

This project was created with the assistance of AI tools, combined with human architecture decisions, hands-on testing, static analysis (`go vet`), and an automated `-race` unit, integration, and security exploit test suite. Feedback, issues, and pull requests are always welcome.

---

## License & GeoIP Attribution

- **Source Code:** Licensed under the [MIT License](LICENSE).
- **Bundled GeoIP Data:** IP Geolocation by [DB-IP](https://db-ip.com) (DB-IP Lite Country MMDB, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)), with automatic fallback to [IPLocate](https://github.com/iplocate/ip-address-databases) ([CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/)).
