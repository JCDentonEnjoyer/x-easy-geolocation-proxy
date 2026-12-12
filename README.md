<p align="center">
  <img src="assets/xeasy-logo.svg" alt="X-Easy Logo" width="84" height="84">
</p>

<h1 align="center">X-Easy Geoblocking Proxy</h1>

<p align="center">
  <strong>Simple incoming Geo-blocking with a Web UI, without breaking Let's Encrypt.</strong>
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

**X-Easy Geoblocking Proxy** is a lightweight, self-hosted Docker proxy that sits in front of your reverse proxy and filters incoming **HTTP (`80`)** and **HTTPS (`443`)** traffic by country. It has been tested with **Nginx Proxy Manager**, and in theory it should work with any other reverse proxy as well (Nginx, Traefik, Caddy, HAProxy, etc.).

- **Let's Encrypt keeps working:** HTTP-01 challenges (`/.well-known/acme-challenge/<token>`) automatically bypass Geo-blocking so certificate issuance and renewals keep working reliably. HTTPS uses Layer-4 TLS passthrough, so your reverse proxy keeps full ownership of all SSL certificates.
- **Built to be easy to use:** Start the container, open the Web UI on port `8181`, pick the countries you want to allow or block, and you are done. No accounts, no API keys, and no manual config editing required.
- **A good coarse first layer of protection:** Geo-blocking does not replace strong passwords, updates, or firewall rules, but if your services are only used from certain countries, blocking the rest of the world cuts out a huge amount of automated scanners, bots, and exploit probes before they ever reach your reverse proxy.
- **Optional additional security features:** Beyond country filtering, the Web UI includes an optional **Additional security** section with direct-IP access blocking, auto-updating known attacker and Tor exit IP lists, and a built-in Fail2Ban-light Auto-Ban.

> [!NOTE]
> Treat this tool as an additional traffic filter, not a complete security solution. Always continue following proper security best practices for your server and web apps (strong authentication, regular updates, hardened firewall rules, least privilege, and backups).

### Why this exists

This tool was built mainly for **VPS servers**, since most VPS provider firewalls do not offer geo-blocking at all. The goal is to protect web apps running on a VPS with simple, reliable geo-blocking.

It came out of frustration that there were no straightforward geo-blocking reverse-proxy tools that **(1) actually have a Web GUI** and **(2) let Let's Encrypt through** out of the box. You can also configure **exceptions for specific IPs and specific hosts**, so you can give a domain like `webapp.domain.com` its own dedicated geo-blocking rules while keeping stricter global rules for everything else.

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

This is the easiest way to install in **Portainer** (*Stacks -> Add stack*), **Dockge**, or with `docker compose up -d`.

Before deploying, **change `ADMIN_PASSWORD`** to your own strong password. Nothing else in the Compose file needs to be changed for a standard single-host setup (other than uncommenting ports `80` and `443` later in step 4).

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
      - "8181:8181"   # Web UI (LAN / VPN only, do NOT expose port 8181 to the internet)
    extra_hosts:
      - "host.docker.internal:host-gateway"
    environment:
      - UPSTREAM_HOST=host.docker.internal
      - UPSTREAM_HTTP_PORT=8080
      - UPSTREAM_HTTPS_PORT=8443
      - ADMIN_PASSWORD=changeme   # CHANGE THIS
      - DEFAULT_MODE=allowlist       # allowlist or blocklist
      - DEFAULT_COUNTRIES=GB         # e.g. GB or DE,AT,CH
      - TZ=UTC
    volumes:
      - ./data:/data
```

#### Putting it in front of an existing reverse proxy (zero port conflicts)

1. **Change `ADMIN_PASSWORD`** in the Docker Compose file above and deploy the stack as-is (with `80:80` and `443:443` still commented out). You do not need to change anything else yet, and your existing reverse proxy stays online while port `8181` starts up.
2. **Configure your rules in the Web UI** (see [What to do next](#what-to-do-next) below).
3. **Free ports `80` and `443` on your reverse proxy** (for example Nginx Proxy Manager):
   - **Quick way (same host):** Change your reverse proxy's ports from `80:80` / `443:443` to **`8080:80`** and **`8443:443`** and redeploy it. Make sure your firewall only forwards `80` and `443` externally, never `8080` or `8443`.
   - **Cleanest way (shared Docker network):** Put both containers on the same Docker network, remove `80` and `443` from your reverse proxy completely, and set Upstream in the UI (**System**) to your reverse proxy's container name with ports `80` and `443`.
   - Click **Test upstream connectivity** in the **System** tab to verify both ports respond `OK`.
4. **Uncomment `- "80:80"` and `- "443:443"`** in your stack and redeploy. All incoming HTTP and HTTPS traffic now goes through X-Easy Geoblocking Proxy.

---

### Option 2: Direct `docker run` Command

If you prefer running Docker directly from the terminal without Compose (remember to change `ADMIN_PASSWORD`):

**1. Initial run (UI only, while your existing reverse proxy still uses 80 and 443):**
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
  -e ADMIN_PASSWORD="changeme" \
  -e DEFAULT_MODE=allowlist \
  -e DEFAULT_COUNTRIES=GB \
  -v x_easy_geoblock_data:/data \
  ghcr.io/jcdentonenjoyer/x-easy-geolocation-proxy:latest
```

**2. After configuring your rules and moving your reverse proxy to `8080` and `8443`**, recreate the container with ports `80` and `443` attached (your saved configuration stays in the `x_easy_geoblock_data` volume):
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
  -e ADMIN_PASSWORD="changeme" \
  -v x_easy_geoblock_data:/data \
  ghcr.io/jcdentonenjoyer/x-easy-geolocation-proxy:latest
```

---

## What to do next

Once the container is running, follow these quick steps to finish setup:

1. **Open the Web UI** in your browser at `http://<YOUR-SERVER-IP>:8181` and sign in with the `ADMIN_PASSWORD` you set.
2. **Set your countries:** Under **Global rules**, you can leave **Default policy mode** on **Allowlist**, pick the countries you want to allow (for example via the quick presets or search box), and click **Save changes**.
3. **Add optional exceptions:** If needed, open **Host rules** to create custom country rules for specific domains (such as `webapp.domain.com` or `*.example.com`), or open **IP lists** to permanently allow or block specific IP addresses or CIDRs.
4. **Update the GeoIP database once:** Open **System** and click **Update database** to make sure you are running the latest GeoIP data.
5. **Switch your ports:** Move your reverse proxy off `80` and `443` (to `8080:80` and `8443:443`, or onto a shared Docker network), verify both ports with **Test upstream connectivity**, then uncomment `80:80` and `443:443` in your X-Easy Geoblocking Proxy stack and redeploy.
6. **Test it:** Try **Test a rule** in the Web UI, open one of your web apps (ideally also once via mobile data or a VPN from another country), and check the **Live log** tab to see allowed and blocked traffic in real time.
7. **Optional additional security:** Open the **Additional security** tab if you want to turn on extra protections (direct-IP access blocking, known attacker and Tor exit IP lists, and built-in Auto-Ban). You can toggle them individually or use **Enable all** / **Disable all**.

---

## Features & Security Highlights

- **Global + Per-Host Rules:** Set a default country allowlist or blocklist and override specific domains (`webapp.domain.com`), comma-separated host groups, or wildcards (`*.example.com`), enforced on both HTTP `Host` headers and HTTPS TLS SNI.
- **IP Exceptions:** Permanently allow or block individual IPs and CIDR ranges independently of country or host rules.
- **Optional Additional Security (dedicated UI tab with Enable all / Disable all):**
  - **Direct-IP Access Blocking (Port 80 & 443):** Drops requests aimed directly at your server's bare IP address instead of a real domain name (missing or IP-only HTTP `Host` on port `80`, missing or IP-only TLS SNI on port `443`). Stops mass internet scanners without affecting normal visitors or Let's Encrypt.
  - **Known Attacker IPs & Tor Exit Nodes (Port 80 & 443):** Optional blocklists using **Spamhaus DROP** + **IPsum Level 3** (with automatic fallback to **CINS Army** and **FireHOL Level 1**) and the official **Tor Project** exit list (with fallback mirrors). Auto-updates daily in the background, caches locally in `/data`, and strips all private/LAN ranges for safety.
  - **Built-in Auto-Ban (Fail2Ban-light, primarily Port 80):** Automatically issues temporary in-memory IP bans without needing root or iptables access. Detects HTTP exploit/scanner probes (`/.env`, `/.git/`, `/@fs/proc/...`, `/wp-login.php`, `/phpmyadmin`) and repeated HTTP `401`/`403`/`404` spikes on Port `80`, plus connection burst floods on both Port `80` and Port `443`. Once an IP is banned, it is immediately blocked on both Port `80` and Port `443`, with an Active Bans list and 1-click Unban in the UI.
- **Let's Encrypt Ready:** Strict RFC 8555 HTTP-01 bypass on port `80` (strips unnecessary client headers like `Cookie`, `Authorization`, and `X-Original-URL`, and blocks path traversal, query smuggling, and upgrades). Optional TLS-ALPN-01 (`acme-tls/1`) is available for proxies like Caddy or Traefik and kept **off by default** for Nginx and NPM safety.
- **Hardened Against Evasion & Abuse:**
  - Reassembles TCP-fragmented and multi-record TLS ClientHellos up to 16 KB and fails closed if a restrictive host rule is active and SNI is missing or incomplete.
  - Silently drops blocked Port `80` TCP connections by default (configurable to `403 Forbidden`).
  - No management API is exposed on Ports `80` or `443`. The Web UI only listens on Port `8181`.
  - Connection limits, header size caps, Slowloris timeouts, CSRF protection, login brute-force rate limiting, and a `read_only` container filesystem with `cap_drop: ALL`.
- **Live Traffic Log & 1-Click Actions:** Bounded 500-event in-memory ring buffer with instant search (IP, host, path, country) and 1-click permanent IP blocking directly from the log.
- **Zero-Account GeoIP Database:** Ships with a bundled free IPv4 + IPv6 Country MMDB (DB-IP Lite), weekly automatic update checks (with IPLocate fallback), custom URL support (such as MaxMind GeoLite2), and manual `.mmdb` upload.
- **Real Client IPs:** Port `80` forwards clean `X-Forwarded-For` and `X-Real-IP` headers (and strips spoofed proxy headers by default). Port `443` works out of the box and optionally supports **PROXY Protocol v1/v2** for real client IPs in downstream HTTPS logs.

---

## Environment Variables

All routing and Geo-blocking rules can be changed live in the Web UI after first start (persisted to `/data/config.json`).

| Variable | Default | Description |
| :--- | :--- | :--- |
| `ADMIN_PASSWORD` | *(empty)* | Password for the Web UI on port `8181`. Always set a strong password; leave empty only on trusted private networks. |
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

This project was developed with the assistance of AI, combined with human architecture decisions and hands-on testing. Feedback, bug reports, and pull requests are always welcome.

---

## License & GeoIP Attribution

- **Source Code:** Licensed under the [MIT License](LICENSE).
- **Bundled GeoIP Data:** IP Geolocation by [DB-IP](https://db-ip.com) (DB-IP Lite Country MMDB, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)), with automatic fallback to [IPLocate](https://github.com/iplocate/ip-address-databases) ([CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/)).
