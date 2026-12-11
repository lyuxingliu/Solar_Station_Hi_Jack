# Solar_Station_Hi_Jack — Local Solar Inverter Monitor & Smart Controller

> 🌐 **Language**: [繁體中文](README.md) | **English** ｜ 📋 [Changelog](CHANGELOG.md)

A completely local, cloud-free monitoring and control web console for **GPLX6.3K** (and hybrid solar inverters using the same proprietary RWB1 MQTT payload headers: `VPHBQ` telemetry / `CSIPAM` control) paired with the **RWB1 Wi-Fi DTU**. By redirecting the DTU's MQTT traffic to a local **Mosquitto** broker, all telemetry, analytics, and remote parameter controls run privately on your own machine with **Flask + SQLite**.

---

## 📸 Live Screenshots

### Real-Time Dashboard Telemetry & PV Potential Metrics (Desktop)
![Dashboard Telemetry Metrics](docs/screenshots/dashboard-metrics.png)

### 30-Day History Chart (Zoom, Pan & Metric Toggles)
![30-Day History Chart](docs/screenshots/history-chart.png)

### TOU Charging / Discharging & ROI Cost Analysis
![TOU Cost & ROI Analysis](docs/screenshots/tou-cost-analysis.jpg)

### Full Remote Inverter Parameter Configuration (No Vendor App Required)
![Inverter Parameter Settings](docs/screenshots/inverter-params.png)

### Responsive Mobile Dashboard & Real-Time Energy Flow (Swipeable Tabs)
<p align="center">
  <img src="docs/screenshots/mobile-dashboard.jpg" alt="Mobile Dashboard and Energy Flow" width="320">
</p>

---

## ✨ Key Features

- **100% Local & Cloud-Free**: Intercepts RWB1 MQTT packets on your LAN — no vendor cloud servers or proprietary mobile app required.
- **Real-Time Energy Flow Dashboard**: Interactive SVG diagram displaying Solar PV, AC Grid, Inverter, Battery, and Home Load with responsive desktop & mobile layouts (including mobile left/right swipe tab navigation).
- **Coulomb-Counting Battery SOC**: Combines charge/discharge current integration with resting open-circuit voltage (OCV) auto-calibration so SOC doesn't artificially jump to 100% the moment charging starts.
- **Full 34 Inverter Parameters Remote R/W (`[00]`–`[31]`, `[ECO]`) & Presets**: Automatically syncs live parameters from proprietary RWB1 `VPHBQ` telemetry packets, writes updates via MQTT `CSIPAM` with `MAPAACK` verification, and supports named parameter **Presets** (one-click diff apply, JSON export/import).
- **Local Weather Station & Open-Meteo Integration**: Supports Misol / Ecowitt (local pull or LAN HTTP push) and Davis WeatherLink Live, with automatic fallback to Open-Meteo API when unset or offline. Displays live condition, temperature, humidity, rainfall, and solar irradiance (`W/m²`) on the Dashboard and feeds irradiance directly into the potential PV generation & MPPT efficiency model.
- **Daily / Monthly / Yearly Generation Reports & CSV Export**: Permanently retains daily PV generation, estimated electricity savings, CO₂ reduction, and optional ROI payback progress, with one-click UTF-8 BOM CSV export.
- **Smart Home Integration (Home Assistant + PV Surplus Diversion)**: Built-in Home Assistant MQTT Auto-Discovery (17 sensors) and automated PV surplus diversion via local MQTT to trigger smart plugs (Tasmota / ESPHome / Shelly / Zigbee2MQTT) when excess solar is available.
- **Audit Log & Automated Database Backups**: Filterable audit trail for mode switches, parameter writes, and system operations, plus automated daily compressed online SQLite backups (retaining latest 7) with one-click web download.
- **Smart Supply Auto-Switch (`[02] UTI ↔ SOL`)**: Automatically switches to AC Grid Bypass (`UTI`) when solar is insufficient, battery is low, or load exceeds solar capacity; proactively wakes MPPT (`SOL`) when battery is full and solar Voc is strong (`≥ 80V`), with a 90-second MPPT warmup period.
- **30-Day History Chart with Zoom & Pan**: Supports 1-day / 7-day / 30-day views, dual Y-axes, metric toggles, adjustable line width, mouse wheel zoom & drag pan, and mobile pinch-to-zoom & swipe pan.
- **Grid Charge & Battery Discharge Cost Analysis**: Full 30-day session log with pagination (`15 / 30 / 50` rows/page), weekend off-peak tariff calculation, and battery depreciation ROI analysis.
- **5-Language UI (`i18n`)**: Built-in **English / 繁體中文 / 简体中文 / 日本語 / 한국어** with OS/browser auto-detection and manual selector. Language packs live in `i18n/*.json` and are safely editable (allowlist + strict text-only / XSS-safe rendering).
- **Fault Push Alerts & Widget API**: HTTPS-only `ntfy` push notifications for offline, low voltage, and high temperature alerts, plus a read-only `/api/widget` endpoint (JSON / plain text) and PWA support.
- **Hardened Web Security**: `HttpOnly` / `Secure` / `SameSite=Lax` cookies, per-session CSRF tokens + same-origin checks, proxy-aware sliding-window rate limiting, SSRF URL & IP validation, DOM XSS escaping, and full security headers (`CSP`, `HSTS`, `X-Frame-Options`, `nosniff`).

---

## 🏗️ Architecture

```text
[GPLX6.3K Inverter] ──(RS232/TTL)──▶ [RWB1 Wi-Fi DTU]
                                           │ MQTT (Port 1883 via local DNS)
                                           ▼
                                [Mosquitto MQTT Broker]
                                           │ 127.0.0.1:1883
                                           ▼
                     [Flask Web & Control Engine (127.0.0.1:8080)]
                        ├── SQLite Database (solar_data.db, WAL mode)
                        └── Nginx / Apache HTTPS Reverse Proxy ──▶ Browser / Mobile PWA
```

---

## 📋 Requirements

- **OS**: Any Linux distribution supporting Python 3.8+ (Debian / Ubuntu / Raspberry Pi OS / Fedora / Rocky / AlmaLinux / Arch), or macOS / Windows.
- **Python**: 3.8+ with `venv` and built-in `sqlite3`.
- **MQTT Broker**: Eclipse Mosquitto.
- **Local DNS**: Router or local DNS (OpenWrt / AdGuard Home / Pi-hole / dnsmasq) to redirect the RWB1 cloud MQTT domain to your host's LAN IP.
- **Reverse Proxy (Recommended)**: Nginx, Apache2, or Caddy with HTTPS (Let's Encrypt).

---

## 🚀 Installation

### 1. Install System Packages

- **Debian / Ubuntu / Raspberry Pi OS**:
  ```bash
  sudo apt update && sudo apt install -y git python3 python3-venv mosquitto mosquitto-clients
  ```
- **Fedora / Rocky Linux / AlmaLinux / RHEL**:
  ```bash
  sudo dnf install -y git python3 mosquitto
  ```
- **Arch Linux / Manjaro**:
  ```bash
  sudo pacman -S --needed git python mosquitto
  ```
- **macOS (Homebrew)**:
  ```bash
  brew install python mosquitto
  ```
- **Windows**: Install [Python 3](https://www.python.org/downloads/) and [Eclipse Mosquitto](https://mosquitto.org/download/).

### 2. Clone & Create Virtual Environment

- **Linux / macOS**:
  ```bash
  git clone https://github.com/lyuxingliu/Solar_Station_Hi_Jack.git /opt/solar_web
  cd /opt/solar_web
  python3 -m venv venv
  ./venv/bin/pip install -r requirements.txt
  ```
- **Windows (PowerShell)**:
  ```powershell
  git clone https://github.com/lyuxingliu/Solar_Station_Hi_Jack.git C:\solar_web
  cd C:\solar_web
  python -m venv venv
  .\venv\Scripts\pip install -r requirements.txt
  ```

### 3. Configure `config.json`

Copy the example config (`config.json` is git-ignored):

```bash
cp config.example.json config.json
chmod 600 config.json
```

| Field | Default | Description |
| :--- | :--- | :--- |
| `base_dir` | `""` (auto) | Data directory for `solar_data.db`, `.secret_key`, `.widget_token`; leave empty to auto-detect `app.py`'s directory |
| `site_domain` | `"solar.example.com"` | Public domain name (reference) |
| `dtu_id` | `"YOUR_20_DIGIT_RWB1_DTU_ID"` | **Required**: Your 20-digit RWB1 DTU ID (visible in incoming Mosquitto topics) |
| `mqtt_host` | `"127.0.0.1"` | Mosquitto broker host |
| `mqtt_port` | `1883` | Mosquitto broker port |
| `web_host` | `"127.0.0.1"` | Flask bind address (keep `127.0.0.1` behind HTTPS reverse proxy) |
| `web_port` | `8080` | Flask listen port |
| `session_cookie_secure` | `true` | Require HTTPS for session cookies (set `false` only for LAN HTTP testing) |

> 💡 All fields can also be overridden via environment variables: `SOLAR_CONFIG`, `SOLAR_BASE_DIR`, `SOLAR_SITE_DOMAIN`, `SOLAR_DTU_ID`, `SOLAR_MQTT_HOST`, `SOLAR_MQTT_PORT`, `SOLAR_WEB_HOST`, `SOLAR_WEB_PORT`.

### 4. (Optional) Generate Widget Token

```bash
python3 -c "import secrets; print(secrets.token_hex(16))" > .widget_token
chmod 600 .widget_token
```

### 5. RWB1 DTU Setup, Mosquitto & Local DNS Hijacking

#### 5.1 RWB1 Wi-Fi DTU Hardware & Wi-Fi Provisioning
1. **Wiring**: Connect the RWB1 Wi-Fi DTU to the inverter's RS232 / COM port and power it on (keep inverter `[20 BAU]` baud rate at factory default `2400`).
2. **Connect to 2.4 GHz Wi-Fi**:
   - Provision the RWB1 onto your local **2.4 GHz Wi-Fi** network using the vendor app (or AP provisioning mode via reset button).
   - Assign a **DHCP Static Lease** on your router for the RWB1 (e.g. `192.168.1.100`) so you can restrict firewall port `1883` strictly to this IP.

#### 5.2 Configure Local Mosquitto MQTT Broker

> ⚠️ **Mosquitto 2.x Note**: Newer distributions default to localhost-only with anonymous access disabled. Bind strictly to `127.0.0.1` and your LAN IPv4 so RWB1 can connect without exposing port `1883` to the internet or public IPv6.

Create `/etc/mosquitto/conf.d/solar.conf`:

```conf
listener 1883 127.0.0.1
listener 1883 <YOUR_LAN_IPV4>
allow_anonymous true
```

Enable and restart Mosquitto (optionally restrict firewall access to the RWB1 IP):

```bash
sudo systemctl enable --now mosquitto
sudo systemctl restart mosquitto
# Optional UFW rule on Ubuntu/Debian
sudo ufw allow from <RWB1_STATIC_LAN_IP> to any port 1883 proto tcp
```

#### 5.3 Local DNS Hijacking (Redirect RWB1 MQTT to Local Host)
1. **Identify the RWB1 Cloud MQTT Domain**:
   - Open your router / local DNS query log (AdGuard Home, Pi-hole, or OpenWrt `dnsmasq`) and filter by `<RWB1_STATIC_LAN_IP>` to see the exact MQTT hostname the DTU resolves on boot (`<RWB1_CLOUD_MQTT_DOMAIN>`).
2. **Add a Local DNS Rewrite Rule** (pick your DNS server):
   - **AdGuard Home**: `Filters → DNS rewrites → Add DNS rewrite`: Domain = `<RWB1_CLOUD_MQTT_DOMAIN>`, Answer = `<YOUR_LAN_IPV4>`.
   - **Pi-hole**: `Local DNS → DNS Records`: Domain = `<RWB1_CLOUD_MQTT_DOMAIN>`, IP = `<YOUR_LAN_IPV4>`.
   - **OpenWrt / dnsmasq**: Add to `/etc/dnsmasq.conf` (or LuCI → DHCP and DNS → Addresses):
     ```conf
     address=/<RWB1_CLOUD_MQTT_DOMAIN>/<YOUR_LAN_IPV4>
     ```
     Then restart: `/etc/init.d/dnsmasq restart`.
   - **MikroTik / UniFi / Other Routers**: Create a Static DNS entry mapping `<RWB1_CLOUD_MQTT_DOMAIN>` → `<YOUR_LAN_IPV4>`.
3. **Power-Cycle RWB1 & Verify Incoming Telemetry**:
   - Unplug and reconnect the RWB1 so it re-resolves DNS, then run:
     ```bash
     mosquitto_sub -h 127.0.0.1 -t '#' -v
     ```
   - Within 10–60 seconds you should see packets on `dtu/<20_DIGIT_DTU_ID>/pub/event/dev_event_post`. Copy that 20-digit ID into `dtu_id` in `config.json`.

### 6. Run as a systemd Service (Linux)

```bash
sudo chown -R <YOUR_LINUX_USER>:<YOUR_LINUX_USER> /opt/solar_web
```

Create `/etc/systemd/system/solar-web.service`:

```ini
[Unit]
Description=Solar Inverter Local Web Monitor & TOU Controller
After=network.target mosquitto.service

[Service]
User=<YOUR_LINUX_USER>
WorkingDirectory=/opt/solar_web
ExecStart=/opt/solar_web/venv/bin/python /opt/solar_web/app.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

Enable and start:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now solar-web
sudo systemctl status solar-web
```

### 7. HTTPS Reverse Proxy Example (Nginx)

```nginx
server {
    listen 443 ssl http2;
    server_name solar.example.com;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

---

## 📖 First-Time Usage

1. Open `https://your-domain/` and sign in as `admin` using the randomly generated temporary password printed in the startup log (`journalctl -u solar-web`), or set `SOLAR_INIT_ADMIN_PASS` before first launch.
2. **Immediately change the password** (minimum 8 characters) in **System Settings** and set your admin email.
3. Choose your preferred language (or keep **Auto**) in **System Settings → Display Language**, or customize translations by editing `i18n/*.json`.
4. Read-only widget API:
   - JSON: `GET https://your-domain/api/widget?token=<WIDGET_TOKEN>`
   - Plain text: `GET https://your-domain/api/widget?token=<WIDGET_TOKEN>&format=text`

---

## 🔒 Security Best Practices

1. Keep sensitive files restricted to owner-only permissions:
   ```bash
   chmod 600 config.json app.py solar_data.db .secret_key .widget_token
   ```
2. Never expose Mosquitto port `1883` to the public internet (including public IPv6).
3. Keep `web_host` bound to `127.0.0.1` and serve externally only through an HTTPS reverse proxy.

---

## 🤝 Requesting Support for Other Inverters (Packet Capture Guide)

The RWB1 Wi-Fi DTU is a generic serial-to-MQTT bridge used across many hybrid inverters (e.g., **PowMr `POW-HVM6.2M-48V-N`**, Voltronic, SRNE, Modbus RTU variants). Even with the same DTU hardware, the underlying `b.co` payload format and parameter register map can differ by inverter model.

If you would like a dedicated driver for your inverter model, please collect a **read-only packet capture** and open a **GitHub Issue**:

> ⚠️ **Safety First**: Before protocol compatibility is confirmed, **do NOT enable auto-scheduling, Smart Supply, or remote parameter writes** to avoid writing to mismatched registers.

### Step 1: Redirect RWB1 Traffic to Local Mosquitto (Read-Only)
Follow **Section 5** above to configure RWB1 Wi-Fi, Mosquitto, and local DNS hijacking (leave all automated control switches disabled).

### Step 2: Capture 3–5 Raw MQTT Packets
Run the command below to capture raw packets across different operating states (ideally daytime solar generation, nighttime AC bypass, and AC grid charging):

```bash
mosquitto_sub -h 127.0.0.1 -p 1883 -t "dtu/#" -v -C 5 > inverter_capture.txt
```

### Step 3: Record Matching On-Screen / App Readings
At the exact time of capture, note the real readings shown on your inverter LCD or vendor app so we can map every byte accurately:
- **Model Info**: Brand, exact model (e.g., `POW-HVM6.2M-48V-N`), rated power (W), battery system voltage (24V/48V)
- **AC Side**: Grid voltage (V) & frequency (Hz), AC output voltage (V) & frequency (Hz), load (%) or watts (W)
- **DC & Solar**: Battery voltage (V), charge/discharge current (A), PV voltage (V) / current (A) / power (W), temperatures (°C)
- **Active Modes**: Current output priority (`UTI`/`SOL`/`SBU`) and charge priority (`01`/`02`/`03`)
- **(Optional, for Remote R/W)**: The parameter menu table from your inverter manual (e.g., `[00]`–`[31]`)

### Step 4: Redact Your DTU ID & Open a GitHub Issue
1. Before sharing, replace your personal `dtu/<YOUR_REAL_DTU_ID>/...` in `inverter_capture.txt` with `YOUR_DTU_ID`.
2. Open a new ticket under **[GitHub Issues](https://github.com/lyuxingliu/Solar_Station_Hi_Jack/issues)** with your inverter model, redacted packet capture, and Step 3 readings so we can build a matching driver!
