# Solar_Station_Hi_Jack — 太陽能逆變器本地攔截監控與智慧控制系統

> 🌐 **Language / 語言**：**繁體中文** | [English](README.en.md) ｜ 📋 [更新紀錄 (CHANGELOG)](CHANGELOG.md)

本專案用於攔截 **四色光電 RWB1 Wi-Fi 採集器（DTU）** 上傳至原廠雲端的私有 MQTT 封包，改由本機 **Mosquitto + Flask + SQLite** 完全離線接收、解析與控制 **GPLX6.3K（及採用相同私有 MQTT 封包標頭 `VPHBQ` 遙測 / `CSIPAM` 控制之混合逆變器）**，並提供手機與桌機皆可順暢操作的網頁控制台。

---

## 📸 實機上線畫面

### 儀表板即時數據與發電指標（桌機版）
![儀表板即時數據卡片](docs/screenshots/dashboard-metrics.png)

### 30 天歷史曲線（支援滾輪縮放、拖曳平移與指標切換）
![30 天歷史曲線](docs/screenshots/history-chart.png)

### 削峰填谷電費紀錄與划算度分析
![削峰填谷電費與 ROI 分析](docs/screenshots/tou-cost-analysis.jpg)

### 逆變器全參數遠端讀寫（免原廠 App）
![逆變器參數遠端設定](docs/screenshots/inverter-params.png)

### 手機版響應式儀表板與動態能源流向圖（支援左右滑動切分頁）
<p align="center">
  <img src="docs/screenshots/mobile-dashboard.jpg" alt="手機版系統儀表板與動態能源流向圖" width="320">
</p>

---

## ✨ 主要功能

- **完全本地離線運作**：攔截 RWB1 採集器 MQTT 流量至自架 Broker，不依賴原廠雲端伺服器與 App。
- **即時能源流向與儀表板**：SVG 動態呈現太陽能板、市電、逆變器、電池與家電負載即時功率、電壓、電流與充放電狀態，支援桌機與手機響應式版面。
- **庫倫積分電池容量（SOC）估算**：結合充放電電流積分與靜置開路電壓（OCV）自動校準，避免充電時電壓虛高導致 SOC 瞬間跳 100%。
- **全 34 項逆變器參數遠端讀寫（`[00]`–`[31]`、`[ECO]`）與情境設定檔**：自動從 RWB1 私有 `VPHBQ` 遙測封包同步機器目前參數，透過 `CSIPAM` 指令遠端修改（含 `MAPAACK` 確認重試），並支援多組命名「情境設定檔（Presets）」一鍵套用與 JSON 匯出／匯入。
- **本地氣象站與 Open-Meteo 整合**：支援 Misol / Ecowitt（主動拉取或區網 HTTP 推送）與 Davis WeatherLink Live 本地氣象站，未設定或離線時自動改抓 Open-Meteo API；儀表板即時顯示天氣、氣溫、濕度、雨量與太陽輻射，並將太陽輻射（W/m²）直接納入「預估可發電量」與 MPPT 效率計算。
- **日／月／年發電統計報表與 CSV 匯出**：永久保留每日發電量、省下電費、減碳量與回本進度彙總，並可一鍵匯出 Excel 相容 CSV 報表。
- **智慧家庭整合（Home Assistant + 太陽能餘電自動分流）**：支援 Home Assistant MQTT Auto-Discovery 自動建立感測器，並可依電池電量與預估餘電透過本機 MQTT 自動觸發智慧插座利用剩餘太陽能。
- **審計日誌與資料庫自動備份**：完整記錄模式切換、參數變更與運維事件；每日自動線上壓縮備份 SQLite（保留近 7 份），支援網頁一鍵備份與下載。
- **智慧供電自動切換（`[02] UTI ↔ SOL`）**：當太陽能發電不足、電池低電量或重載時，自動切換市電旁路保護電池，避免電量過耗。
- **削峰填谷與電費 ROI 分析**：支援時間電價離峰充電排程、尖峰放電削峰填谷，並自動統計每次充電／放電時間、度數、電費與含電池折舊淨效益。
- **異常告警與手機推播**：支援高溫、低電壓、離線與逆變器故障碼翻譯，可串接 `ntfy`（僅限 HTTPS）即時推播至手機。
- **PWA 與唯讀桌面小工具 API**：提供 `/api/widget`（JSON / 純文字格式），方便搭配手機小工具或自動化腳本查詢即時狀態。
- **多語系介面（i18n）**：內建 **繁體中文 / 简体中文 / English / 日本語 / 한국어** 5 種語系，預設依作業系統／瀏覽器自動切換，亦可於「系統設定」或登入頁手動選擇；語系檔位於 `i18n/*.json`，可由使用者安全自訂詞彙（前後端皆採白名單與純文字跳脫防範注入攻擊）。
- **完整網站安全防護**：`HttpOnly`/`Secure`/`SameSite=Lax` Cookie、CSRF Token 與同源驗證、登入／忘記密碼／Widget 暴力破解速率限制、SSRF URL 白名單檢查、DOM XSS 跳脫與完整安全 HTTP 標頭（CSP / HSTS）。

---

## 🏗️ 系統架構

```text
[GPLX6.3K 逆變器] ──(RS232/TTL)──▶ [RWB1 採集器]
                                         │ MQTT (Port 1883，經本地 DNS 導向)
                                         ▼
                               [Mosquitto MQTT Broker]
                                         │ 127.0.0.1:1883
                                         ▼
                     [Flask Web / 控制引擎 (127.0.0.1:8080)]
                        ├── SQLite 資料庫 (solar_data.db)
                        └── Apache / Nginx HTTPS 反向代理 ──▶ 瀏覽器 / 手機 PWA
```

---

## 📋 環境需求

- **部署方式**：支援 **Docker / Docker Compose v2**（推薦）或**原生系統安裝**。
- **作業系統**：任何支援 Python 3.8+ 的 Linux 發行版（Debian / Ubuntu / Raspberry Pi OS / Fedora / Rocky / AlmaLinux / Arch 等），亦可於 macOS 或 Windows 執行。
- **Docker（選用，方式 A）**：Docker Engine 與 Docker Compose v2（內含 `docker compose` 指令）。
- **Python（方式 B 原生安裝）**：3.8 以上（含 `venv` 與 `sqlite3` 內建模組）。
- **MQTT Broker**：Eclipse Mosquitto（使用 Docker Compose 時將自動部署）。
- **本地 DNS 攔截**：區網路由器或本地 DNS 伺服器（OpenWrt / AdGuard Home / Pi-hole / dnsmasq 等），將 RWB1 原廠 MQTT 網域指向本機區網 IP。
- **HTTPS 反向代理（正式環境強烈建議）**：Nginx、Apache2 或 Caddy（搭配 Let's Encrypt 憑證）。

---

## 🚀 安裝步驟

> 💡 本專案同時保留 **Docker 部署** 與 **原生系統安裝（Ubuntu / Linux / macOS / Windows）** 兩種方式，請依環境需求擇一即可。

### 方式 A：Docker / Docker Compose 部署（推薦）

專案已內建 [Dockerfile](Dockerfile)、[docker-compose.yml](docker-compose.yml)、[.dockerignore](.dockerignore) 與 [docker/mosquitto/mosquitto.conf](docker/mosquitto/mosquitto.conf)，可一鍵同時啟動 **Mosquitto MQTT Broker** 與 **Flask Web / 控制引擎**。

#### A.1 安裝 Docker 與 Docker Compose
請依作業系統安裝 Docker Engine 與 Compose 外掛（以 Debian / Ubuntu 為例）：
```bash
sudo apt update && sudo apt install -y git ca-certificates curl
curl -fsSL https://get.docker.com | sh
sudo usermod -aG docker <你的Linux使用者名稱>   # 登出後重新登入生效
docker compose version
```

#### A.2 下載專案並建立 `config.json`
```bash
git clone https://github.com/lyuxingliu/Solar_Station_Hi_Jack.git /opt/solar_web
cd /opt/solar_web
cp config.example.json config.json
chmod 600 config.json
```
編輯 `config.json`：
- `dtu_id`：填入您的 RWB1 採集器 20 碼設備編號（可先啟動後從步驟 A.5 取得再填入並重啟）。
- `site_domain`：可填入您的對外網域（例如 `solar.example.com`）。
- `session_cookie_secure`：正式環境走 HTTPS 反向代理請維持 `true`；**若僅於區網純 HTTP（`http://<本機區網IPv4>:8080`）測試，請改為 `false`**，否則登入後無法保持 Session。
- `mqtt_host` / `web_host`：`docker-compose.yml` 已透過環境變數覆寫為 `SOLAR_MQTT_HOST=mosquitto` 與 `SOLAR_WEB_HOST=0.0.0.0`，無需手動修改這兩項。

> 💡 若需要使用 `/api/widget` 唯讀小工具 API，可於此步驟產生 `.widget_token`：
> ```bash
> python3 -c "import secrets; print(secrets.token_hex(16))" > .widget_token
> chmod 600 .widget_token
> ```

#### A.3 設定目錄權限並啟動容器
容器內預設以非 root 使用者 `solar`（UID `1000` / GID `1000`）執行，請確保專案目錄擁有寫入權限（供建立 `solar_data.db`、`.secret_key` 與 `backups/`）：
```bash
sudo chown -R 1000:1000 /opt/solar_web
docker compose up -d --build
```
> 若您只需要區網 HTTP 直連測試，請先將 `docker-compose.yml` 中 `solar-web` 的 `ports` 從 `"127.0.0.1:8080:8080"` 調整為 `"8080:8080"`（並將 `config.json` 的 `session_cookie_secure` 設為 `false`）。若使用本地氣象站 HTTP 推送，可一併取消 `"8081:8081"` 的註解。

#### A.4 查詢首次啟動臨時密碼與檢視日誌
```bash
docker compose logs -f solar-web
```
首次建立資料庫時，日誌會印出自動產生的 `admin` 高強度臨時密碼（亦可於首次啟動前在 `docker-compose.yml` 取消註解並設定 `SOLAR_INIT_ADMIN_PASS`）。登入後請立即修改密碼。

#### A.5 搭配 RWB1 配網、DNS 劫持與封包驗證
請依照下方「**方式 B → 第 5.1 節與第 5.3 節**」完成 RWB1 Wi-Fi 配網及區網 DNS 劫持（將 `<原廠MQTT網域>` 指向 `<本機區網IPv4>`），無需在宿主機額外安裝 Mosquitto。完成後於專案目錄執行以下指令驗證封包是否流入容器內的 Mosquitto：
```bash
docker compose exec mosquitto mosquitto_sub -h 127.0.0.1 -t '#' -v
```
將看到的 Topic 中 20 碼設備編號填入 `config.json` 的 `dtu_id` 後重啟：
```bash
docker compose restart solar-web
```

#### A.6 常用 Docker 維運指令與獨立 `Dockerfile` 範例
```bash
# 檢視容器狀態
docker compose ps

# 檢視即時日誌
docker compose logs -f solar-web
docker compose logs -f mosquitto

# 更新程式碼並重建啟動
git pull
docker compose up -d --build

# 僅重啟服務（修改 config.json 後）
docker compose restart solar-web

# 停止服務（保留資料卷與 SQLite 資料庫）
docker compose down
```

若您已有獨立的 Mosquitto Broker，亦可單獨使用 [Dockerfile](Dockerfile) 建置並執行 `solar-web`（請替換佔位符）：
```bash
docker build -t solar-station-hi-jack:latest .
docker run -d --name solar-web \
  --restart unless-stopped \
  -p 127.0.0.1:8080:8080 \
  -e TZ=Asia/Taipei \
  -e SOLAR_MQTT_HOST=<外部MQTT主機IP> \
  -e SOLAR_MQTT_PORT=1883 \
  -e SOLAR_WEB_HOST=0.0.0.0 \
  -e SOLAR_WEB_PORT=8080 \
  -v /opt/solar_web:/opt/solar_web \
  solar-station-hi-jack:latest
```

#### A.7 Docker 網路與資安提醒
- **切勿將 `1883` 埠暴露至公網（含公網 IPv6）**：建議於 `docker-compose.yml` 將 `"1883:1883"` 改為 `"<本機區網IPv4>:1883:1883"`，並搭配宿主機防火牆僅放行 `<RWB1固定區網IP>` 連入 `1883/tcp`。
- **注意 Docker 與 UFW 的繞過行為**：Docker 發布的連接埠預設可能繞過 `ufw` 規則；限制來源 IP 時，除了綁定區網 IPv4，建議透過 `DOCKER-USER` iptables 鏈或上游路由器防火牆管控。
- **Web 服務對外存取**：正式環境請維持 `"127.0.0.1:8080:8080"`，並依下方「**第 7 節**」設定 HTTPS 反向代理（Nginx / Apache2 / Caddy）。

---

### 方式 B：原生系統安裝（Ubuntu / Debian / Linux / macOS / Windows）

### 1. 安裝系統相依套件

依您使用的作業系統擇一執行：

- **Debian / Ubuntu / Raspberry Pi OS**：
  ```bash
  sudo apt update && sudo apt install -y git python3 python3-venv mosquitto mosquitto-clients
  ```
- **Fedora / Rocky Linux / AlmaLinux / RHEL**：
  ```bash
  sudo dnf install -y git python3 mosquitto
  ```
- **Arch Linux / Manjaro**：
  ```bash
  sudo pacman -S --needed git python mosquitto
  ```
- **macOS（Homebrew）**：
  ```bash
  brew install python mosquitto
  ```
- **Windows**：請至官網安裝 [Python 3](https://www.python.org/downloads/) 與 [Eclipse Mosquitto](https://mosquitto.org/download/)。

### 2. 下載專案並建立 Python 虛擬環境

安裝目錄可自訂（以下以 `/opt/solar_web` 為例；也可放在家目錄如 `~/solar_web`）：

- **Linux / macOS**：
  ```bash
  git clone https://github.com/lyuxingliu/Solar_Station_Hi_Jack.git /opt/solar_web
  cd /opt/solar_web
  python3 -m venv venv
  ./venv/bin/pip install -r requirements.txt
  ```
- **Windows（PowerShell）**：
  ```powershell
  git clone https://github.com/lyuxingliu/Solar_Station_Hi_Jack.git C:\solar_web
  cd C:\solar_web
  python -m venv venv
  .\venv\Scripts\pip install -r requirements.txt
  ```

### 3. 建立設定檔 `config.json`

複製範本並填入您的實際設定（`config.json` 已加入 `.gitignore`，不會被推送至 Git）：

```bash
cp config.example.json config.json
chmod 600 config.json   # Linux / macOS 建議限制權限
```

#### `config.json` 欄位說明

| 欄位 | 預設值 | 說明 |
| :--- | :--- | :--- |
| `base_dir` | `""`（自動偵測） | 資料目錄（存放 `solar_data.db`、`.secret_key`、`.widget_token`）；**建議留空**，程式會自動偵測 `app.py` 所在目錄 |
| `site_domain` | `"solar.example.com"` | 對外服務網域（備忘與文件用途） |
| `dtu_id` | `"YOUR_20_DIGIT_RWB1_DTU_ID"` | **必填**：您的 RWB1 採集器 20 碼設備編號（可從步驟 5 的 Mosquitto Topic 取得） |
| `mqtt_host` | `"127.0.0.1"` | Mosquitto Broker 主機位址 |
| `mqtt_port` | `1883` | Mosquitto Broker 埠號 |
| `web_host` | `"127.0.0.1"` | Flask 監聽位址（建議維持 `127.0.0.1`，由反向代理對外提供 HTTPS；若僅區網直連可改為區網 IP） |
| `web_port` | `8080` | Flask 監聽埠號 |
| `session_cookie_secure` | `true` | 是否強制 Cookie 僅限 HTTPS 傳輸（**若僅在區網純 HTTP 測試且未架設 HTTPS，請改為 `false`，否則登入後無法保持 Session**） |

> 💡 所有欄位亦可透過環境變數覆寫：`SOLAR_CONFIG`、`SOLAR_BASE_DIR`、`SOLAR_SITE_DOMAIN`、`SOLAR_DTU_ID`、`SOLAR_MQTT_HOST`、`SOLAR_MQTT_PORT`、`SOLAR_WEB_HOST`、`SOLAR_WEB_PORT`。

### 4. （選用）產生桌面小工具唯讀 Token

若需要使用 `/api/widget` 查詢即時數據，請在專案目錄內產生隨機 Token：

```bash
python3 -c "import secrets; print(secrets.token_hex(16))" > .widget_token
chmod 600 .widget_token
```

### 5. 四色光電 RWB1 採集器設定、Mosquitto 與區網 DNS 劫持

#### 5.1 四色光電 RWB1 Wi-Fi 採集器設定步驟
1. **硬體接線**：將 RWB1 Wi-Fi 採集器接至逆變器 RS232 / COM 通訊埠並上電（請確認逆變器 `[20 BAU]` 通訊波特率維持原廠預設 `2400`，勿隨意變更）。
2. **Wi-Fi 配網（限 2.4 GHz）**：
   - 使用四色光電原廠 App（或長按 RWB1 重置鍵進入 AP 配網模式）將採集器連上家中 **2.4 GHz Wi-Fi**（不支援 5 GHz）。
   - 連線成功後，強烈建議於路由器 **DHCP 靜態配發（Static Lease）** 為 RWB1 指定一組固定區網 IP（例如 `192.168.1.100`），方便後續防火牆只放行此 IP 連線 `1883` 埠。
3. **確認網路通暢**：先確認在路由器用戶端清單中可看到 RWB1 取得固定 IP。

#### 5.2 設定本機 Mosquitto MQTT Broker

> ⚠️ **Mosquitto 2.x 重要提醒**（Debian 12 / Ubuntu 22.04+ / Raspberry Pi OS Bookworm 等較新系統）：預設只監聽 `127.0.0.1` 且禁止匿名連線，必須新增以下設定才能讓區網內的 RWB1 採集器連線，同時避免暴露到公網。

建立 `/etc/mosquitto/conf.d/solar.conf`（請將 `<本機區網IPv4>` 換成主機實際區網 IP，例如 `192.168.1.10`）：

```conf
# 僅監聽本機與區網 IPv4，避免暴露至公網或公網 IPv6
listener 1883 127.0.0.1
listener 1883 <本機區網IPv4>
allow_anonymous true
```

重新啟動 Mosquitto 並啟用開機自啟（建議同時以防火牆僅放行 RWB1 固定 IP 連入 `1883` 埠）：

```bash
sudo systemctl enable --now mosquitto
sudo systemctl restart mosquitto
# Ubuntu / Debian ufw 防火牆範例（可選）
sudo ufw allow from <RWB1固定區網IP> to any port 1883 proto tcp
```

#### 5.3 區網 DNS 劫持步驟
將 RWB1 原廠雲端 MQTT 伺服器網域指向本機 `<本機區網IPv4>`，讓採集器在不知情下改連本機 Mosquitto：

1. **查出您的 RWB1 連線之原廠 MQTT 網域**：
   - 依 RWB1 韌體批次不同，連線之雲端 MQTT 網域可能略有差異。
   - 在路由器或本地 DNS 伺服器（AdGuard Home / Pi-hole / OpenWrt）開啟 DNS 查詢紀錄，篩選 `<RWB1固定區網IP>`，觀察它開機後持續查詢並連線 `1883` 埠的網域名稱（即為 `<原廠MQTT網域>`）。
2. **新增本地 DNS 覆寫（劫持）規則（依環境擇一）**：
   - **AdGuard Home**：進入 `過濾器 → DNS 重寫 → 新增 DNS 重寫`
     - 網域：`<原廠MQTT網域>`
     - 回應：`<本機區網IPv4>`
   - **Pi-hole**：進入 `Local DNS → DNS Records`
     - Domain：`<原廠MQTT網域>`
     - IP Address：`<本機區網IPv4>`
   - **OpenWrt / dnsmasq**：於 `/etc/dnsmasq.conf`（或 LuCI → 網路 → DHCP 與 DNS → 一般設定 → 位址）加入：
     ```conf
     address=/<原廠MQTT網域>/<本機區網IPv4>
     ```
     存檔後重啟：`/etc/init.d/dnsmasq restart`
   - **MikroTik / UniFi / 其他路由器**：於 Static DNS Entry 新增 `<原廠MQTT網域>` → `<本機區網IPv4>`，並確認 RWB1 取得的是區網路由器的 DNS（而非硬編碼 `8.8.8.8`；若路由器支援，可加一條針對 `<RWB1固定區網IP>` 的 UDP/53 透明轉向規則至路由器 DNS）。
3. **重新上電 RWB1 並驗證劫持成功**：
   - 拔插 RWB1 電源（讓採集器重新查詢 DNS 並建立 MQTT 連線），於本機執行：
     ```bash
     mosquitto_sub -h 127.0.0.1 -t '#' -v
     ```
   - 若約 10~60 秒內看到類似以下封包進來，即代表 DNS 劫持成功：
     ```text
     dtu/14237111995878xxxxxx/pub/event/dev_event_post {"c":2,...,"co":"VlBIQlE..."}
     ```
   - 將 Topic 中的 **20 碼設備編號** 填入 `config.json` 的 `dtu_id` 欄位即可！

### 6. 設定背景常駐服務（Linux systemd）

先確認執行此服務的 Linux 使用者名稱（可用 `whoami` 查詢，例如 `pi`、`ubuntu`、或自建專用帳號 `solar`），並確保該帳號擁有專案目錄權限：

```bash
sudo chown -R <你的Linux使用者名稱>:<你的Linux使用者名稱> /opt/solar_web
```

建立 `/etc/systemd/system/solar-web.service`（請依實際情況修改 `User` 與專案路徑）：

```ini
[Unit]
Description=Solar Inverter Local Web Monitor & TOU Controller
After=network.target mosquitto.service

[Service]
User=<你的Linux使用者名稱>
WorkingDirectory=/opt/solar_web
ExecStart=/opt/solar_web/venv/bin/python /opt/solar_web/app.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

啟用並啟動服務：

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now solar-web
sudo systemctl status solar-web
```

> 若在 Windows / macOS 或手動測試，直接於專案目錄執行 `./venv/bin/python app.py`（Windows 為 `.\venv\Scripts\python app.py`）即可啟動。

### 7. 設定 HTTPS 反向代理（擇一）

#### 選項 A：Nginx 範例

```nginx
server {
    listen 443 ssl http2;
    server_name solar.example.com;

    # 請搭配 Certbot / Let's Encrypt 設定 ssl_certificate 與 ssl_certificate_key

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

#### 選項 B：Apache2 範例

```apache
<VirtualHost *:443>
    ServerName solar.example.com

    ProxyPreserveHost On
    ProxyPass / http://127.0.0.1:8080/
    ProxyPassReverse / http://127.0.0.1:8080/
    RequestHeader set X-Forwarded-Proto "https"

    # 請搭配 Certbot / Let's Encrypt 設定 SSLCertificateFile 與 SSLCertificateKeyFile
</VirtualHost>
```

---

## 📖 使用說明

### 首次登入
1. 開啟瀏覽器前往 `https://你的網域/`（或純 HTTP 測試時為 `http://<主機IP>:8080/`，需先於 `config.json` 將 `session_cookie_secure` 設為 `false`）。
2. 首次啟動會自動建立管理者帳號 `admin`，並**動態產生一組高強度隨機臨時密碼**印於本機啟動日誌（Docker 為 `docker compose logs solar-web`，systemd 為 `journalctl -u solar-web`），亦可於首次啟動前透過環境變數 `SOLAR_INIT_ADMIN_PASS` 指定。
3. **請務必立即於「帳號與系統設定」分頁修改密碼**（至少 8 碼），並設定管理者 Email（供忘記密碼使用）。

### 各分頁功能簡介
- **⚡ 即時監控**：檢視能源流向圖、各項即時數據、一鍵市電充電、手動立即輪詢與最新系統事件紀錄。
- **📈 歷史曲線**：查詢日／週／月歷史發電、電池電壓、SOC、負載與溫度趨勢，可自訂顯示項目與線條粗細。
- **⚡ 削峰填谷**：設定時間電價離峰充電時段、尖峰放電條件、智慧供電（`UTI ↔ SOL`）自動切換門檻，並檢視近 30 天電費與電池折舊 ROI 報表。
- **🔧 逆變器參數**：同步檢視並遠端修改逆變器 `[00]`–`[31]` 與 `[ECO]` 設定參數。
- **⚙️ 帳號與系統設定**：修改密碼、設定 SMTP 寄信、告警門檻與 `ntfy` 手機即時推播網址（僅限 `https://` 公開網址）。

### 桌面小工具 API（`/api/widget`）
- **JSON 格式**：`GET https://你的網域/api/widget?token=<你的WidgetToken>`（或透過 Header `X-Widget-Token` 傳遞）
- **純文字摘要**：`GET https://你的網域/api/widget?token=<你的WidgetToken>&format=text`

---

## 🔒 資安建議

1. **檔案權限（Linux / macOS）**：請在專案目錄內確保敏感檔案僅擁有者可讀寫：
   ```bash
   chmod 600 config.json app.py solar_data.db .secret_key .widget_token
   ```
2. **限制 Mosquitto Port 1883 存取範圍**：切勿將 MQTT `1883` 埠暴露至公網（含公網 IPv6），請依步驟 5 僅監聽 `127.0.0.1` 與區網 IPv4，並於防火牆封鎖外部連入 1883 埠。
3. **維持 `web_host` 為 `127.0.0.1`**：正式環境請統一透過具備 TLS 憑證的 Nginx / Apache / Caddy 反向代理對外服務，切勿直接將 Flask 開發伺服器暴露於公網。

---

## 🤝 支援其他逆變器機型（如何蒐集封包以開發 Driver）

四色光電 RWB1 Wi-Fi 採集器為通用透傳模組，廣泛出現於多種混合逆變器（如 **PowMr `POW-HVM6.2M-48V-N`**、Voltronic、SRNE、Modbus RTU 等貼牌機型）。即便使用同一顆採集器，不同機型的底層通訊協議與 MQTT `b.co` 封包結構仍可能不同。

如果您希望本專案支援您的逆變器型號，歡迎依照以下步驟**唯讀蒐集封包**並開立 **GitHub Issue** 提供需求，我們即可為您開發對應的 Driver：

> ⚠️ **安全提醒**：在確認協議相容前，**切勿開啟自動排程、智慧供電或從網頁寫入任何參數**，以免誤寫不同機型的暫存器。

### 步驟 1：導向本地 Mosquitto（只收不寫）
依上方「第 5 節」完成 RWB1 Wi-Fi 配網、本機 Mosquitto 監聽與區網 DNS 劫持（**先暫時不要啟動 `solar-web` 的任何控制排程**）。

### 步驟 2：擷取 3～5 筆原始 MQTT 封包
在本機執行以下指令，擷取不同工況下的封包（建議涵蓋「白天太陽能發電中」、「夜間市電旁路」、「市電充電中」等狀態各 1～2 筆）：

```bash
mosquitto_sub -h 127.0.0.1 -p 1883 -t "dtu/#" -v -C 5 > inverter_capture.txt
```

### 步驟 3：記錄同時間的逆變器螢幕／原廠 App 真實數值
為了精準對照每個位元組代表的欄位，請在擷取當下同步記錄機器螢幕（或拍照）顯示的以下數值：
- **機型資訊**：品牌、完整型號（如 `POW-HVM6.2M-48V-N`）、額定功率（W）、電池系統電壓（24V/48V）
- **交流電數據**：市電輸入電壓（V）／頻率（Hz）、輸出電壓（V）／頻率（Hz）、負載百分比（%）或瓦數（W）
- **直流與太陽能**：電池電壓（V）、充／放電電流（A）、太陽能板電壓（V）／電流（A）／功率（W）、機器溫度（°C）
- **運作狀態**：當下工作模式（UTI / SOL / SBU）與充電模式（01 / 02 / 03）
- **（選填，若需支援遠端改參數）**：逆變器說明書中的參數設定表（如 `[00]`～`[31]` 編號與定義）

### 步驟 4：去識別化後開立 GitHub Issue
1. 提交前請務必將 `inverter_capture.txt` 中 `dtu/<您的DTU_ID>/...` 的個人序號替換為 `YOUR_DTU_ID`，避免暴露個人設備識別碼。
2. 前往本專案的 **[GitHub Issues](https://github.com/lyuxingliu/Solar_Station_Hi_Jack/issues)** 建立新議題，貼上逆變器型號、去識別化後的封包與步驟 3 的對照數值，我們將評估並協助開發專屬 Driver！
