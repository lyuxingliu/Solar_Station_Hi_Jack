# 更新紀錄 / Changelog

All notable changes to **Solar_Station_Hi_Jack** are documented in this file.

---

## [2026-12-28] — Blueprint 模組化重構、抽離行內腳本與 CSP Nonce 加固、灰箱測試與 CI/CD 資安門檻

### 🔒 安全性強化 (Security)
- **抽離 `index.html` 行內腳本並啟用 CSP `nonce`（保留 `/login` 相容性）**：將 [templates/index.html](templates/index.html) 全數行內 `<script>` 與 62 處 `on*=` 事件屬性抽離至 [static/app.js](static/app.js) 並改採安全白名單事件委派（`ACTION_MAP`）；主控制台路由改採每次請求動態產生之 `script-src 'self' 'nonce-...'` 嚴格 CSP，同時保留 `/login` 原有登入介面。
- **改用 `waitress` 正式 WSGI 伺服器與強制登入 CSRF**：引入 `waitress==3.0.2` 隱藏 `Werkzeug/Python` 版本標頭，為 HTML／API 回應統一加上 `Cache-Control: no-store`，並強制 `/login` 與 `/api/forgot_password` 無條件驗證 CSRF Token。
- **三層灰箱資安測試與 GitHub Actions CI/CD 門檻**：新增 [tests/test_security.py](tests/test_security.py)（離線安全邏輯、Flask `test_client()` 完整灰箱對抗、線上唯讀驗證）與 [.github/workflows/ci.yml](.github/workflows/ci.yml)（40 碼 SHA 釘選、自動執行 `pytest`、`bandit`、`pip-audit` 與 Docker 建置驗證）。

### 🏗️ 架構重構與優化 (Refactored & Improved)
- **主程式 `app.py` 瘦身模組化**：將原先逾 4,600 行的單體 [app.py](app.py) 精簡為 44 行啟動入口，核心引擎與路由拆分為 `solar_app/core.py` 及 4 個 Flask Blueprints（`auth`、`monitor`、`inverter`、`ops`）。
- **智慧供電低壓門檻連動系統設定**：`evaluate_smart_supply()` 改為讀取 `alert_batt_low_v`（不再寫死 `48.0V`），並於狀態訊息同步顯示電量與電壓解除門檻。

---

## [2026-12-27] — 資安審查修補、電池 SOC 防誤砍與智慧供電去抖動優化

### 🔒 安全性強化 (Security)
- **釘選相依套件安全版本**：將 [requirements.txt](requirements.txt) 釘選至最新穩定修補版（`Flask==3.1.3`、`Werkzeug==3.1.9`、`paho-mqtt==2.2.0`），消除 `osv-scanner` 範圍宣告告警。
- **補齊 SSRF、Session 吊銷與帳號列舉防護**：`_validate_lan_station_ip()` 新增嚴格私有區網 IPv4 檢查（阻擋公網與保留位址）；登入與密碼變更加入 `HMAC-SHA256` 密碼指紋（`session["pw_sig"]`），變更／重設密碼後立即吊銷既有 Session；統一 `/api/forgot_password` 回應訊息降低帳號列舉風險。
- **強化氣象推送、預設檔與 SAST/容器安全**：加固 `_WeatherPushHandler` 的 `Content-Length` 驗證（`0..16384`）與日誌控制字元淨化；修正逆變器情境設定檔保護鍵名 `comm_baudrate`；消除 Bandit `B104`/`B310`/`B603`/`B607`；為 [Dockerfile](Dockerfile) 補上 `HEALTHCHECK`、為 [docker-compose.yml](docker-compose.yml) 加上 `no-new-privileges:true`，並於 [.gitignore](.gitignore) 納入 `secure-test-report/`。

### 🐛 問題修復與優化 (Fixed & Improved)
- **修正重載瞬間壓降（IR Drop）誤將電池 SOC 砍成 `0%`**：`update_coulomb_soc()` 加入內阻壓降補償與連續 3 筆低壓去抖動平滑下修，並於高壓吸收／浮充（`≥53.5V`）與微量太陽能卸載（`≤2A`、`≥50.5V`）時自動緩慢回正，避免卡死低電量。
- **重構 `parse_vphbq()` 統一充電電流與負載校正順序**：移除 `_orig_parse_vphbq` Monkey-Patch，改為先完成市電充電電流分離與高瓦數負載校正，再將校正後數值送入庫侖積分。
- **智慧供電低電保護去抖動與消除洗版**：`evaluate_smart_supply()` 加入低電保護連續 3 筆去抖動（保留 `≤44.5V` 緊急硬底線），並略過 `sol_twilight ↔ sol_active` 的重複狀態日誌。
- **效能與容器診斷改善**：將 `telemetry` 欄位遷移檢查由每次寫入的 `store_telemetry()` 移至啟動執行一次的 `init_db()`；於 [Dockerfile](Dockerfile) 安裝 `iputils-ping` 以支援容器內 `/api/dtu/ping` 診斷。

---

## [2026-12-21] — Docker / Docker Compose 部署支援與雙語說明文件

### ✨ 新增功能 (Added)
- **新增 Docker 部署檔案**：補齊 [Dockerfile](Dockerfile)、[docker-compose.yml](docker-compose.yml)、[.dockerignore](.dockerignore) 與去識別化之 [docker/mosquitto/mosquitto.conf](docker/mosquitto/mosquitto.conf)，支援一鍵啟動 `eclipse-mosquitto:2` 與非 root（UID/GID `1000`）`solar-web` 容器。
- **新增雙語 Docker 安裝與使用說明**：於 [README.md](README.md) 與 [README.en.md](README.en.md) 新增 **方式 A：Docker / Docker Compose 部署（推薦）**（含獨立 `Dockerfile` 範例、常見維運指令、臨時密碼查詢與網路資安提醒），並完整保留原有 Ubuntu / Linux / macOS / Windows 原生安裝步驟。

---

## [2026-12-11] — 全站 16 項資安清單深度健檢與強化

### 🔒 安全性強化 (Security)
- **移除初始化硬編碼弱密碼**：空資料庫首次建表時改以 `secrets.token_urlsafe(12)` 動態產生高強度隨機初始密碼（或讀取 `SOLAR_INIT_ADMIN_PASS`），不再寫死預設密碼。
- **全面阻擋氣象站拉取 SSRF 重導向**：`_fetch_misol_pull()` 與 `_fetch_davis_pull()` 全面改用 `_NoRedirectHandler()`，防止惡意區網裝置以 HTTP 302 重導向探測內網或保留位址。
- **補齊全域請求大小上限與關鍵 API 防刷限流**：設定 `MAX_CONTENT_LENGTH = 2 MB` 與統一 `413 / 500` 安全錯誤處理器；為設定檔匯入、建立備份、採集器 Ping、氣象強制刷新及區網 8081 HTTP 推送伺服器加上滑動視窗速率限制，並移除回傳 JSON 中的內部例外細節。

---

## [2026-12-10] — 本地氣象站（Misol / WeeWX MQTT / Davis）、日出日落、採集器診斷與市電充電流向校正

### ✨ 新增功能 (Added)
- **儀表板「現場氣象資訊」列與離線日出／日落**：即時顯示天氣狀況、氣溫（°C）、相對濕度（%）、今日雨量／降雨率（mm）、太陽輻射（W/m²），以及以 NOAA 天文公式免連網計算之當日**日出／日落時間**（支援 5 國語系）。
- **系統設定「🌦️ 氣象站與開放氣象設定」**：
  - 支援 **MQTT 氣象訂閱**（相容 WeeWX `weewx-mqtt` `weather/loop` 及可自訂 MQTT 主題，可與既有 WeeWX 共享 HP2000 數據不搶連線）、**Misol HP1000/HP2000 EasyWeather（UDP 6000 / TCP 6500）**、**Misol / Ecowitt（JSON / `livedata.htm` / TCP 45000 / 區網 HTTP 推送）**、**Davis WeatherLink Live** 與 **Open-Meteo 開放氣象 API**（未設定或離線逾 15 分鐘自動備援）。
- **太陽輻射實測值導入預估可發電量模型**：`_estimate_mppt_potential_and_eff()` 優先採用氣象站／Open-Meteo 的即時太陽輻射（W/m²）結合氣溫模組熱衰減係數推估當下全力可發電量（Wh）與真實 MPPT 效率，無輻射數據時自動退回原本 Vmp/Voc 模型。
- **RWB1 採集器區網 IP 設定與一鍵連線診斷**：於「☀️ 系統硬體參數」新增 `RWB1 採集器區網 IP` 欄位與 `📡 測試採集器連線` 按鈕（同步檢測 Ping 延遲與 MQTT 封包存活狀態）。

### 🐛 問題修復 (Fixed)
- **市電充電與家庭負載分離校正**：依電表實測校準，於市電充電旁路模式下（含 `4~10A` 恆壓尾段充電）正確分離市電對電池直流充電電流與旁路家庭負載，修正先前流向圖家庭負載虛高、市電輸入電流倍增與儲能電池未計入市電充電功率的問題。

---

## [2026-12-09] — 參數寫入 ACK 重試修復、今日／預估發電量、真實 MPPT 效率與 RWB1 教學

### ✨ 新增功能 (Added)
- **發電統計與省電效益報表（日／月／年）與 CSV 匯出**：新增永久 `daily_summary` 彙總表（不受 30 天明細清理影響），提供近 30 日／近 12 月／歷年發電長條圖、預估省下電費、台電係數減碳量（`0.494 kg CO₂/kWh`）、系統建置回本進度，並支援 UTF-8 BOM CSV 匯出（含公式注入防護）。
- **智慧家庭整合（Home Assistant MQTT 自動探索 + 太陽能餘電自動分流）**：
  - 內建 Home Assistant MQTT Auto-Discovery（發布 17 項即時感測器與上線狀態至本機 Mosquitto）。
  - 新增「太陽能餘電自動分流（PV Surplus Diversion）」，當電池達標且預估餘電超過門檻時，自動透過本機 MQTT 觸發智慧插座（相容 Tasmota / ESPHome / Shelly / Zigbee2MQTT），並內建防抖冷卻與低電安全關閉。
- **逆變器參數「情境設定檔（Presets）」**：可將目前參數另存為多組命名模板（最多 20 組），支援一鍵比對差異並透過 ACK 驗證批次寫入逆變器（自動保護略過 `[20]` 波特率），以及 JSON 匯出／匯入。
- **系統操作審計日誌（Audit Log）與資料庫自動備份**：
  - 新增分類篩選式審計日誌（保留最近 2000 筆模式切換、參數寫入、餘電分流與系統運維紀錄）。
  - 每日凌晨 03:30 自動使用 SQLite 線上備份並 gzip 壓縮至 `backups/`（`chmod 600`，保留近 7 份），支援網頁一鍵立即備份與安全下載。
- **儀表板新增「今日發電量 (`kWh`)」與「預估可發電量 (`Wh`)」**：積分計算今日太陽能總發電度數，並結合太陽能陣列有效額定瓦數、太陽高度角與 MPPT 電壓（區分 `Vmp` 全力追點與 `Voc` 限發浮升）推估當下全力可發電量。
- **獨立「☀️ 系統硬體參數（太陽能陣列規格）」設定卡片**：可自訂太陽能板有效總額定瓦數（W），供 MPPT 潛力與效率模型使用（支援 5 國語系）。
- **四色光電 RWB1 採集器設定與區網 DNS 劫持教學**：於 [README.md](README.md) 與 [README.en.md](README.en.md) 補齊硬體配網、Mosquitto 2.x 區網綁定、AdGuard Home / Pi-hole / OpenWrt dnsmasq DNS 覆寫與 `mosquitto_sub` 驗證步驟。

### 🐛 問題修復與優化 (Fixed & Improved)
- **徹底修復逆變器參數偶發寫入失敗**：
  - `send_rpc_command()` 改為 `qos=1` 並等待逆變器回覆 `MAPAACK`，逾時或拒絕時自動重試最多 3 次，僅在獲確認後寫入 SQLite。
  - 新增 25 秒 `_pending_param_writes` 保護視窗，防止 RWB1 寫入後尚未刷新的舊快取封包將剛寫入的新值覆蓋回舊值。
  - `request_immediate_poll()` 納入 `_rpc_lock` 串行排隊，批次寫入期間暫停中途輪詢；移除前端重複 `click` 同步監聽競態並新增按鈕鎖定狀態。
- **重新設計真實 MPPT 充電效率公式**：結合硬體降壓轉換上限（`86% ~ 95.8%`）與實際日照利用率（`實發 PV / 預估全力可發電`），取代原本分子分母相消恆為 100% 的假數值。
- **儀表板與參數頁視覺整理**：將 20 張儀表板卡片依性質整齊分為 4 列（太陽能發電／儲能電池／家電負載與輸出／市電輸入與充電），並移除逆變器參數頁冗餘的「可遠端寫入」標籤。

---

## [2026-12-01] — 四階段智慧供電、統一滑動開關與指令排隊鎖

### ✨ 優化與修復 (Improved & Fixed)
- **四階段智慧供電重構**：改為 (1) `PV ≥ 60V` 切 `SOL` 交由逆變器自動調節、(2) 日落 `PV < 30V` 連 3 次切 `UTI`、(3) 低電日出先維持 `UTI` 回充、(4) 離峰充飽（`≥ 98%`）自動切回 `SOL`，並加設 `30V~60V` 晨昏遲滯帶，徹底消除白天頻繁切換與 UPS 警示音。
- **統一「⚡ 削峰填谷」介面**：全頁 7 組功能開關全面統一為滑動開關（Toggle Switch），各設定卡儲存按鈕對齊右上角並精簡無用欄位。
- **防多筆指令碰撞**：新增 `_rpc_lock`（相鄰指令間隔 ≥ 1.2 秒），前端儲存參數改為僅傳送異動欄位且切換分頁時自動重新同步。

---

## [2026-11-30] — 智慧供電優化、圖表縮放、報表分頁與多語系文件

### ✨ 新增功能 (Added)
- **30 天歷史曲線放大與縮小**：支援工具列 `🔍+` / `🔍−` / `↺ 100%`、電腦滑鼠滾輪縮放與左鍵拖曳平移、手機雙指捏合縮放與單指拖曳平移，放大時 X 軸自動展開細部時間刻度。
- **電費分析報表完整 30 天資料與分頁**：後端 `/api/tou_stats` 移除 50 筆截斷限制，前端新增分頁控制（支援 `15 / 30 / 50` 筆/頁與上一頁／下一頁切換）。
- **英文版說明文件與更新紀錄**：新增 [README.en.md](README.en.md) 與 [CHANGELOG.md](CHANGELOG.md)，支援中英文雙語導覽。

### 🐛 問題修復與優化 (Fixed & Improved)
- **打破智慧供電「滿電 0W 死結」**：修正電池滿電（`SOC ≥ 85%` 或 `≥ 53.0V`）處於 `UTI` 旁路模式時因 MPPT 降載至 `0W` 而誤判無日照的問題；改以開路日照電壓 `PV ≥ 80V` 主動喚醒 `SOL` 供電，並加入 **90 秒 MPPT 暖機保護期**（防止剛切入 `SOL` 就被踢回 `UTI`）與陰天試探冷卻機制。
- **還原逆變模式下高瓦數負載峰值**：修正 GPLX6.3K 在非旁路逆變模式下 `raw[29]` 低報 220V／電熱水器等高瓦數負載的問題，依能量守恆以 `PV 實發功率 × 0.92` 與電池壓降補貼修正估算輸出功率與負載百分比。
- **修正週末離峰電價套用錯誤與小度數單價失真**：週末（週六、週日）改為一律依台電時間電價套用全日離峰單價（不受充電排程開關影響），並以未四捨五入前的原始金額計算平均單價。
- **區分事件語意**：將近 30 天電費報表標籤由「填谷充電／削峰放電」更名為更精準的 **「市電充電／電池放電」**（同步更新 5 國語系檔），避免未啟用削峰排程時造成混淆。

---

## [2026-11-28] — 多語系（i18n）、資安加固、手機手勢與設定抽離

### ✨ 新增功能 (Added)
- **5 國語系多語言支援（i18n）**：新增繁體中文 (`zh-TW`)、简体中文 (`zh-CN`)、English (`en`)、日本語 (`ja`)、한국어 (`ko`) 獨立 JSON 語系包（`i18n/*.json`），支援依作業系統／瀏覽器自動偵測及系統設定手動切換；採用白名單與純文字跳脫防範注入與 XSS。
- **手機介面與手勢優化**：修正手機頂部導覽列與快捷按鈕對齊，並新增手機**左右滑動螢幕切換分頁**手勢。
- **設定檔抽離與跨平台安裝文件**：將 `DTU_ID`、網域與路徑抽離至 `config.json`（搭配 `config.example.json` 與環境變數覆寫），修正 `requirements.txt` 並提供跨 Linux / macOS / Windows 通用安裝指南。

### 🔒 資安加固 (Security)
- 新增 `ntfy` URL 嚴格 HTTPS 白名單與 DNS／IP 檢查及重導向封鎖，防範 **SSRF**。
- 新增每個 Session 專屬 `X-CSRF-Token` 與 `Origin`/`Referer` 同源檢查，並於登入時重置 Session 防範跨子網域 **CSRF** 與 **Session Fixation**。
- 修正速率限制改取反向代理最右側真實 `X-Forwarded-For` IP，並新增 `/api/widget` 錯誤 Token 速率限制。
- 忘記密碼改用 `secrets.choice`（14 碼）並隱藏 SMTP 內部例外訊息；密碼下限提高至 8 碼；移除硬編碼 `app_alert_token` 與遺留未驗證靜態頁；全面補齊 `CSP`、`HSTS`、`Permissions-Policy`、`Cache-Control: no-store` 與前端 `escHtml()` DOM XSS 跳脫。

---

## [2026-11-27] — 初始公開版本基線

### ✨ 核心功能 (Initial Release)
- 本地攔截四色光伏 RWB1 MQTT 封包，離線監控與控制 GPLX6.3K 混合逆變器。
- SVG 即時能源流向圖、旁路負載估算、庫倫積分 SOC 與靜置 OCV 校準。
- 支援全部 34 項逆變器參數（`[00]`–`[31]`、`[ECO]`）遠端讀寫與即時同步。
- 智慧供電自動切換（`[02] UTI ↔ SOL`）、時間電價離峰排程、削峰放電保護、ntfy 推播與 `/api/widget` 唯讀小工具 API。
