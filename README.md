# LunaPatcher — Google Antigravity All-in-One Bypass & Launcher (Windows)

Открытое десктопное приложение (Rust + Tauri v2 + React) для стабильной работы **Google Antigravity 2.0**, **Antigravity IDE** и **Antigravity CLI (`agy`)** в России и СНГ — следующее поколение проекта `antigravity-bypass-all-in-one` (вместо старого `.bat`-скрипта).

Убирает ошибки `Sorry, this account is ineligible to use Antigravity`, `User location is not supported (HTTP 400)` и залипший прокси `127.0.0.1:53129`, автоматически подбирает живой **Smart DNS** (или переключается на **VPN** с Auto-MTU), обновляется из GitHub в один клик и работает в фоне из системного трея.

> Весь исходный код полностью открыт для проверки и самостоятельной сборки.

---

## Скриншоты

<p align="center">
  <img src="docs/screenshots/overview.png" alt="Обзор LunaPatcher и кнопка обновления" width="680" />
</p>

<p align="center">
  <img src="docs/screenshots/smart-dns.png" alt="Вкладка Smart DNS с живой проверкой серверов" width="49%" />
  <img src="docs/screenshots/antigravity.png" alt="Выбор редакций Antigravity 2.0, IDE и CLI" width="49%" />
</p>

---

## Основные возможности

* **Поддержка всех 3 редакций Antigravity** — автопоиск и раздельный выбор запуска: **Antigravity 2.0 (Desktop)**, **Antigravity IDE** и **Antigravity CLI (`agy`)**, а также выбор пути вручную.
* **Авто-патч бинарников (`language_server*.exe`, `agy.exe`)** — применяет бинарный патч и заменяет `ineligible` → `inexigible` без изменения размера файла, автоматически сохраняет бэкап `*.orig` и переприменяет патч после обновлений Antigravity.
* **Очистка зависшего прокси `127.0.0.1:53129`** — автоматически чистит `AG_LS_PROXY`, `HTTP_PROXY` / `HTTPS_PROXY`, `http.proxy` в `settings.json` и сломанный системный прокси Windows.
* **Умная сеть: Smart DNS (DoH + Direct SNI), Веб-ИИ и Auto-VPN**
  * **Веб-ИИ в браузере (Cloudflare WARP MASQUE + локальный PAC):** отдельная вкладка **«Веб-ИИ»** открывает **ChatGPT / OpenAI / Sora**, **Claude**, **Gemini / AI Studio**, **NotebookLM**, **Grok** и **Copilot** без подписок, без своих серверов и **без отключения «Безопасного DNS / DoH» в браузере**. Через локальный PAC-прокси (`127.0.0.1:18421`) идут только домены Веб-ИИ, весь остальной трафик — напрямую; для **Gemini / AI Studio** выделен отдельный слот с обходом капчи Google `/sorry`. Работает независимо от Smart DNS (с авторезервом **PAC + DPI-Split** и самовосстановлением после сна Windows). Встроена живая кнопка **«Проверить»**.
  * **Smart DNS без VPN:** проверяет 12 проверенных Smart DNS (DoH HTTP/2 + авто-фоллбэк HTTP/1.1 + Bootstrap IP + живая проверка региона Google `generativelanguage`), поднимает локальный **UDP-to-DoH релей** (`127.0.0.53–55:53`), режет IPv6-утечки (`AAAA`/`HTTPS`) и вешает правила **Windows NRPT только на домены ИИ / Antigravity** — весь остальной интернет и игры идут напрямую.
  * **SNI-допроксирование и Direct SNI:** если Smart DNS забыл прописать `aicode.googleapis.com` или `antigravity-pa.googleapis.com`, локальный релей автоматически допроксирует их на проверенный SNI-прокси; если провайдер заблокировал вообще все DoH-серверы — автоматически включается резервный режим **Direct SNI (0 мс)**.
  * **Если включён VPN** (Happ, WireGuard, sing-box, Hiddify, NekoBox, Amnezia, WARP, OpenVPN и др.) — мгновенно отключает Smart DNS / NRPT и локальный PAC/WARP, выставляет оптимальный **Auto-MTU (1380)** на TUN-адаптер и проверяет внешний IP на утечку `RU`/`BY`.
* **Бесшовная заморозка при смене сети** — при включении/выключении VPN или смене Smart DNS на мгновение приостанавливает процессы Antigravity (`NtSuspendProcess` с RAII-хэндлами), сбрасывает зависшие внешние TCP-сокеты (не трогая локальный IPC `127.0.0.1`) и размораживает приложение без обрыва чата.
* **Защищённое автообновление с GitHub** — проверяет свежие релизы в фоне с контролем HTTPS-редиректов и проверкой `SHA-256`; при выходе новой версии рядом с кнопкой **«Запустить»** появляется кнопка **«Обновить vX.Y.Z»** для установки в один клик.
* **Watchdog в системном трее и чистый выход** — автозапуск с Windows через Планировщик заданий (без окна UAC). При выходе через трей (*Выход (очистить NRPT)*) или выключении ПК полностью удаляет правила NRPT и восстанавливает системный PAC.

---

## Быстрый старт

1. Скачай установщик `LunaPatcher_x.x.x_x64-setup.exe` (рекомендуется — ставит в комплекте модуль `warp/usque.exe` для полного режима **WARP MASQUE + PAC**) или портативный `LunaPatcher.exe` (работает в резервном режиме `PAC + DPI-Split`) из раздела **[Releases](https://github.com/lobzik645/antigravity-bypass-all-in-one/releases/latest)**.
2. Запусти приложение и подтверди права администратора (нужны для правил Windows NRPT, MTU и очистки системных переменных прокси).
3. Во вкладке **Antigravity** отметь нужную редакцию (например, `Antigravity 2.0`).
4. Нажми **«Запустить»** на вкладке **Обзор** — патчер сам пропатчит бинарники, подберёт лучший Smart DNS (или перейдёт в режим VPN) и запустит Antigravity.

> **Важно:** при полном закрытии программы используй ПКМ по иконке в трее → **«Выход (очистить NRPT)»**, чтобы корректно удалить временные DNS-правила.

---

## Сборка из исходников

Требования: [Node.js 20+](https://nodejs.org/), [Rust](https://rustup.rs/) и WebView2 (встроен в Windows 10/11).

```powershell
npm install
npm run tauri build
```

Готовые файлы появятся в:
- `src-tauri/target/release/LunaPatcher.exe` — портативный `.exe`
- `src-tauri/target/release/bundle/nsis/LunaPatcher_*_x64-setup.exe` — установщик Windows

---

## Контакты и обновления

* **Telegram-канал LunaPatcher:** [@LunaPatcherAG](https://t.me/LunaPatcherAG)
* **Связь с автором (Telegram):** [@aqoesi](https://t.me/aqoesi)
