# LunaPatcher — Обход для Google Antigravity, OpenAI Codex и Веб-ИИ без VPN (Windows)

Патчер позволяет стабильно работать **Google Antigravity** (`2.0`, `IDE`, `CLI`), **OpenAI Codex** (`Desktop MSIX`, `CLI`, `VS Code / Cursor / Windsurf`) и популярным **Веб-ИИ** (**ChatGPT**, **Claude**, **Gemini / AI Studio**, **NotebookLM**, **Grok**, **Copilot**) в России и СНГ **без VPN, без своих серверов и лишних настроек** — всё уже встроено.

Убирает ошибки `Sorry, this account is ineligible to use Antigravity`, `User location is not supported (HTTP 400)`, `403 Forbidden` в Codex и залипший прокси `127.0.0.1:53129`, работает из коробки через встроенный **Cloudflare WARP MASQUE** и **Smart DNS** (а при желании поддерживает и свой прокси или **Auto-VPN**), обновляется с GitHub в один клик с проверкой `SHA-256` и сидит в системном трее.

> Весь исходный код полностью открыт для проверки и самостоятельной сборки · Интерфейс на **Русском**, **English** и **中文 (简体)**.

---

## Скриншоты

<p align="center">
  <img src="docs/screenshots/overview.png" alt="Обзор Antigravity в LunaPatcher v6.3.0" width="49%" />
  <img src="docs/screenshots/codex.png" alt="Режим OpenAI Codex в LunaPatcher v6.3.0" width="49%" />
</p>

<p align="center">
  <img src="docs/screenshots/webai.png" alt="Вкладка Веб-ИИ (WARP MASQUE + PAC)" width="49%" />
  <img src="docs/screenshots/smart-dns.png" alt="Вкладка Сеть / DNS (WARP | Smart DNS + свой прокси)" width="49%" />
</p>

---

## Основные возможности

* **Два режима в одном окне: `Antigravity | Codex`** — плавный переключатель на вкладке «Обзор» (зелёная тема для Antigravity, синяя — для Codex), компактная левая панель с раскрытием при наведении и мгновенный 2-секундный мониторинг запущенных клиентов.
* **Полная локализация (`EN / RU / 中文`)** — автоматическое определение языка Windows (`GetUserPreferredUILanguages`, включая `zh-CN`/`zh-Hans`/`zh-SG`) и мгновенный переключатель **`Авто` | `EN` | `RU` | `中文`** в Настройках (переводит весь интерфейс, меню трея, Freeze Overlay, уведомления и диалоги без перезапуска).
* **Поддержка всех 3 редакций Antigravity** — автопоиск и раздельный выбор запуска: **Antigravity 2.0 (Desktop)**, **Antigravity IDE** и **Antigravity CLI (`agy`)**, плюс выбор пути вручную.
* **Поддержка OpenAI Codex (Desktop, CLI, IDE)** — автопоиск официального MSIX-пакета `OpenAI.Codex_*`, `codex.exe` (`npm`/`pnpm`/`bun`/`yarn`/`cargo`/`scoop`/`WinGet`/`PATH`) и IDE (`VS Code`, `Cursor`, `Windsurf`). Весь трафик OpenAI/Codex (включая голосовой режим **ChatGPT Desktop Voice / LiveKit**) идёт через прозрачный локальный WARP-туннель `127.0.0.56:443` с отдельным 3-узловым пулом (проверка `chatgpt.com/backend-api/codex/responses`) и прямым WARP для статики CDN — работает даже при запуске MSIX Desktop с рабочего стола или из любой консоли без `403 Forbidden`.
* **Авто-патч бинарников (`language_server*.exe`, `agy.exe`)** — применяет бинарный патч и заменяет `ineligible` → `inexigible` без изменения размера файла, автоматически сохраняет бэкап `*.orig`, а фоновый 45-секундный сканер мгновенно перепатчивает Antigravity после тихих обновлений Electron с уведомлением Windows (даже при выключенном Auto-Heal).
* **Очистка зависшего прокси `127.0.0.1:53129`** — автоматически чистит `AG_LS_PROXY`, `HTTP_PROXY` / `HTTPS_PROXY`, `http.proxy` в `settings.json` и сломанный системный прокси Windows.
* **Умная сеть: WARP MASQUE, Smart DNS, личный прокси, Веб-ИИ и Auto-VPN**
  * **Единый Cloudflare WARP MASQUE (`usque.exe`):** по умолчанию Antigravity и Codex работают через прозрачный локальный форвардер `127.0.0.56:443` + горячий пул из 3 проверенных узлов с мгновенным failover, фоновой проверкой каждые 60 с, TCP Keepalive (`-k 15s`) и автоперезапуском после сна Windows. Если провайдер блокирует `UDP:443`, `start_verified_usque` автоматически подбирает рабочий MASQUE-порт (`1701` / `2408` / `500` / `4500` или `HTTP/2` поверх TCP+TLS) и сам перезапускает зависшие («зомби») туннели. Google OAuth (`www.googleapis.com`, `oauth2.googleapis.com`) идёт напрямую через WARP MASQUE.
  * **Веб-ИИ в браузере (WARP MASQUE + локальный PAC):** отдельная вкладка **«Веб-ИИ»** открывает **ChatGPT / OpenAI / Sora**, **Claude**, **Gemini / AI Studio**, **NotebookLM**, **Grok** и **Copilot** без своих серверов и **без отключения «Безопасного DNS / DoH» в браузере**. Через локальный PAC-прокси (`127.0.0.1:18421`) идут только домены Веб-ИИ, весь остальной трафик — напрямую; для **Gemini / AI Studio** выделен отдельный слот с тихим фоновым автолечением капчи Google `/sorry` каждые 15 минут. Работает независимо от Smart DNS (с авторезервом **PAC + DPI-Split**).
  * **Smart DNS (резерв и ручной выбор):** переключатель **WARP | Smart DNS** во вкладке «Сеть / DNS», 12 проверенных Smart DNS (DoH HTTP/2 + HTTP/1.1 + Bootstrap IP + живая проверка гео Google), локальный **UDP-to-DoH релей** и резервный режим **Direct SNI (0 мс)**.
  * **Флот личных прокси + живой пинг:** массовая вставка списков `socks5://` / `http://` прокси (`Ctrl+V`, перенос строки, запятая, пробел; поддерживаются логины/пароли со спецсимволами) и кнопка **«Пинг / Ping»**, которая параллельно проверяет реальный гео-доступ к Google AI и автоматически поднимает самый быстрый рабочий прокси на 1-е место.
  * **Если включён VPN** (Happ, WireGuard, sing-box, Hiddify, NekoBox, Amnezia, WARP, OpenVPN и др.) — мгновенно ставит WARP/PAC/NRPT на паузу, включает режим **VPN direct-passthrough**, выставляет оптимальный **Auto-MTU (1380)** на TUN-адаптер и проверяет внешний IP на утечку `RU`/`BY`.
  * **Совместимость с WSL2:** тумблер в Настройках безопасно добавляет `networkingMode=mirrored`, `dnsTunneling=true` и `autoProxy=true` в `%USERPROFILE%\.wslconfig`, не затирая остальные пользовательские параметры WSL.
* **Умная расшифровка ошибок логов (Обзор + оверлей поверх Antigravity)** — автоматически распознаёт в `language_server.log` ошибки, не связанные с сетью (`no_subscription` / бан аккаунта, `oauth_expired`, перегрузка модели `503`, переполнение контекста), и показывает понятную подсказку в «Обзоре» и полупрозрачным неблокирующим (click-through) оверлеем поверх окна Antigravity.
* **Бесшовная заморозка при смене сети** — при включении/выключении VPN или смене маршрута на мгновение приостанавливает процессы Antigravity (`NtSuspendProcess` с RAII-хэндлами), сбрасывает зависшие внешние TCP-сокеты (не трогая локальный IPC `127.0.0.1`) и размораживает приложение без обрыва чата.
* **Защищённое автообновление с GitHub** — проверяет свежие релизы в фоне с контролем HTTPS-редиректов и обязательной (`fail-closed`) проверкой `SHA-256`; при выходе новой версии рядом с кнопкой **«Запустить»** появляется кнопка **«Обновить vX.Y.Z»** для установки в один клик.
* **Смена узла, трей и диагностика в 1 клик** — кнопка **«Узел / Node»** (и пункт трея **«Сменить узел»**) мгновенно переводит Antigravity и Codex на следующий рабочий узел WARP или Smart DNS без перезапуска IDE; в трее доступен быстрый запуск Codex, а в «Журнале» — кнопка **«Отчёт / Report»** (копирует обезличенную диагностику с маскированием логинов/паролей).
* **Watchdog в системном трее и чистый выход** — автозапуск с Windows через Планировщик заданий (без окна UAC). При выходе через трей (*Выход (очистить NRPT)*) или выключении ПК полностью удаляет правила NRPT и восстанавливает системный PAC.

---

## Быстрый старт

1. Скачай установщик `LunaPatcher_x.x.x_x64-setup.exe` (рекомендуется — ставит в комплекте модуль `warp/usque.exe` для полного режима **WARP MASQUE**) или портативный `LunaPatcher.exe` (работает в резервном режиме `Smart DNS / PAC + DPI-Split`) из раздела **[Releases](https://github.com/lobzik645/antigravity-bypass-all-in-one/releases/latest)**.
2. Запусти приложение и подтверди права администратора (нужны для правил Windows NRPT, MTU и очистки системных переменных прокси).
3. Переключись на **Antigravity** или **Codex**, во 2-й вкладке отметь нужную редакцию (например, `Antigravity 2.0` или `Codex Desktop`).
4. Нажми **«Запустить»** на вкладке **Обзор** — патчер сам подготовит туннель **WARP MASQUE** (или Smart DNS / VPN), применит патчи и запустит клиент.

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
