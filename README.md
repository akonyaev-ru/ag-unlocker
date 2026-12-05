# ag-unlocker

Компактная Rust-утилита для снятия клиентской региональной блокировки Google Antigravity (2.0 Desktop, IDE, CLI) на Linux, Windows и macOS (Apple Silicon `arm64` и Intel `x64`).

Без локального прокси и без изменения системного DNS — сетевой уровень (DNS-подмена или системный VPN) настраивается отдельно на стороне ОС, а утилита патчит клиентский гейт и проверяет прохождение трафика до gate-хостов.

## Возможности

- Единый бинарь без внешних зависимостей (на Windows требуются только штатные системные DLL).
- **Клиентский патч бинарей**: переименование литерала `ineligible` → `inexigible` (10 байт → 10 байт, смещения и размер файла сохраняются) в `language_server` / `language_server*.exe` и `agy` / `agy.exe`. На macOS после патча автоматически выполняется ad-hoc переподпись (`codesign --force --sign -`).
- **Патч IDE (`main.js`)**: переписывает обработчик входа до `AUTH_SUCCESS` с `userTier: pro`, проверяет баланс `{}` и синтаксис через `node --check` (при отсутствии Node.js на Windows есть флаг `--no-node`).
- **Бэкапы и атомарный откат**: сохраняет оригиналы в системной папке данных (`~/Library/Application Support/ag-unlocker/backup` на macOS, `%LOCALAPPDATA%\ag-unlocker\backup` на Windows, `~/.local/share/ag-unlocker/backup` на Linux; при откате также подхватывает старую `backup/` рядом с бинарём), обновляет бэкап свежим оригиналом после автообновлений Antigravity, перезаписывает файлы атомарно (`write_atomic`).
- **Проверка и закрытие процессов (`kill`)**: ищет `agy` в `PATH` на всех ОС, предупреждает о запущенных процессах Antigravity / `language_server` / `agy` и умеет закрывать их (сначала мягко, затем принудительно) по кнопке `K/Л` в TUI или флагам `kill` / `--kill` в CLI.
- **Фоновый автопатчер (`watch` / `autostart`)**: отслеживает обновление бинарей и `main.js` с защитной паузой стабилизации 5 с, автоматически накатывает патч, обновляет бэкап свежим оригиналом, пишет лог в `watch.log` и отправляет системное уведомление. Устанавливается в автозапуск одной командой (`LaunchAgent` на macOS, Планировщик задач без окна консоли на Windows, `systemd --user` на Linux). По умолчанию работает в бережном режиме (без внезапного закрытия открытой сессии), опционально включается режим `авто-kill` (`--kill` или `X/Ч` в TUI).
- **Параллельная проверка сети (`verify`)**: системный DNS + TLS-проверка через `rustls` / `webpki-roots` / `x509-parser` + проверка IPv4/IPv6 и геолокации Google + пробный запрос `POST /v1internal:loadCodeAssist` (ожидается HTTP 401 `UNAUTHENTICATED`) выполняются параллельно.

## Использование

Запуск без аргументов (или двойным кликом по `ag-unlocker.exe` на Windows) открывает полноэкранный TUI-интерфейс со статусами целей, параллельной диагностикой сети и журналом действий. Горячие клавиши работают и на латинице, и на кириллице:

- `A` / `Ф` — применить патч (`apply`)
- `N` / `Т` — применить патч без проверки Node.js (`apply --no-node`)
- `R` / `К` — откатить патч (`revert`)
- `K` / `Л` — закрыть процессы Antigravity (мягко, затем принудительно)
- `W` / `Ц` — включить / выключить фоновый автопатчер в автозапуске ОС
- `X` / `Ч` — переключить режим автопатчера (`бережный` / `авто-kill`)
- `V` / `М` — проверить сеть, TLS, IPv4/IPv6 и геолокацию Google (`verify`)
- `P` / `З` — добавить папку/файл вручную (`add-path`)
- `S` / `Ы` / `F5` — обновить статус
- `↑` / `↓` — выбор цели в списке
- `Q` / `Й` / `Esc` — выход

При запуске без интерактивного терминала (в пайпе/скрипте) выводится текстовый `status`.

Также поддерживается прямой CLI-режим:

```bash
ag-unlocker status                              # состояние целей, DNS и автопатчера
ag-unlocker apply [--no-node] [--kill]          # наложить патчи (с --kill сначала закроет процессы)
ag-unlocker revert [--kill]                     # откатить все файлы из backup/
ag-unlocker kill                                # закрыть процессы Antigravity / language_server / agy
ag-unlocker verify                              # проверка DNS, TLS, IPv4/IPv6, геолокации Google и 401
ag-unlocker watch [--interval 15] [--kill]      # запустить фоновый автопатчер в текущем терминале
ag-unlocker watch --once                        # разово проверить и пропатчить обновлённые цели
ag-unlocker autostart on [--kill]               # включить автопатчер в автозапуске ОС
ag-unlocker autostart off                       # отключить и удалить службу автопатчера
ag-unlocker autostart status                    # проверить состояние службы, конфиг и путь к логу
ag-unlocker add-path "/путь/к/папке"            # сохранить кастомную папку/файл в paths.txt
```

К `status`, `apply` и `revert` можно также передавать `--path "<путь>"` разово.

На Windows перед `apply` / `revert` закройте Antigravity / Antigravity IDE / `agy.exe`.

### macOS (Apple Silicon и Intel)

Скачайте архив под вашу архитектуру (`ag-unlocker-macos-arm64.tar.gz` для M1–M4 или `ag-unlocker-macos-x64.tar.gz` для Intel) из [Releases](../../releases), распакуйте и запустите в Терминале:

```bash
tar -xzf ag-unlocker-macos-arm64.tar.gz
xattr -dr com.apple.quarantine ./ag-unlocker 2>/dev/null
chmod +x ./ag-unlocker
./ag-unlocker
```

*(Если для записи в `/Applications/Antigravity.app` или `/Applications/Antigravity IDE.app` не хватает прав, запустите через `sudo ./ag-unlocker`.)*

## Сборка и тесты

```bash
cargo test
cargo build --release
```

### Windows (x86_64-pc-windows-gnu)

На Windows без установленного MSVC проект компилируется с помощью [w64devkit](https://github.com/skeeto/w64devkit) (нужен для сборки C-части `ring`). Чтобы не перехватывать штатный линкер `rust-mingw`, передавайте `CC` и `AR` напрямую без добавления `w64devkit\bin` в `PATH`:

```powershell
$env:CC = 'C:\w64devkit\bin\gcc.exe'
$env:AR = 'C:\w64devkit\bin\ar.exe'
cargo build --release
```

Готовые бинарники под Linux x64, Windows x64 и macOS (Apple Silicon `arm64` / Intel `x64`) собираются через GitHub Actions и публикуются в [Releases](../../releases).

## Структура проекта

- `src/main.rs` — точка входа и прямой CLI-режим
- `src/banner.rs` — вращающаяся пиксельная галактика (`22×14`) и чистая шапка `AG-Unlocker`
- `src/tui.rs` — полноэкранный TUI на `ratatui` + `crossterm`
- `src/patch.rs` — бинарный патч (`ineligible` → `inexigible` + `codesign`) и JS-патч `main.js`
- `src/targets.rs` — поиск целей по ОС, `PATH`, `paths.txt` и проверка запущенных процессов
- `src/backup.rs` — SHA-1, системные папки данных и атомарные бэкапы
- `src/net.rs` — параллельный `verify` (DNS, TLS/X.509, Cloudflare IPv4/IPv6, GeoIP Google, API 401)

## Лицензия

MIT (основано на `kilobyt1/ag-unblock-rs`, см. [LICENSE](LICENSE)).
