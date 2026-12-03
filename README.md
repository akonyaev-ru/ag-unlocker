# ag-unblock-rs

Компактная Rust-версия утилиты для снятия клиентской региональной блокировки Google Antigravity (2.0 Desktop, IDE, CLI) на Linux, Windows и macOS (Apple Silicon `arm64` и Intel `x64`).

Без локального прокси и без изменения системного DNS — сетевой уровень (DNS-подмена или системный VPN) настраивается отдельно на стороне ОС, а утилита патчит клиентский гейт и проверяет прохождение трафика до gate-хостов.

## Возможности

- Единый бинарь без внешних зависимостей (на Windows требуются только штатные системные DLL).
- **Клиентский патч бинарей**: переименование литерала `ineligible` → `inexigible` (10 байт → 10 байт, смещения и размер файла сохраняются) в `language_server` / `language_server*.exe` и `agy` / `agy.exe`. На macOS после патча автоматически выполняется ad-hoc переподпись (`codesign --force --sign -`).
- **Патч IDE (`main.js`)**: переписывает обработчик входа до `AUTH_SUCCESS` с `userTier: pro`, проверяет баланс `{}` и синтаксис через `node --check` (при отсутствии Node.js на Windows есть флаг `--no-node`).
- **Бэкапы и атомарный откат**: сохраняет оригиналы в `backup/` рядом с бинарником (`<файл>.<sha1 пути[:12]>`), перезапись через временный файл (`write_atomic`).
- **Проверка сети (`verify`)**: системный DNS + TLS-проверка через `rustls` / `webpki-roots` / `x509-parser` + пробный запрос `POST /v1internal:loadCodeAssist` (ожидается HTTP 401 `UNAUTHENTICATED`).

## Использование

Запуск без аргументов (или двойным кликом по `ag-unblock.exe` на Windows) открывает интерактивное меню в консоли:

```text
=== ag-unblock ===
Чат поддержки: https://t.me/+_jsj3pvTqwc4Yzg6
  1. Статус (файлы и DNS)
  2. Применить патч (apply)
  3. Применить патч без проверки Node.js (apply --no-node)
  4. Откатить патч (revert)
  5. Проверить сеть и сертификаты (verify)
  6. Открыть чат поддержки (Telegram)
  7. Добавить папку/файл вручную
  0. Выход
```

Чат поддержки (Telegram): https://t.me/+_jsj3pvTqwc4Yzg6

Также поддерживается прямой CLI-режим:

```bash
ag-unblock status                    # состояние целей и DNS
ag-unblock apply [--no-node]         # наложить патчи (с сохранением оригиналов в backup/)
ag-unblock revert                    # откатить все файлы из backup/
ag-unblock verify                    # проверка DNS, TLS, IPv4/IPv6, геолокации Google и 401
ag-unblock add-path "/путь/к/папке"  # сохранить кастомную папку/файл в paths.txt
```

К `status`, `apply` и `revert` можно также передавать `--path "<путь>"` разово.

На Windows перед `apply` / `revert` закройте Antigravity / Antigravity IDE / `agy.exe`.

### macOS (Apple Silicon и Intel)

Скачайте архив под вашу архитектуру (`ag-unblock-macos-arm64.tar.gz` для M1–M4 или `ag-unblock-macos-x64.tar.gz` для Intel) из [Releases](../../releases), распакуйте и запустите в Терминале:

```bash
tar -xzf ag-unblock-macos-arm64.tar.gz
xattr -dr com.apple.quarantine ./ag-unblock 2>/dev/null
chmod +x ./ag-unblock
./ag-unblock
```

*(Если для записи в `/Applications/Antigravity.app` или `/Applications/Antigravity IDE.app` не хватает прав, запустите через `sudo ./ag-unblock`.)*

## Сборка

### Linux

```bash
cargo build --release
```

### Windows (x86_64-pc-windows-gnu)

На Windows без установленного MSVC проект компилируется с помощью [w64devkit](https://github.com/skeeto/w64devkit) (нужен для сборки C-части `ring`). Чтобы не перехватывать штатный линкер `rust-mingw`, передавайте `CC` и `AR` напрямую без добавления `w64devkit\bin` в `PATH`:

```powershell
$env:CC = 'C:\w64devkit\bin\gcc.exe'
$env:AR = 'C:\w64devkit\bin\ar.exe'
cargo build --release
```

Готовые бинарники под Linux x64, Windows x64 и macOS (Apple Silicon `arm64` / Intel `x64`) доступны в [Releases](../../releases).

## Контрибьюторы

- **Google Gemini** — кроссплатформенный порт на Rust, сборка под Linux/Windows/macOS и отладка.
