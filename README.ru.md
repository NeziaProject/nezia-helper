# Nezia Helper

[English](README.md) · **Русский**

[![Релиз](https://img.shields.io/github/v/release/NeziaProject/nezia-helper?style=flat-square&color=d99b00&label=release)](https://github.com/NeziaProject/nezia-helper/releases)
[![Статус CI](https://img.shields.io/github/actions/workflow/status/NeziaProject/nezia-helper/ci.yml?style=flat-square&color=10b981&label=ci)](https://github.com/NeziaProject/nezia-helper/actions/workflows/ci.yml)
[![Лицензия: AGPL-3.0-only](https://img.shields.io/badge/license-AGPL--3.0--only-c2410c?style=flat-square)](LICENSE)

Портативный десктопный помощник для **[Nezia](https://github.com/NeziaProject/nezia)** (`AmneziaWG 3.1+ Mode A` и `Xray Reality`), который ничего не сохраняет на диск.

Без установки, без прав администратора (без UAC), без VPN-драйверов и без телеметрии. Скачиваете один файл, подключаетесь к VDS по SSH с проверкой отпечатка хоста и закрываете окно, когда закончили.

## Что умеет

1. **Безопасно проверяет VDS (read-only TOFU Probe):** снимает SHA-256 отпечаток SSH-ключа хоста, определяет ОС, ядро, доступность `linux-headers`, объём RAM, раздельно Docker- и хостовые VPN (`AmneziaVPN` / `AWG` / `Xray`), риски устаревшего AWG `< 3.1` и уже установленную Nezia.
2. **Полная матрица установки после проверки сервера:**
   - **Полный сервер (Панель + VPN) или Только агент:** выбор роли сервера с понятными пояснениями (`Обычный VPN`, `Зарубежный выход Exit`, `Входной сервер Entry`, `L4-мост Relay`) либо подключение узла в режиме `Agent-Only` к существующей панели.
   - **Чистый VDS:** мгновенный **Userspace (`amneziawg-go` 3.1+)** за ~30с без заголовков ядра и без перезагрузки или **Native Kernel DKMS** (с явным подтверждением обновления ядра и перезагрузки, если заголовки недоступны), со случайным UDP-портом (`30000–60000` + `🎲`), RFC CPS `I1` (`QUIC v1`, `DTLS`, `DNS`, `STUN`) и защитой D-47.
   - **Уже стоит AmneziaVPN / AWG:** чётко отличает Docker (`Nezia Lite`) от хостового AWG (`Host Safe-Merge`) и бережно сохраняет всех текущих клиентов.
3. **Обновляет и подключает к уже установленной Nezia:**
   - **Открыть панель (SSH-туннель):** поднимает временный зашифрованный локальный туннель (`127.0.0.1`) напрямую к админ-панели Nezia — удобно для серверов в режиме Zero-Exposure без открытого наружу веб-порта.
   - **Обновить Nezia:** запускает проверенное по SHA-256 OTA-обновление (`nezia update`) с потоковым выводом прогресса.
4. **Очищает память при выходе:** пароли и приватные SSH-ключи живут только в RAM, затираются сразу после SSH-рукопожатия и полностью исчезают по кнопке **Завершить и очистить RAM** (или при закрытии вкладки браузера).

## Быстрый старт

1. Скачайте бинарник под вашу ОС из [GitHub Releases](https://github.com/NeziaProject/nezia-helper/releases):
   - **Windows:** `nezia-helper_<ver>_windows_amd64.exe` (переносное GUI-приложение, без окна консоли и без ZIP)
   - **macOS:** `nezia-helper_<ver>_darwin_arm64.tar.gz` (Apple Silicon) или `darwin_amd64.tar.gz`
   - **Linux:** `nezia-helper_<ver>_linux_amd64.tar.gz` или `linux_arm64.tar.gz`
2. Запустите `nezia-helper` — браузер по умолчанию откроет интерфейс на **RU / EN** по адресу `127.0.0.1`.
3. Введите IP вашего VDS и SSH-доступ → нажмите **Проверить сервер** → выберите **Установить Nezia**, **Открыть панель (SSH-туннель)** или **Обновить Nezia**.

> **Про Windows SmartScreen и macOS Gatekeeper:** Nezia Helper — независимый open-source инструмент без платного EV-сертификата подписи кода, поэтому при первом запуске Windows SmartScreen может показать предупреждение о неизвестном издателе (*Подробнее → Выполнить в любом случае*). Каждый релиз поставляется с `checksums.txt`, бесключевой подписью Sigstore Cosign (`.bundle`), Syft SPDX SBOM и аттестациями GitHub SLSA (`gh attestation verify`).

## Сборка из исходников

```bash
go test -race ./...
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/nezia-helper ./cmd/nezia-helper
./bin/nezia-helper
```

## Лицензия

Распространяется под лицензией [GNU AGPL-3.0-only](LICENSE).
