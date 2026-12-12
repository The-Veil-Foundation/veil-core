# veil-core (based on ryNet core)

> **Upstream attribution / Авторство:**
> Extracted from the `core/` directory of **[yzewe/ryNet](https://github.com/yzewe/ryNet)** by **[@yzewe](https://github.com/yzewe)**
> (commit [`24514fc`](https://github.com/yzewe/ryNet/commit/24514fc27939664423e53bb68d5e2fc9a8704eea), 2026-12-10).
> Licensed under **GNU General Public License v3.0 or later (`GPL-3.0-or-later`)** — see [LICENSE](LICENSE).

---

# ryNet core

Rust-ядро VPN-клиента ryNet. Формат подписок и поведение протоколов — как у xray-core 26.7.28;
один поток tokio, в простое ни одного пробуждения.

| crate | что делает |
|---|---|
| `rv-config` | xray JSON (массив профилей или один конфиг) и ссылки `vless://`, `vmess://` (v2rayN base64 JSON и URL), `trojan://`, `hysteria2://`, `hy2://`, `ss://`, base64-тела; `finalmask`, `hysteriaSettings`, транспорты |
| `rv-tls` | свой TLS 1.3-клиент: ClientHello байт в байт как uTLS (Chrome 133, Firefox 148, Safari 26.3, iOS 14, Edge 85, QQ 11.1), REALITY, Vision direct |
| `rv-net` | диалер: happy eyeballs как в xray, sockopt, `protect()` для Android, fragment tlshello |
| `rv-vless` | VLESS, XTLS Vision, XUDP |
| `rv-xhttp` | XHTTP (stream-one / stream-up / packet-up, xmux, extras 26.x), маскировка заголовков под Chrome |
| `rv-rules` | роутинг xray и свои правила в синтаксисе mihomo |
| `rv-tun` | TUN: свой TCP-стек в userspace без таймеров в простое ([docs/TCP_STACK.md](../docs/TCP_STACK.md)), запасной «system stack» (TCP терминирует ядро через NAT); UDP и DNS — в userspace |
| `rv-core` | outbound'ы (VLESS, VMess AEAD, Trojan, Hysteria2, Shadowsocks), транспорты (raw, XHTTP, gRPC, WebSocket, HTTPUpgrade), движок, пинг |
| `rv-stats` | счётчики (трафик, соединения, DNS) в общей памяти: ядро прибавляет, приложение читает через mmap |
| `rv-android` | JNI для приложения; журнал диагностики (`core.log`: соединения, DNS, пулы, замеры процесса раз в минуту) |
| `rv-cli` | стенд: `socks`, `udp`, `ping`, `describe` |

```bash
cargo build --release -p rv-cli
./target/release/rv-cli describe sub.json                 # что в подписке и что запустится
./target/release/rv-cli ping sub.json proxy               # задержка через каждый сервер
./target/release/rv-cli socks sub.json "Финляндия" --listen 127.0.0.1:10808
curl -x socks5h://127.0.0.1:10808 https://ifconfig.me/ip
```

## Протоколы

| | TCP | UDP |
|---|---|---|
| VLESS + REALITY/TLS + Vision (raw TCP) | да | XUDP |
| VLESS + XHTTP / gRPC (gun, multi) / WebSocket / HTTPUpgrade | да | XUDP |
| Trojan + TLS | да | да |
| Hysteria2 (QUIC, HTTP/3-авторизация, salamander, BBR/Brutal) | да | датаграммы с фрагментацией |
| VMess AEAD + TCP / TLS / gRPC / WebSocket / HTTPUpgrade / XHTTP | да | XUDP |
| Shadowsocks (AEAD и 2022) | да | да |
| SOCKS5 | да, без авторизации или user/password | UDP ASSOCIATE |
| SOCKS4 / SOCKS4a | да, IPv4 / удалённое разрешение домена в 4a | нет |
| HTTP / HTTPS proxy | CONNECT по HTTP/1.1, HTTPS через rv-tls | нет |
| mKCP, TUIC, WireGuard | нет — профиль показывается «не поддерживается» |

Заглушки провайдеров (адрес 0.0.0.0/127.0.0.1, порт ≤ 1, нулевой UUID, `unsupported.com`)
распознаются как разделители списка или сообщения («подписка истекла»).

## Как проверено (24.09)

- Интероп-стенд `interop/local` против настоящего xray 26.7.28: 5 МБ по HTTP через каждый профиль
  (REALITY+Vision со всеми отпечатками, gRPC REALITY и TLS multi, WS, WS+TLS, HTTPUpgrade+TLS,
  XHTTP REALITY, Trojan, Hysteria2 с salamander и без), UDP-эхо через VLESS/XUDP, Trojan, Hysteria2.
- ClientHello сверены с дампами настоящего uTLS (`rv-tls/tests/fixtures`), в том числе ALPN
  `http/1.1` для WebSocket и HTTPUpgrade.
- Живые подписки: все профили основной подписки (REALITY, XHTTP, gRPC, Hysteria2) запускаются.
- `cargo test --workspace`.

## Проверка VMess (05.10)

VMess использует AEAD-заголовки. Импорт: v2rayN base64 JSON, URL,
Xray JSON (nested/flat settings) и sing-box. Экспорт и QR — v2rayN base64 JSON.
`auto`, `aes-128-gcm`, `chacha20-poly1305` проверены на Xray 26.7.28:
30 сочетаний TCP (5 МБ в обе стороны, ответ сервера первым) и 30 XUDP-сессий
со сменой адресата, пакетом максимального размера и продолжением после отброшенного пакета.
XUDP ограничивает пакет 7526 байт, как Xray. `alterId` игнорируется, как в клиенте Xray: всегда AEAD.
`none`/`zero` реализованы для старых AEAD-серверов; Xray 26.7.28 эти режимы не принимает,
поэтому на нём проверены только AES-GCM и ChaCha20-Poly1305.

```bash
VMESS_XRAY=../interop/bin/xray cargo test -p rv-core --test vmess_interop -- --ignored --nocapture
```

Тест поднимает отдельный Xray на временных loopback-портах и останавливает его при завершении.
KDF сверяется с независимыми векторами Xray, включая двоичные AuthID/nonce.
Тесты потока проверяют аутентификацию, неполные чтения/записи, EOF и повреждённые заголовки.

## Батарея
- TCP приложений терминирует свой стек (`rv-tun::tcp`): один проход через стек ядра вместо
  двух, один ACK на пачку пакетов, отложенный ACK без таймера, ноль таймеров в простое.
  На Android 15 CPU на трафик меньше на 26–68% по сравнению с system stack. Замеры и стенд —
  [docs/TCP_STACK.md](../docs/TCP_STACK.md); вернуть system stack — опция `"tcpStack": "system"`.
- Пустое HTTP/2-соединение (XHTTP, gRPC) и QUIC-соединение Hysteria закрываются по простою.
  PING по таймеру — только у соединения, в котором есть открытый поток: XHTTP h2 шлёт PING раз в
  `hKeepAlivePeriod` (по умолчанию 45 с, как xray), если столько же ничего не читал; у пустого
  соединения таймера нет. XHTTP h3 держит QUIC keepalive (по умолчанию 10 с, как xray), пока
  соединение живо, поэтому пустое h3-соединение закрывается через три периода keepalive (30 с),
  а не через 300 с. `heartbeatPeriod` WebSocket и QUIC keepalive Hysteria — только если заданы явно.
  Границы пробуждений и модель — [docs/verification-report.md](../docs/verification-report.md).
- Hysteria port hopping — ленивый: новый сокет/порт перед отправкой по истёкшему интервалу,
  без hopping-таймера в простое; прежний сокет принимает поздние ответы ещё один интервал.
- «Автовыбор» (балансировщики xray) — замер при подключении и смене сети, без обсерватории
  раз в N секунд. При трафике через fallback основные кандидаты перепроверяются ограниченными
  пачками с интервалом и отбоем; в простое проб и таймеров нет. См. [ROUTING_VIEW.md](ROUTING_VIEW.md).
- TCP_NODELAY как в Go: без него мелкие пакеты ждут ACK (UDP через VLESS — 50 мс вместо 3 мс).

## Диагностика
Включается в приложении (Настройки → Диагностика). Ядро пишет `core.log`: каждое соединение
(маршрут, время установки, длительность, байты, ошибка), DNS (имя, путь, задержка), жизнь пулов
(новые соединения, закрытие по простою, сброс при смене сети) и раз в минуту — CPU, память,
пробуждения потока ядра. Процесс `:core` рядом пишет `device.log`: ток и заряд батареи, экран,
Doze, сеть, HealthStats приложения; с root к архиву добавляется `dumpsys batterystats`.

## Ещё нет
mKCP; per-app маршрутизация кроме «мимо VPN».

## Базовые прокси

Импорт: `socks://`, `socks5://`, `socks5h://` (порт по умолчанию 1080),
`socks4://`, `socks4a://`; `http://` / `http-proxy://` (80),
`https://` / `https-proxy://` (443). Логин и пароль — percent-encoded userinfo;
для SOCKS также принимается base64(user:password). Поддерживаются Xray `socks`/`http`
JSON (`servers/users` и плоские `address/port/user/pass`) и sing-box `socks`/`http`.
Экспорт HTTP использует явные `http-proxy://` / `https-proxy://`, чтобы клиент
не принял их за URL подписки. TLS-параметры экспортируются вместе с профилем.

SOCKS5 повторяет handshake Xray (один предложенный метод), RFC 1928/1929 UDP ASSOCIATE,
закрепляет UDP-сокет за relay, держит контрольный TCP и закрывает сессию вместе с ним.
UDP имеет IPv4/IPv6 адреса назначения, SOCKS-фрагменты и слишком большие пакеты отбрасываются.
Сокеты используют `protect()` и политику family; UDP через цепочку не включается,
чтобы не отправить трафик напрямую мимо входного прокси. SOCKS4/HTTP никогда не обещают UDP.
SOCKS4 разрешает домены локально в IPv4, SOCKS4a передаёт домен серверу; IPv6 не поддерживает.

HTTP CONNECT использует общий Xray-compatible browser header builder, Basic auth,
нативный TLS-диалер и HTTP/1.1 ALPN. HTTP/2 CONNECT и произвольные proxy headers не реализованы:
такая конфигурация явно отклоняется. Ответ ограничен 16 KiB; буфер не теряет server-first
данные после заголовка. Handshake имеет общий предел 10 секунд. Таймеров/задач на
созданном, но не используемом outbound нет; UDP использует обычный idle timeout ядра.
Новых crate, TLS-библиотек и assets нет.

Проверка настоящим Xray на loopback:
`PROXY_XRAY=../interop/bin/xray cargo test -p rv-core --test basic_proxy_interop -- --ignored --nocapture`.
Нужен `openssl` для временного локального TLS-сертификата; тест не обращается к внешним серверам.
