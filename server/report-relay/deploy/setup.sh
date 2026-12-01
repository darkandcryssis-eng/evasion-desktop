#!/usr/bin/env bash
# Evasion report-relay: установка и обновление одной командой (Ubuntu 22.04/24.04).
#
#   curl -fsSL https://raw.githubusercontent.com/darkandcryssis-eng/evasion-desktop/main/server/report-relay/deploy/setup.sh | sudo bash
#
# Что делает:
#   1. ставит git, Go, Caddy (или использует уже работающий nginx);
#   2. собирает report-relay из репозитория и ставит его службой systemd;
#   3. спрашивает токен Telegram-бота и сам узнаёт ваш chat id (напишите боту /start);
#   4. открывает HTTPS на https://<ip-через-дефис>.sslip.io/v1/report с бесплатным сертификатом;
#   5. шлёт пробное сообщение в Telegram.
#
# Уже работающие сайты и службы не трогаются: при занятых портах 80/443 скрипт
# либо добавляет отдельный server-блок в nginx, либо останавливается и объясняет,
# что сделать. Повторный запуск обновляет relay до свежего кода и сохраняет настройки.
#
# Переменные (необязательно): TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID, DOMAIN, BRANCH.
set -euo pipefail

REPO="https://github.com/darkandcryssis-eng/evasion-desktop"
BRANCH="${BRANCH:-main}"
SRC=/opt/evasion-src
BIN_DIR=/opt/evasion-report-relay
ENV_FILE=/etc/evasion-report-relay.env
UNIT=/etc/systemd/system/evasion-report-relay.service
PORT=8087

say()  { printf '\033[1;36m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m!!\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31mxx\033[0m %s\n' "$*" >&2; exit 1; }
ask()  { local v; if [ -r /dev/tty ]; then read -r "$@" v < /dev/tty; else read -r "$@" v; fi; printf '%s' "$v"; }

[ "$(id -u)" -eq 0 ] || die "Запустите от root: ... | sudo bash"
command -v apt-get >/dev/null || die "Нужен Ubuntu/Debian (apt-get)"

say "Пакеты"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq git curl ca-certificates python3 iproute2 >/dev/null

# --- Go ---------------------------------------------------------------------
GO=go
go_ok() { "$1" version 2>/dev/null | grep -Eq 'go1\.(2[2-9]|[3-9][0-9])'; }
if ! go_ok go; then
  apt-get install -y -qq golang-go >/dev/null 2>&1 || true
fi
if ! go_ok go; then
  say "Ставлю Go 1.22 (в системе старый)"
  arch=$(dpkg --print-architecture); [ "$arch" = arm64 ] || arch=amd64
  curl -fsSL "https://go.dev/dl/go1.22.12.linux-$arch.tar.gz" -o /tmp/go.tgz
  rm -rf /usr/local/go-relay && mkdir -p /usr/local/go-relay && tar -xzf /tmp/go.tgz -C /usr/local/go-relay --strip-components=1
  GO=/usr/local/go-relay/bin/go
fi
go_ok "$GO" || die "Не удалось поставить Go 1.22+"

# --- Сборка -------------------------------------------------------------------
say "Код relay ($BRANCH)"
if [ -d "$SRC/.git" ]; then
  git -C "$SRC" fetch -q --depth 1 origin "$BRANCH"
  git -C "$SRC" reset -q --hard FETCH_HEAD
else
  rm -rf "$SRC"
  git clone -q --depth 1 -b "$BRANCH" "$REPO" "$SRC"
fi
say "Сборка"
( cd "$SRC/server/report-relay" && GOTOOLCHAIN=local CGO_ENABLED=0 "$GO" build -trimpath -o /tmp/report-relay . )
install -d -m 755 "$BIN_DIR"
install -m 755 /tmp/report-relay "$BIN_DIR/report-relay"

# --- Telegram -------------------------------------------------------------------
# shellcheck disable=SC1090
[ -f "$ENV_FILE" ] && . "$ENV_FILE"
TOKEN="${TELEGRAM_BOT_TOKEN:-}"
CHAT="${TELEGRAM_CHAT_ID:-}"
if [ -z "$TOKEN" ]; then
  echo
  echo "Вставьте токен Telegram-бота (от @BotFather) и нажмите Enter."
  echo "Ввод не отображается на экране."
  TOKEN=$(ask -s); echo
fi
[[ "$TOKEN" =~ ^[0-9]{5,}:[A-Za-z0-9_-]{30,}$ ]] || die "Это не похоже на токен бота"
me=$(curl -fsS "https://api.telegram.org/bot$TOKEN/getMe" || true)
botname=$(printf '%s' "$me" | python3 -c 'import sys,json
try: print(json.load(sys.stdin)["result"]["username"])
except Exception: pass')
[ -n "$botname" ] || die "Telegram не принял токен (или нет связи с api.telegram.org)"
say "Бот: @$botname"

if [ -z "$CHAT" ]; then
  echo
  echo "Откройте в Telegram https://t.me/$botname и отправьте боту /start."
  echo "Жду сообщение до 3 минут…"
  for _ in $(seq 1 36); do
    CHAT=$(curl -fsS "https://api.telegram.org/bot$TOKEN/getUpdates?timeout=5" | python3 -c 'import sys,json
try:
    ups=json.load(sys.stdin).get("result",[])
    for u in reversed(ups):
        m=u.get("message") or u.get("edited_message") or {}
        c=m.get("chat",{})
        if c.get("type")=="private" and c.get("id"):
            print(c["id"]); break
except Exception: pass')
    [ -n "$CHAT" ] && break
    sleep 1
  done
  [ -n "$CHAT" ] || die "Не дождался /start. Запустите скрипт ещё раз."
fi
say "Чат: $CHAT"

umask 077
if [ ! -f "$ENV_FILE" ]; then
cat > "$ENV_FILE" <<EOF
# Evasion report-relay. Права 600: здесь токен бота.
TELEGRAM_BOT_TOKEN=$TOKEN
TELEGRAM_CHAT_ID=$CHAT
TELEGRAM_BOT_USERNAME=$botname
# Необязательно: ещё и задачи в приватном репозитории GitHub.
# GITHUB_TOKEN=github_pat_xxx
# GITHUB_REPO=owner/evasion-logs
EOF
else
  if [ -z "${TELEGRAM_BOT_TOKEN:-}" ] || ! grep -q '^TELEGRAM_BOT_TOKEN=' "$ENV_FILE"; then
    printf '\nTELEGRAM_BOT_TOKEN=%s\n' "$TOKEN" >> "$ENV_FILE"
  fi
  if [ -z "${TELEGRAM_CHAT_ID:-}" ] || ! grep -q '^TELEGRAM_CHAT_ID=' "$ENV_FILE"; then
    printf '\nTELEGRAM_CHAT_ID=%s\n' "$CHAT" >> "$ENV_FILE"
  fi
  if ! grep -q '^TELEGRAM_BOT_USERNAME=' "$ENV_FILE"; then
    printf '\nTELEGRAM_BOT_USERNAME=%s\n' "$botname" >> "$ENV_FILE"
  fi
fi
chmod 600 "$ENV_FILE"
umask 022

# --- Служба ---------------------------------------------------------------------
say "Служба systemd"
install -m 644 "$SRC/server/report-relay/deploy/evasion-report-relay.service" "$UNIT"
install -m 755 "$SRC/server/report-relay/deploy/update-geoip.sh" "$BIN_DIR/update-geoip.sh"
install -m 644 "$SRC/server/report-relay/deploy"/evasion-report-geoip.{service,timer} /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now evasion-report-geoip.timer
if [ ! -e /var/cache/evasion-report-geoip/current ]; then
  systemctl start evasion-report-geoip.service || warn "GeoIP недоступен; отчёты будут приниматься без города и провайдера."
fi
systemctl enable evasion-report-relay >/dev/null
systemctl restart evasion-report-relay
for _ in $(seq 1 20); do curl -fsS "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1 && break; sleep 0.5; done
curl -fsS "http://127.0.0.1:$PORT/healthz" >/dev/null || { journalctl -u evasion-report-relay -n 30 --no-pager; die "relay не запустился"; }

# --- HTTPS ----------------------------------------------------------------------
IP=$(curl -fsS4 --max-time 5 https://api.ipify.org 2>/dev/null || hostname -I | awk '{print $1}')
DOMAIN="${DOMAIN:-$(printf '%s' "$IP" | tr . -).sslip.io}"
say "Адрес: https://$DOMAIN/v1/report"

holders=$(ss -ltnpH '( sport = :80 or sport = :443 )' 2>/dev/null | grep -o 'users:(("[^"]*' | cut -d'"' -f2 | sort -u | tr '\n' ' ')
if command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then
  ufw allow 80/tcp >/dev/null; ufw allow 443/tcp >/dev/null
fi

caddy_block() {
  cat <<EOF
# --- evasion-report-relay (setup.sh) ---
$DOMAIN {
	log {
		output discard
	}
	request_body {
		max_size 300KB
	}
	@relay path /v1/report /v1/telegram/* /admin /admin/*
	handle @relay {
		reverse_proxy 127.0.0.1:$PORT {
			header_up X-Real-IP {remote_host}
		}
	}
	handle /v1/healthz {
		rewrite * /healthz
		reverse_proxy 127.0.0.1:$PORT
	}
	respond 404
}
# --- /evasion-report-relay ---
EOF
}

if [ -z "$holders" ] || [ "$holders" = "caddy " ]; then
  say "HTTPS через Caddy"
  if ! command -v caddy >/dev/null && ! apt-get install -y -qq caddy >/dev/null 2>&1; then
    # В Ubuntu 22.04 Caddy нет в стандартных репозиториях — официальный репозиторий.
    apt-get install -y -qq debian-keyring debian-archive-keyring apt-transport-https gnupg >/dev/null
    curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
    curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' > /etc/apt/sources.list.d/caddy-stable.list
    apt-get update -qq && apt-get install -y -qq caddy >/dev/null
  fi
  CF=/etc/caddy/Caddyfile
  if [ ! -s "$CF" ] || grep -qE '^:80 *\{' "$CF"; then
    # Пустой или стандартный файл пакета — заменяем (копия рядом).
    [ -f "$CF" ] && cp "$CF" "$CF.bak.$(date +%s)"
    caddy_block > "$CF"
  elif ! grep -q 'evasion-report-relay (setup.sh)' "$CF"; then
    cp "$CF" "$CF.bak.$(date +%s)"
    { echo; caddy_block; } >> "$CF"
  else
    warn "Обновите только блок relay по примеру deploy/Caddyfile.example, если он ещё не проксирует /v1/telegram/* и /admin."
  fi
  caddy validate --config "$CF" --adapter caddyfile >/dev/null
  systemctl enable caddy >/dev/null
  systemctl reload caddy 2>/dev/null || systemctl restart caddy
elif [[ "$holders" == *nginx* ]]; then
  say "Порты 80/443 у nginx — добавляю отдельный server-блок и сертификат"
  apt-get install -y -qq certbot python3-certbot-nginx >/dev/null
  NG=/etc/nginx/sites-available/evasion-report-relay
  cat > "$NG" <<EOF
server {
    listen 80;
    server_name $DOMAIN;
    client_max_body_size 300k;
    access_log off;
    location = /v1/report {
        proxy_pass http://127.0.0.1:$PORT;
        proxy_set_header X-Real-IP \$remote_addr;
    }
    location ~ ^/(v1/telegram/|admin(?:/|\$)) {
        proxy_pass http://127.0.0.1:$PORT;
        proxy_set_header X-Real-IP \$remote_addr;
    }
    location = /v1/healthz {
        proxy_pass http://127.0.0.1:$PORT/healthz;
    }
    location / { return 404; }
}
EOF
  ln -sf "$NG" /etc/nginx/sites-enabled/evasion-report-relay
  nginx -t && systemctl reload nginx
  certbot --nginx -d "$DOMAIN" --non-interactive --agree-tos --register-unsafely-without-email --redirect >/dev/null
else
  warn "Порты 80/443 заняты: $holders"
  warn "Relay работает на 127.0.0.1:$PORT. Проксируйте на него https://$DOMAIN/v1/report вручную"
  warn "(пример: $SRC/server/report-relay/deploy/nginx-location.conf) и запустите скрипт ещё раз."
fi

# --- Проверка -------------------------------------------------------------------
ok=""
for _ in $(seq 1 30); do
  if curl -fsS --max-time 5 "https://$DOMAIN/v1/healthz" >/dev/null 2>&1; then ok=1; break; fi
  sleep 2
done
set -a; . "$ENV_FILE"; set +a
"$BIN_DIR/report-relay" test >/dev/null 2>&1 && say "Пробное сообщение отправлено в Telegram" || warn "Пробное сообщение не ушло: journalctl -u evasion-report-relay"

echo
if [ -n "$ok" ]; then
  say "Готово. Адрес для приложения: https://$DOMAIN/v1/report"
else
  warn "HTTPS пока не отвечает снаружи (сертификат может выпускаться ещё минуту)."
  warn "Проверьте: curl https://$DOMAIN/v1/healthz"
fi
