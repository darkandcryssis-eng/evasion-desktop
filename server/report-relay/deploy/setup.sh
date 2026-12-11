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
# TELEGRAM_CHAT_ID и TELEGRAM_OWNER_ID задаются явно (или в существующем env).
# Необязательно: TELEGRAM_BOT_TOKEN, DOMAIN, BRANCH.
set -euo pipefail

REPO="https://github.com/darkandcryssis-eng/evasion-desktop"
BRANCH="${BRANCH:-main}"
SRC=/opt/evasion-src
BIN_DIR=/opt/evasion-report-relay
ENV_FILE=/etc/evasion-report-relay.env
UNIT=/etc/systemd/system/evasion-report-relay.service
PORT=8087
GO_VERSION=1.27.5

say()  { printf '\033[1;36m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m!!\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31mxx\033[0m %s\n' "$*" >&2; exit 1; }
ask()  { local v; if [ -r /dev/tty ]; then read -r "$@" v < /dev/tty; else read -r "$@" v; fi; printf '%s' "$v"; }

[ "$(id -u)" -eq 0 ] || die "Запустите от root: ... | sudo bash"
command -v apt-get >/dev/null || die "Нужен Ubuntu/Debian (apt-get)"

env_value() {
  [ -f "$ENV_FILE" ] || return 0
  awk -v key="$1" '
    $0 ~ "^[[:space:]]*" key "[[:space:]]*=" {
      value=$0
      sub(/^[^=]*=[[:space:]]*/, "", value)
      sub(/[[:space:]]*$/, "", value)
      if (value ~ /^".*"$/ || value ~ /^\047.*\047$/) value=substr(value, 2, length(value)-2)
    }
    END {print value}
  ' "$ENV_FILE"
}

CHAT="${TELEGRAM_CHAT_ID:-$(env_value TELEGRAM_CHAT_ID)}"
OWNER="${TELEGRAM_OWNER_ID:-$(env_value TELEGRAM_OWNER_ID)}"
[[ "$CHAT" =~ ^-?[1-9][0-9]{0,15}$ ]] || die "Явно задайте TELEGRAM_CHAT_ID (числовой ID чата получателя)."
[[ "$OWNER" =~ ^[1-9][0-9]{0,15}$ ]] || die "Явно задайте TELEGRAM_OWNER_ID (положительный числовой ID владельца)."

work=$(mktemp -d)
env_stage=""
trap 'rm -rf -- "$work"; if [ -n "$env_stage" ]; then rm -f -- "$env_stage"; fi' EXIT

say "Пакеты"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq git curl ca-certificates python3 iproute2 >/dev/null

# --- Go ---------------------------------------------------------------------
GO=go
go_ok() {
  local installed
  installed=$(GOTOOLCHAIN=local "$1" version 2>/dev/null | awk '{print $3}') || return 1
  [[ "$installed" =~ ^go[0-9]+\.[0-9]+\.[0-9]+$ ]] || return 1
  [ "$(printf '%s\n' "go$GO_VERSION" "$installed" | sort -V | head -n1)" = "go$GO_VERSION" ]
}
if ! go_ok go; then
  apt-get install -y -qq golang-go >/dev/null 2>&1 || true
fi
if ! go_ok go; then
  say "Использую проверенный Go $GO_VERSION для сборки"
  arch=$(dpkg --print-architecture)
  case "$arch" in
    amd64) checksum=7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840 ;;
    arm64) checksum=3392582988a273a87ab5043ee1b2c9c17a2c3c00580bf9326c47a2e0aaaeac92 ;;
    *) die "Для $arch установите Go $GO_VERSION или новее." ;;
  esac
  curl -q -fsSL --max-time 300 "https://go.dev/dl/go$GO_VERSION.linux-$arch.tar.gz" -o "$work/go.tgz"
  printf '%s  %s\n' "$checksum" "$work/go.tgz" | sha256sum --check --status || die "Контрольная сумма Go не совпадает"
  tar -xzf "$work/go.tgz" -C "$work"
  GO="$work/go/bin/go"
fi
go_ok "$GO" || die "Не удалось подготовить Go $GO_VERSION или новее"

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
( cd "$SRC/server/report-relay" && GOTOOLCHAIN=local CGO_ENABLED=0 "$GO" build -trimpath -o "$work/report-relay" . )

# --- Telegram -------------------------------------------------------------------
TOKEN="${TELEGRAM_BOT_TOKEN:-$(env_value TELEGRAM_BOT_TOKEN)}"
if [ -z "$TOKEN" ]; then
  echo
  echo "Вставьте токен Telegram-бота (от @BotFather) и нажмите Enter."
  echo "Ввод не отображается на экране."
  TOKEN=$(ask -s); echo
fi
[[ "$TOKEN" =~ ^[0-9]{5,}:[A-Za-z0-9_-]{30,}$ ]] || die "Это не похоже на токен бота"
me=$(printf 'url = "https://api.telegram.org/bot%s/getMe"\n' "$TOKEN" |
  curl -q -fsS --max-time 15 --config - 2>/dev/null || true)
botname=$(printf '%s' "$me" | python3 -c 'import sys,json
try: print(json.load(sys.stdin)["result"]["username"])
except Exception: pass')
[ -n "$botname" ] || die "Telegram не принял токен (или нет связи с api.telegram.org)"
say "Бот: @$botname"

[[ "$botname" =~ ^[A-Za-z0-9_]{5,32}$ ]] || die "Telegram вернул некорректное имя бота"
env_stage=$(mktemp /etc/.evasion-report-relay.env.XXXXXXXX)
if [ -f "$ENV_FILE" ]; then
  awk '!/^[[:space:]]*TELEGRAM_(BOT_TOKEN|CHAT_ID|OWNER_ID|BOT_USERNAME)[[:space:]]*=/' "$ENV_FILE" > "$env_stage"
fi
printf 'TELEGRAM_BOT_TOKEN=%s\nTELEGRAM_CHAT_ID=%s\nTELEGRAM_OWNER_ID=%s\nTELEGRAM_BOT_USERNAME=%s\n' \
  "$TOKEN" "$CHAT" "$OWNER" "$botname" >> "$env_stage"
mv -Tf -- "$env_stage" "$ENV_FILE"
env_stage=""

# --- Служба ---------------------------------------------------------------------
say "Служба systemd"
if ! id evasion-report-geoip >/dev/null 2>&1; then
  useradd --system --user-group --no-create-home --shell /usr/sbin/nologin evasion-report-geoip
fi
install -d -m 755 "$BIN_DIR"
install -m 755 "$work/report-relay" "$BIN_DIR/report-relay"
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
	@relay path /v1/report /v1/heartbeat /v1/telegram/* /admin /admin/*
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
    warn "Обновите только блок relay по примеру deploy/Caddyfile.example, если он ещё не проксирует /v1/heartbeat, /v1/telegram/* и /admin."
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
    location ~ ^/(v1/heartbeat\$|v1/telegram/|admin(?:/|\$)) {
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
TELEGRAM_BOT_TOKEN="$TOKEN" TELEGRAM_CHAT_ID="$CHAT" "$BIN_DIR/report-relay" test >/dev/null 2>&1 &&
  say "Пробное сообщение отправлено в Telegram" || warn "Пробное сообщение не ушло: journalctl -u evasion-report-relay"

echo
if [ -n "$ok" ]; then
  say "Готово. Адрес для приложения: https://$DOMAIN/v1/report"
else
  warn "HTTPS пока не отвечает снаружи (сертификат может выпускаться ещё минуту)."
  warn "Проверьте: curl https://$DOMAIN/v1/healthz"
fi
