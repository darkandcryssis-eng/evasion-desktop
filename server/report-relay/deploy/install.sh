#!/usr/bin/env bash
# Установка/обновление report-relay на сервере (Ubuntu, systemd).
# Запуск на сервере из каталога с файлами: sudo bash install.sh
set -euo pipefail
cd "$(dirname "$0")"

if ! id evasion-report-geoip >/dev/null 2>&1; then
  useradd --system --user-group --no-create-home --shell /usr/sbin/nologin evasion-report-geoip
fi
install -d -m 755 /opt/evasion-report-relay
install -m 755 report-relay /opt/evasion-report-relay/report-relay
install -m 644 evasion-report-relay.service /etc/systemd/system/evasion-report-relay.service
install -m 755 update-geoip.sh /opt/evasion-report-relay/update-geoip.sh
install -m 644 evasion-report-geoip.{service,timer} /etc/systemd/system/

if [ ! -f /etc/evasion-report-relay.env ]; then
  install -m 600 evasion-report-relay.env.example /etc/evasion-report-relay.env
  echo "Заполните /etc/evasion-report-relay.env (TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID, TELEGRAM_OWNER_ID) и запустите install.sh ещё раз."
  exit 0
fi
chmod 600 /etc/evasion-report-relay.env

systemctl daemon-reload
systemctl enable --now evasion-report-geoip.timer
if [ ! -e /var/cache/evasion-report-geoip/current ]; then
  systemctl start evasion-report-geoip.service || echo "GeoIP недоступен; отчёты будут приниматься без города и провайдера." >&2
fi
systemctl enable evasion-report-relay >/dev/null
systemctl restart evasion-report-relay
sleep 1
systemctl --no-pager --lines=5 status evasion-report-relay
curl -fsS http://127.0.0.1:8087/healthz
