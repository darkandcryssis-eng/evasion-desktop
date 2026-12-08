import { Network, RefreshCw } from "lucide-react";
import { useEffect, useState } from "react";
import { api, type SpeedSample, type TelegramDisconnect, type TelegramRoute } from "../api";
import { speedChart } from "../speedChart";
import { Badge, Disclosure, Glass, traffic } from "../ui";
import { startVisibleLoop } from "../windowActivity";
import { StatusBadge } from "./StatusBadge";

const routeLabels: Record<string, string> = { untested: "Не проверен", checking: "Проверка", verified: "Telegram ответил", opened: "Канал открыт", cooldown: "Пауза после сбоя", failed: "Нет ответа" };
const causeLabels: Record<string, string> = { reset: "Сброс TCP", timeout: "Таймаут", eof: "Закрыт каналом", ws_close: "Закрыт WS", tls: "Ошибка TLS", dns: "Ошибка DNS", mtproto: "Сбой MTProto", cancelled: "Отменено", error: "Ошибка" };

export function SpeedGraph({ samples = [], running }: { samples?: SpeedSample[]; running: boolean }) {
  const chart = speedChart(samples ?? []);
  return <Glass className="card speed" aria-label="Скорость Telegram">
    <header className="speed__heading"><strong>Скорость Telegram</strong><span>Последние 2 минуты</span></header>
    <div className="speed__lanes">
      {(["down", "up"] as const).map((direction) => {
        const lane = chart[direction];
        const label = direction === "down" ? "Получение" : "Отправка";
        const [amount, unit] = traffic(running ? chart.current?.[direction] || 0 : 0).split(" ");
        const points = lane.points;
        const last = points.split(" ").pop()?.split(",");
        return <div className={`speed__lane speed__lane--${direction}`} key={direction}>
          <div className="speed__reading"><span className="speed__label"><i aria-hidden="true" />{label}</span><strong>{amount}<small> {unit}/с</small></strong></div>
          <div className="speed__plot">
            <span className="speed__scale">до {traffic(lane.scale)}/с</span>
            <svg viewBox="0 0 600 112" preserveAspectRatio="none" role="img" aria-label={`${label} данных Telegram за последние 2 минуты; шкала до ${traffic(lane.scale)}/с`}>
              {[8, 56, 104].map((y) => <line key={y} x1="0" x2="600" y1={y} y2={y} className="speed__grid" />)}
              {chart.count > 1 && <>
                {direction === "down" && <polygon points={`${points.split(",")[0]},104 ${points} 600,104`} className="speed__area" />}
                <polyline points={points} className={`speed__line speed__line--${direction}`} />
                {last && <circle cx={last[0]} cy={last[1]} r="3" className="speed__tip" />}
              </>}
            </svg>
            {chart.count < 2 && <span className="speed__empty">{running ? "Измеряем…" : "Включите Telegram"}</span>}
          </div>
        </div>;
      })}
    </div>
    <div className="speed__axis" aria-hidden="true"><span>−2 мин</span><span>−1 мин</span><span>Сейчас</span></div>
    <p className="speed__note">Только трафик Telegram, не всего интернета</p>
  </Glass>;
}

export function RoutePanel() {
  const [routes, setRoutes] = useState<TelegramRoute[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => {
    let disposed = false;
    const loop = startVisibleLoop(async () => { try { const value = await api.getTelegramRoutes(); if (!disposed) setRoutes(value || []); } catch { if (!disposed) setError("Не удалось получить состояние маршрутов"); } }, 2000);
    return () => { disposed = true; loop.stop(); };
  }, []);
  const check = async () => { setBusy(true); setError(""); try { setRoutes(await api.checkTelegramRoutes()); } catch (e) { setError(String(e)); } finally { setBusy(false); } };
  return <section className="insight-panel route-panel" aria-label="Состояние резервных маршрутов">
    <div className="insight-heading"><div><Network size={16} /><strong>Маршруты Telegram</strong></div><button className="quiet-button" type="button" disabled={busy} onClick={() => void check()}><RefreshCw size={13} className={busy ? "spin-icon" : ""} />{busy ? "Проверяем…" : "Проверить резерв"}</button></div>
    <p className="local-note">Проверка DC2 без входа в аккаунт. Открытый WSS ещё не подтверждает ответ Telegram.</p>
    {routes.length === 0 && <p className="route-empty">Запустите проверку — здесь появится состояние прямых и резервных каналов.</p>}
    <div className="route-list">{routes.map((r) => <div className="route-row" key={r.id}><div><strong>{r.host}</strong><span>{r.kind}{typeof r.stability === "number" ? ` · стабильность ${r.stability}%` : ""}{r.drops ? ` · обрывов ${r.drops}` : ""}{r.checkedAt ? ` · ${new Date(r.checkedAt).toLocaleTimeString("ru", { hour: "2-digit", minute: "2-digit" })}` : ""}</span>{r.reason && (r.status === "failed" || r.status === "cooldown") && <span className="route-reason">{r.reason}</span>}</div><span className="route-latency">{r.latencyMs > 0 ? `${r.latencyMs} мс` : "—"}</span><StatusBadge tone={r.status === "verified" ? "success" : r.status === "failed" || r.status === "cooldown" ? "warning" : "neutral"}>{routeLabels[r.status] || "Не проверен"}</StatusBadge></div>)}</div>
    {error && <p className="local-note" role="alert">{error}</p>}
  </section>;
}

export function DisconnectJournalPanel({ disconnects = [], switches = 0 }: { disconnects?: TelegramDisconnect[]; switches?: number }) {
  const recent = disconnects.slice(-12).reverse();
  return <Disclosure icon="pulse" title="Журнал обрывов" note={`Переключений без обрыва: ${switches}`} defaultOpen>
    {recent.length === 0 ? <p className="empty">Обрывов не было</p> :
      <div className="routes">{recent.map((d, i) => <div className="route" key={`${d.at}-${i}`}>
        <div><strong>{causeLabels[d.cause] || d.cause} · {d.routeLabel || d.route}</strong>
          <small>{d.transport.toUpperCase()} · DC{d.dc}{d.media ? " media" : ""} · {d.durationMs > 0 ? `${Math.round(d.durationMs / 1000)} с` : "старт"}{d.at ? ` · ${new Date(d.at).toLocaleTimeString("ru", { hour: "2-digit", minute: "2-digit", second: "2-digit" })}` : ""}</small>
          {d.replacementRoute && <small>Переключён на {d.replacementRoute}</small>}
        </div>
        <Badge tone={d.recovered ? "success" : "warning"}>{d.recovered ? "Переключён" : "Обрыв"}</Badge>
      </div>)}</div>}
  </Disclosure>;
}
