// Остальные разделы: сервисы, игры, Telegram, диагностика, настройки.
import { UpdateTile } from "../Update";
import { useEffect, useId, useMemo, useState, type ReactNode } from "react";
import { ClipboardSetText } from "../../wailsjs/runtime/runtime";
import {
  api, type AppState, type CustomIPs, type DiagnosticItem, type DiagnosticTone, type DoctorCheck, type ErrorReportsState, type GameFilterSettings, type GameFilterView,
  type NetworkTuningView, type ReportTelegramState, type ServiceDiagnostic, type SpeedSample, type TargetGroup, type TelegramRoute, type TelegramState,
} from "../api";
import { loadOptions } from "../preferences";
import { gameConnectionNote, gameStatus } from "../gameStatus";
import { speedChart } from "../speedChart";
import { telegramBadge } from "../telegramBadge";
import { connectionLogs } from "../logFlow";
import { DisconnectJournalPanel } from "../components/TelegramInsights";
import { usePoll } from "../hooks";
import { Badge, BrandLogo, Button, Collapse, Disclosure, Feed, Glass, Icon, Note, PageHead, Row, Segmented, Ticker, Toggle, fileName, traffic, type Tone } from "../ui";
import type { Page, Theme } from "../types";

// Автозапуск есть только в Windows-версии.
const isMac = navigator.userAgent.includes("Mac");

/* ═════════════ Сервисы ═════════════ */
const RU_ZONES = [".ru", ".рф", ".su", ".москва", "yandex", "vk", "mail.ru", "sber", "gosuslugi", "tbank", "ozon", "wildberries", "avito", "rutube", "kinopoisk"];

const plural = (n: number, one: string, few: string, many: string) => {
  const d = n % 10, h = n % 100;
  return `${n} ${d === 1 && h !== 11 ? one : d >= 2 && d <= 4 && (h < 12 || h > 14) ? few : many}`;
};

// Группы конфига собираются в сервисы: у Discord их пять, у остальных по одной.
type ServiceKey = "discord" | "youtube" | "instagram" | "telegram" | "other";
type Service = { id: string; kind: ServiceKey; name: string; note: string; groups: TargetGroup[] };
const discordParts: Record<string, string> = { discord_web: "Сайт и приложение", discord_gateway: "Шлюз", discord_voice: "Голос", discord_cdn: "Файлы", discord_updates: "Обновления" };
const serviceKinds: { kind: ServiceKey; test: RegExp; name: string; note: string }[] = [
  { kind: "discord", test: /^discord/, name: "Discord", note: "" },
  { kind: "youtube", test: /^(video|youtube)/, name: "YouTube", note: "Видео, превью, комментарии" },
  { kind: "instagram", test: /^instagram/, name: "Instagram", note: "Лента, сторис, Reels" },
  { kind: "telegram", test: /^telegram/, name: "Telegram", note: "Сообщения и медиа" },
];
function groupServices(groups: TargetGroup[]): Service[] {
  const out: Service[] = [];
  for (const g of groups) {
    const known = serviceKinds.find((k) => k.test.test(g.name));
    const id = known?.kind ?? g.name;
    let svc = out.find((x) => x.id === id);
    if (!svc) {
      svc = { id, kind: known?.kind ?? "other", name: known?.name ?? g.name, note: known?.note ?? g.domains.slice(0, 2).join(" · "), groups: [] };
      out.push(svc);
    }
    svc.groups.push(g);
  }
  // Части Discord — в порядке, в котором ими пользуются, а не по алфавиту.
  const part = (g: TargetGroup) => { const i = Object.keys(discordParts).indexOf(g.name); return i < 0 ? 99 : i; };
  for (const x of out) if (x.kind === "discord") x.groups.sort((a, b) => part(a) - part(b));
  const order = (x: Service) => (x.kind === "discord" ? 0 : x.kind === "other" ? 9 : serviceKinds.findIndex((k) => k.kind === x.kind));
  return out.sort((a, b) => order(a) - order(b));
}

// Знаки сервисов — в их собственных цветах на мягкой подложке того же оттенка.
function ServiceMark({ kind, big = false }: { kind: ServiceKey; big?: boolean }) {
  const size = big ? 26 : 22;
  return (
    <span className={`svc-mark svc-mark--${kind}${big ? " svc-mark--big" : ""}`}>
      {kind !== "other" ? <BrandLogo name={kind} size={size} />
        : <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" aria-hidden="true"><circle cx="12" cy="12" r="8.5" /><path d="M3.5 12h17M12 3.5c2.4 2.3 3.6 5.1 3.6 8.5s-1.2 6.2-3.6 8.5c-2.4-2.3-3.6-5.1-3.6-8.5S9.6 5.8 12 3.5z" /></svg>}
    </span>
  );
}

// Части Discord — у каждой свой знак, в одном стиле: тонкая линия, скруглённые концы.
const partGlyphs: Record<string, ReactNode> = {
  discord_web: <><rect x="3.5" y="5" width="17" height="14" rx="3.5" /><path d="M3.5 9.5h17" /><path d="M7 7.25h.01M9.5 7.25h.01" /></>,
  discord_gateway: <><path d="M5 12.5a7 7 0 0 1 14 0" /><path d="M8.2 12.5a3.8 3.8 0 0 1 7.6 0" /><circle cx="12" cy="15.5" r="1.6" /></>,
  discord_voice: <><rect x="9" y="3.5" width="6" height="11" rx="3" /><path d="M5.5 11.5a6.5 6.5 0 0 0 13 0M12 18v2.5" /></>,
  discord_cdn: <><rect x="3.5" y="4.5" width="17" height="15" rx="3.5" /><circle cx="9" cy="9.5" r="1.6" /><path d="m20.5 15.5-4.2-4.2a1.5 1.5 0 0 0-2.1 0L6 19.5" /></>,
  discord_updates: <><circle cx="12" cy="12" r="8.5" /><path d="M12 7.5v8M8.5 12.5 12 16l3.5-3.5" /></>,
};
function PartGlyph({ name }: { name: string }) {
  return <svg className="svcparts__glyph" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">{partGlyphs[name] ?? <circle cx="12" cy="12" r="4" />}</svg>;
}

// Все группы списка идут через обход, пока он включён: точка показывает именно это.
// Стратегию движок сообщает не в каждом режиме, поэтому она только в подсказке.
const groupTip = (g: TargetGroup, on: boolean) => (!on ? "Обход выключен" : g.active ? `Обход включён · стратегия ${g.active}` : "Обход включён");

// Записи списка IP для плитки: без комментариев, в том виде, как их ввели.
const ipEntries = (text: string) => text.split("\n").map((l) => l.replace(/#.*/, "")).flatMap((l) => l.split(/[,;\s]+/)).filter(Boolean);

export function ServicesScreen({ state, onOpen }: { state: AppState | null; onOpen?: (page: Page) => void }) {
  const targets = usePoll<TargetGroup[]>(() => api.getTargets(), 4000);
  const [ips, setIPs] = useState<CustomIPs | null>(null);
  const [editing, setEditing] = useState(false);
  const [ipError, setIPError] = useState("");
  useEffect(() => { api.getCustomIPs().then(setIPs).catch((e) => setIPError(String(e))); }, []);
  const services = useMemo(() => groupServices(targets.value ?? []), [targets.value]);
  const running = state?.engine?.phase === "running" || state?.engine?.phase === "starting";
  const live = state?.engine?.phase === "running";
  const telegram = state?.telegram;
  const hasTelegram = services.some((x) => x.kind === "telegram");
  const discord = services.find((x) => x.kind === "discord");
  const rest = services.filter((x) => x !== discord);
  const removed = state?.ruGuard ?? [];
  const entries = ipEntries(ips?.text ?? "");
  return (
    <div className="page-body svc">
      <PageHead kicker="Прямое подключение" title="Сервисы" />
      {targets.error && <Note tone="warn" icon="alert">{targets.error}</Note>}
      {editing ? <CustomIPEditor running={running} initial={ips} onClose={(v) => { if (v) setIPs(v); setEditing(false); }} /> : (
        <div className="svcgrid">
          {discord && (
            <article className="svccard svccard--big">
              <header className="svccard__head">
                <ServiceMark kind="discord" big />
                <div><strong>Discord</strong><small>{plural(discord.groups.length, "группа", "группы", "групп")}</small></div>
              </header>
              <ul className="svcparts">
                {discord.groups.map((g) => (
                  <li key={g.name} data-tip={groupTip(g, live)}>
                    <PartGlyph name={g.name} />
                    <span>{discordParts[g.name] ?? g.name}</span>
                    <small className="mono">{g.domains[0]}</small>
                    <i className={live ? "svc-dot svc-dot--on" : "svc-dot"} />
                  </li>
                ))}
              </ul>
            </article>
          )}
          {rest.map((x) => {
            const strategy = x.groups.find((g) => g.active)?.active;
            return (
              <article className="svccard" key={x.id} data-tip={!live ? "Обход выключен" : strategy ? `Обход включён · стратегия ${strategy}` : "Обход включён"}>
                <div className="svccard__top"><ServiceMark kind={x.kind} /><i className={live ? "svc-dot svc-dot--on" : "svc-dot"} /></div>
                <div className="svccard__name"><strong>{x.name}</strong><small>{x.note}</small></div>
              </article>
            );
          })}
          {!hasTelegram && (
            <button type="button" className="svccard" onClick={() => onOpen?.("telegram")} data-tip={telegram?.running ? "Встроенный прокси включён" : "Встроенный прокси выключен"}>
              <div className="svccard__top"><ServiceMark kind="telegram" /><i className={telegram?.phase === "online" ? "svc-dot svc-dot--on" : "svc-dot"} /></div>
              <div className="svccard__name"><strong>Telegram</strong><small>Сообщения, медиа, звонки</small></div>
            </button>
          )}
          <article className="svccard svccard--lumen">
            <div className="lumen" aria-hidden="true"><i /><i /><i /></div>
            <strong className="svccard__title">Свои IP-адреса</strong>
            <div className="svccard__name">
              {entries.length > 0 && <div className="ipchips">{entries.slice(0, 3).map((e) => <span key={e} className="mono">{e}</span>)}{entries.length > 3 && <span>+{entries.length - 3}</span>}</div>}
              <div className="svccard__foot">
                <small>{ipError || (entries.length ? "Игры и программы · TCP и UDP" : "Для игр и сервисов, которые блокируют по адресу")}</small>
                <button type="button" className="lumen-btn" disabled={!ips} onClick={() => setEditing(true)}>{entries.length ? "Изменить" : "Добавить"}</button>
              </div>
            </div>
          </article>
        </div>
      )}
      <div className="svc-guard">
        <Icon name="shield" size={15} />
        <span><b>Российские сервисы не затрагиваются</b> — банки, Госуслуги, Яндекс, VK и зоны {RU_ZONES.slice(0, 3).join(", ")} исключены заранее{removed.length > 0 && <>. Из вашего config.json убрано: {removed.join(", ")}</>}</span>
      </div>
    </div>
  );
}

/* Свои IP и подсети: обход по адресу назначения, как ipset в zapret. */
function CustomIPEditor({ running, initial, onClose }: { running: boolean; initial: CustomIPs | null; onClose: (saved?: CustomIPs) => void }) {
  const [text, setText] = useState(initial?.text ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const save = async () => {
    setBusy(true);
    try {
      onClose(await api.setCustomIPs(text));
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Glass className="card ipeditor">
      <header className="card-head"><span className="kicker">Свои IP-адреса</span>{initial?.count ? <Badge tone="accent">Записей: {initial.count}</Badge> : null}</header>
      <p className="ipeditor__hint">По одному адресу или подсети на строку: <span className="mono">203.0.113.7</span> или <span className="mono">203.0.113.0/24</span>. Обход работает для всего, что идёт к этим адресам, — сайтов, игр и программ, по TCP и UDP на любых портах.</p>
      <textarea className="field field--area mono" aria-label="Свои IP-адреса и подсети" spellCheck={false} rows={9} value={text} disabled={busy} autoFocus
        placeholder={"# комментарий\n203.0.113.7\n203.0.113.0/24\n2001:db8::/48"} onChange={(e) => { setText(e.target.value); setError(""); }} />
      {error ? <Note tone="warn" icon="alert">{error}</Note> : running && <Note icon="info">Новый список начнёт действовать после переподключения.</Note>}
      <div className="inline">
        <Button kind="solid" disabled={busy || text === (initial?.text ?? "")} onClick={() => void save()}>{busy ? "Сохраняем…" : "Сохранить"}</Button>
        <Button kind="ghost" disabled={busy} onClick={() => onClose()}>Отмена</Button>
      </div>
    </Glass>
  );
}

/* ═════════════ Игры ═════════════ */
const gameDefaults: GameFilterSettings = { adaptive: true, mode: "auto", protocol: "both", executables: [], onDemand: true };
const gameModes = [
  { id: "auto", label: "Авто", hint: "Evasion сам усиливает обработку, если игра не отвечает" },
  { id: "gentle", label: "Мягко", hint: "Минимальное вмешательство" },
  { id: "balanced", label: "Средне", hint: "Перекрытие первого пакета" },
  { id: "strong", label: "Сильно", hint: "Ложный пакет + перекрытие" },
];
const protocols = [{ id: "both", label: "TCP + UDP" }, { id: "tcp", label: "TCP" }, { id: "udp", label: "UDP" }];

export function GamesScreen({ onNavigate }: { onNavigate: (p: Page) => void }) {
  const poll = usePoll<GameFilterView>(() => api.getGameFilter(), 1500);
  const view = poll.value;
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [route, setRoute] = useState("");
  const settings: GameFilterSettings = { ...gameDefaults, ...(view?.settings ?? {}) };
  if (settings.mode === "off") settings.mode = "auto";
  const active = Boolean(view?.engineRunning && view.activeMode !== "off");
  const armed = Boolean(view?.armed);
  const on = active || armed;
  const status = armed && !active ? "Ждёт запуска игры" : gameStatus(view, busy);
  const note = gameConnectionNote(view);
  const anyGame = settings.executables.length > 0;

  const act = async (fn: () => Promise<unknown>) => {
    setBusy(true); setError("");
    try { await fn(); const next = await api.getGameFilter(); poll.set(next); if (next.error) throw new Error(next.error); }
    catch (e) { setError(String(e)); void poll.refresh(); }
    finally { setBusy(false); }
  };
  const persist = (patch: Partial<GameFilterSettings>, apply: boolean) => act(async () => {
    const next = { ...settings, ...patch, adaptive: true };
    if (next.executables.length === 0) next.mode = "off";
    await api.setGameFilter(next);
    if (apply) await api.applyGameFilter(loadOptions());
  });
  const toggle = () => on ? act(() => api.stopGameFilter()) : persist({}, true);
  const add = async () => {
    try { const path = await api.selectGameExecutable(); if (path && !settings.executables.some((p) => p.toLowerCase() === path.toLowerCase())) await persist({ executables: [...settings.executables, path] }, on); }
    catch (e) { setError(String(e)); }
  };
  const shown = error || view?.error || "";

  return (
    <div className="page-body">
      <PageHead kicker="Отдельные правила" title="Игры" note="Добавьте игру, чтобы включать обход только для неё, пока она запущена."
        action={<Badge tone={active ? "success" : armed ? "accent" : "neutral"} pulse={on}>{status}</Badge>} />
      <Glass className="launch" aria-busy={busy}>
        <div className={`launch__pulse${on ? " launch__pulse--on" : ""}`} aria-hidden="true"><i /><i /><i /><Icon name="game" size={20} /></div>
        <div className="launch__text"><strong>{on ? (active ? "Игровой обход работает" : "Готов — включится вместе с игрой") : "Игровой обход выключен"}</strong>
          <small>{settings.onDemand ? "Фильтр поднимается при запуске выбранной игры и снимается после выхода" : "Фильтр работает постоянно, пока включён"}</small></div>
        <Button kind={on ? "soft" : "solid"} icon="power" disabled={!view || busy || (!on && !anyGame)} onClick={() => void toggle()}>{busy ? "Подождите…" : on ? "Выключить" : "Включить"}</Button>
      </Glass>
      {shown && <Note tone="warn" icon="alert">{shown}{shown.toLowerCase().includes("windivert") && <> <button type="button" className="link" onClick={() => onNavigate("diagnostics")}>Диагностика драйвера</button></>}</Note>}

      <Glass className="card">
        <header className="card-head"><span className="kicker">Какие игры обрабатывать</span></header>
        {!anyGame && <Note icon="info">Игр пока нет. Добавьте .exe игры или её лаунчера — игры, запущенные из лаунчера, обрабатываются вместе с ним.</Note>}
        {settings.executables.map((path) => (
          <Row key={path} title={fileName(path)} note={<span className="path">{path}</span>}><Button kind="ghost" icon="trash" aria-label={`Убрать ${fileName(path)}`} disabled={busy} onClick={() => void persist({ executables: settings.executables.filter((p) => p !== path) }, on)} /></Row>
        ))}
        <div className="card__foot"><Button icon="plus" disabled={!view || busy || settings.executables.length >= 16} onClick={() => void add()}>Добавить игру (.exe)</Button><small>Браузеры, лаунчеры магазинов и системные программы добавить нельзя.</small></div>
      </Glass>

      <Glass className="card">
        <header className="card-head"><span className="kicker">Как обрабатывать</span></header>
        <Row title="Включать только вместе с игрой" note="Пока выбранная игра не запущена, перехват не стоит вовсе — нулевое влияние на другие игры и пинг."><Toggle label="Включать только вместе с игрой" checked={!!settings.onDemand} disabled={!view || busy} onChange={(v) => void persist({ onDemand: v }, on)} /></Row>
        <Row title="Сила обработки" note={gameModes.find((m) => m.id === settings.mode)?.hint}><Segmented label="Сила обработки" value={settings.mode} options={gameModes} disabled={!view || busy} onChange={(mode) => void persist({ mode }, on)} /></Row>
        <Row title="Тип соединения"><Segmented label="Игровые протоколы" value={settings.protocol} options={protocols} disabled={!view || busy} onChange={(protocol) => void persist({ protocol }, on)} /></Row>
      </Glass>

      <Glass className="card">
        <header className="card-head"><span className="kicker">Что происходит</span></header>
        {active && note && <Note icon="info">{note}</Note>}
        <div className="hello">
          <div><strong><Ticker value={view?.stats.connections ?? 0} /></strong><span>{view?.stats.tunnel ? "через маршрут" : "соединений"}</span></div>
          <div><strong><Ticker value={view?.stats.udp ?? 0} /></strong><span>UDP-обработок</span></div>
          <div><strong><Ticker value={view?.stats.tlsApplied ?? 0} /></strong><span>TLS-обработок</span></div>
          <div className={(view?.stats.errors ?? 0) > 0 ? "hello--warn" : ""}><strong><Ticker value={view?.stats.errors ?? 0} /></strong><span>ошибок</span></div>
        </div>
        {view?.stats.tunnel && <Note>Получено {traffic(view.stats.tunnelReceived ?? 0)} · отправлено {traffic(view.stats.tunnelSent ?? 0)}</Note>}
        <Note>{view?.stats.tunnel ? "Через сервер идут только выбранные игры и лаунчеры." : "Обработка идёт напрямую, без VPN: внешний IP не меняется. Вход в игру проверяется в самой игре."}</Note>
      </Glass>

      <Disclosure icon="route" title="Запасной маршрут (необязателен)" note={view?.route?.configured ? `Подключён · серверов: ${view.route.nodes}` : "Только если прямой обход игре не помогает"}>
        <Note>Игровой обход работает без VPN. Маршрут нужен лишь для сетей, где адрес игры закрыт целиком и прямая обработка бессильна: добавьте свою подписку VLESS/Reality — через неё пойдут только выбранные игры. Профиль хранится на этом компьютере.</Note>
        {view?.route?.configured && <Row title="Сервер выбирается автоматически" note={`Серверов в профиле: ${view.route.nodes}`}><Button kind="ghost" disabled={busy} onClick={() => void act(async () => { await api.removeGameRoute(); if (on) await api.applyGameFilter(loadOptions()); })}>Убрать маршрут</Button></Row>}
        <div className="inline">
          <input className="field field--wide" type="password" autoComplete="off" spellCheck={false} aria-label="Подписка, VLESS или JSON" placeholder="Подписка, VLESS или JSON из Happ" value={route} disabled={busy} onChange={(e) => setRoute(e.target.value)} />
          <Button disabled={busy || !route.trim()} onClick={() => void act(async () => { await api.importGameRoute(route); setRoute(""); if (on) await api.applyGameFilter(loadOptions()); })}>{view?.route?.configured ? "Заменить" : "Добавить"}</Button>
        </div>
      </Disclosure>
    </div>
  );
}

/* ═════════════ Telegram ═════════════ */
const routeLabels: Record<string, string> = { untested: "Не проверен", checking: "Проверка", verified: "Telegram ответил", opened: "Канал открыт", cooldown: "Пауза после сбоя", failed: "Нет ответа" };

function SpeedGraph({ samples = [], running }: { samples?: SpeedSample[]; running: boolean }) {
  const chart = speedChart(samples ?? []);
  const gradient = `g-${useId().replace(/:/g, "")}`;
  return (
    <Glass className="card speed">
      <header className="card-head"><span className="kicker">Поток данных · 2 минуты</span></header>
      <div className="speed__read">
        <div><Icon name="down" size={14} /><strong>{traffic(running ? chart.current?.down || 0 : 0)}<small>/с</small></strong><span>получение</span></div>
        <div><Icon name="up" size={14} /><strong>{traffic(running ? chart.current?.up || 0 : 0)}<small>/с</small></strong><span>отправка</span></div>
      </div>
      <div className="speed__plot"><span className="speed__scale">{traffic(chart.scale)}/с</span>
        <svg viewBox="0 0 600 112" preserveAspectRatio="none" role="img" aria-label={chart.count ? "График получения и отправки данных Telegram" : "Нет измерений скорости"}>
          <defs><linearGradient id={gradient} x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="var(--accent)" stopOpacity=".32" /><stop offset="100%" stopColor="var(--accent)" stopOpacity="0" /></linearGradient></defs>
          {[8, 56, 104].map((y) => <line key={y} x1="0" x2="600" y1={y} y2={y} className="speed__grid" />)}
          {chart.count > 1 && <><polygon points={`${chart.down.split(" ")[0].split(",")[0]},104 ${chart.down} 600,104`} fill={`url(#${gradient})`} /><polyline points={chart.down} className="speed__line speed__line--down" /><polyline points={chart.up} className="speed__line speed__line--up" /></>}
        </svg>
        {chart.count < 2 && <span className="speed__empty">{running ? "Собираем первые измерения…" : "Включите Telegram, чтобы видеть скорость"}</span>}
      </div>
      <Note>Трафик встроенного прокси, а не скорость всего интернета.</Note>
    </Glass>
  );
}

export function TelegramScreen({ state, onRefresh }: { state?: TelegramState; onRefresh: () => unknown }) {
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [port, setPort] = useState<string | null>(null);
  const [community, setCommunity] = useState<boolean | null>(null);
  const [checking, setChecking] = useState(false);
  const routes = usePoll<TelegramRoute[]>(() => api.getTelegramRoutes(), 2000);
  const badge = state ? telegramBadge(state) : { label: "Получаем состояние…", tone: "neutral" as const };
  const run = async (fn: () => Promise<unknown>) => {
    if (busy) return;
    setBusy(true); setNotice("");
    try { await fn(); } catch (e) { setNotice(String(e)); } finally { setBusy(false); onRefresh(); }
  };
  const toggle = () => run(async () => {
    if (state?.running) { await api.stopTelegramProxy(); return; }
    const value = Number(port ?? state?.port ?? 17655);
    if (!Number.isInteger(value) || value < 1024 || value > 65535) throw new Error("Укажите порт от 1024 до 65535");
    await api.setTelegramOptions(value, community ?? state?.community ?? true);
    await api.startTelegramProxy(value);
    await api.openTelegramProxy();
  });
  const copy = () => run(async () => { const ok = await ClipboardSetText(state?.link || ""); setNotice(ok ? "Ссылка скопирована" : "Не удалось скопировать ссылку"); });
  const check = async () => { setChecking(true); try { routes.set(await api.checkTelegramRoutes()); } catch (e) { setNotice(String(e)); } finally { setChecking(false); } };
  const list = routes.value ?? [];
  return (
    <div className="page-body">
      <PageHead kicker="Сообщения и звонки" title="Telegram" note="Включите встроенный прокси и подтвердите его в Telegram. Сообщения остаются зашифрованными."
        action={<Button kind={state?.running ? "soft" : "solid"} icon="power" disabled={busy || !state} onClick={() => void toggle()}>{busy ? "Подождите…" : state?.running ? "Выключить" : "Включить Telegram"}</Button>} />
      {notice && <Note icon="info">{notice}</Note>}
      {!state?.running && state?.error && <Note tone="warn" icon="alert">{state.error}</Note>}
      <Glass className="card">
        <header className="card-head"><span className="kicker">Состояние</span><Badge tone={badge.tone} pulse={!!state?.running}>{badge.label}</Badge></header>
        <p className="lead">{state?.route || (state?.running ? "Локальный прокси готов" : "Подключение выключено")}</p>
        <div className="hello">
          <div><strong><Ticker value={state?.active ?? 0} /></strong><span>активных</span></div>
          <div><strong>{traffic(state?.bytesDown ?? 0)}</strong><span>получено</span></div>
          <div><strong>{traffic(state?.bytesUp ?? 0)}</strong><span>отправлено</span></div>
          <div className={(state?.failures ?? 0) > 0 ? "hello--warn" : ""}><strong><Ticker value={state?.failures ?? 0} /></strong><span>ошибок</span></div>
        </div>
        <div className="meta"><span>Всего соединений: {state?.connections ?? 0}</span><span>Установка канала: {state?.route ? (state.dialMs ? `${state.dialMs} мс` : "<1 мс") : "—"}</span><span>Последние данные: {state?.lastDataAt ? new Date(state.lastDataAt).toLocaleTimeString("ru") : "—"}</span></div>
        {state?.running && <div className="inline">
          <Button kind="solid" icon="external" disabled={busy} onClick={() => void run(() => api.openTelegramProxy())}>Подключить в Telegram</Button>
          <Button icon="copy" disabled={busy || !state.link} onClick={() => void copy()}>Скопировать ссылку</Button>
        </div>}
        {state?.running && state.phase === "waiting" && <Note>Нажмите «Подключить в Telegram» и подтвердите прокси в клиенте. Статус изменится после реального обмена данными.</Note>}
      </Glass>
      <SpeedGraph samples={state?.speeds} running={!!state?.running} />
      <DisconnectJournalPanel disconnects={state?.disconnects} switches={state?.switches} />
      <Disclosure icon="settings" title="Параметры подключения" note="Обычно менять не требуется">
        <Row title="Локальный порт" note="Меняется только при выключенном прокси"><input className="field field--num" type="number" min={1024} max={65535} aria-label="Локальный порт" value={port ?? state?.port ?? 17655} disabled={state?.running || busy} onChange={(e) => setPort(e.target.value)} /></Row>
        <Row title="Резервные узлы сообщества" note="Используются, если прямой маршрут заблокирован"><Toggle label="Резервные узлы сообщества" checked={community ?? state?.community ?? true} disabled={state?.running || busy} onChange={setCommunity} /></Row>
      </Disclosure>
      <Disclosure icon="pulse" title="Активность Telegram" note="Подключения, маршруты и ошибки"><Feed logs={state?.logs ?? []} /></Disclosure>
      <Disclosure icon="route" title="Маршруты" note={list.length ? `Проверено: ${list.filter((r) => r.status === "verified").length} из ${list.length}` : "Прямые и резервные каналы"}>
        <div className="inline"><Button kind="ghost" icon="refresh" disabled={checking} onClick={() => void check()}>{checking ? "Проверяем…" : "Проверить резерв"}</Button></div>
        {list.length === 0 && <p className="empty">Запустите проверку — здесь появится состояние прямых и резервных каналов.</p>}
        <div className="routes">{list.map((r) => (
          <div className="route" key={r.id}>
            <div><strong>{r.host}</strong><small>{r.kind}{r.checkedAt ? ` · ${new Date(r.checkedAt).toLocaleTimeString("ru", { hour: "2-digit", minute: "2-digit" })}` : ""}{r.reason && (r.status === "failed" || r.status === "cooldown") ? ` · ${r.reason}` : ""}</small></div>
            <span className="mono">{r.latencyMs > 0 ? `${r.latencyMs} мс` : "—"}</span>
            <Badge tone={r.status === "verified" ? "success" : r.status === "failed" || r.status === "cooldown" ? "warning" : "neutral"}>{routeLabels[r.status] || "Не проверен"}</Badge>
          </div>
        ))}</div>
      </Disclosure>
    </div>
  );
}

/* ═════════════ Диагностика ═════════════ */
const serviceNames = [["telegram", "Telegram · протокол"], ["telegram-web", "Telegram · веб"], ["discord-api", "Discord · API"], ["discord-gateway", "Discord · события"], ["instagram-web", "Instagram · веб"]];
const stageNames: Record<string, string> = { dns: "DNS", tcp: "TCP", tls: "TLS", https: "HTTPS", gateway: "WebSocket", mtproto: "MTProto" };
const doctorTone = (s: string): DiagnosticTone => (s === "ok" ? "success" : s === "warn" || s === "fail" ? "warning" : "neutral");

export function DiagnosticsScreen({ state }: { state: AppState | null }) {
  const logs = useMemo(() => connectionLogs(state), [state]);
  const hello = state?.engine.phase === "running" ? state.engine.hello : undefined;
  const [items, setItems] = useState<DiagnosticItem[]>([]);
  const [open, setOpen] = useState<string | null>(null);
  const [checks, setChecks] = useState<DoctorCheck[] | null>(null);
  const [services, setServices] = useState<ServiceDiagnostic[]>([]);
  const [busy, setBusy] = useState<"" | "services" | "doctor" | "export" | "send">("");
  const [notice, setNotice] = useState("");
  const [canSend, setCanSend] = useState(false);
  const load = async () => { try { setItems(await api.getDiagnostics()); setServices((await api.getServiceDiagnostics()) || []); } catch (e) { setNotice(String(e)); } };
  useEffect(() => { void load(); void api.getErrorReports().then((r) => setCanSend(r.available)).catch(() => {}); }, []);
  const run = async (kind: "services" | "doctor" | "export" | "send", fn: () => Promise<void>) => { setBusy(kind); setNotice(""); try { await fn(); } catch (e) { setNotice(String(e)); } finally { setBusy(""); } };
  return (
    <div className="page-body">
      <PageHead kicker="Если что-то не работает" title="Проверка связи" note="Проверим подключение и подскажем, что можно исправить."
        action={<Button kind="solid" icon="pulse" disabled={busy !== ""} onClick={() => void run("services", async () => { setServices(await api.runServiceDiagnostics()); await load(); })}>{busy === "services" ? "Проверяем…" : "Проверить связь"}</Button>} />
      <Disclosure icon="pulse" title="Журнал подключения" note={logs.length ? `Событий: ${logs.length}` : "События и техническая информация"}>
        {hello && (
          <div className="hello">
            <div><strong><Ticker value={hello.complete} /></strong><span>целых</span></div>
            <div><strong><Ticker value={hello.assembled} /></strong><span>собрано</span></div>
            <div className={hello.skipped > 0 ? "hello--warn" : ""}><strong><Ticker value={hello.skipped} /></strong><span>пропущено</span></div>
            <div><strong><Ticker value={hello.retransmits} /></strong><span>повторов</span></div>
          </div>
        )}
        {hello?.reasons && <Note>Причины пропусков: {hello.reasons}</Note>}
        <Feed logs={logs} />
      </Disclosure>
      <div className="grid2" aria-busy={busy === "services"}>
        {serviceNames.map(([id, name]) => {
          const r = services.find((s) => s.id === id);
          const tone: Tone = busy === "services" ? "accent" : r?.status === "ok" ? "success" : r?.status === "fail" ? "warning" : "neutral";
          return (
            <Glass as="article" className={`card probe probe--${tone}`} key={id}>
              <header className="card-head"><strong>{name}</strong><Badge tone={tone} pulse={busy === "services"}>{busy === "services" ? "Проверяем" : r?.status === "ok" ? "Доступен" : r ? "Нужна проверка" : "Не проверен"}</Badge></header>
              <p className="probe__sum">{r?.summary || "Нажмите «Проверить связь»"}</p>
              <div className="stages">{(r?.steps || []).map((s) => <span className={`chip chip--${s.status}`} key={s.id}><i />{stageNames[s.id] || s.id}<small>{s.status === "ok" ? `${s.ms} мс` : "сбой"}</small></span>)}</div>
              {r?.advice && <Note>{r.advice}</Note>}
              {r?.checkedAt && <time dateTime={r.checkedAt}>Проверено в {new Date(r.checkedAt).toLocaleTimeString("ru")}</time>}
            </Glass>
          );
        })}
      </div>
      {busy === "services" && <Note icon="info">Проверяем публичные адреса и ответы протоколов. Обычно до 16 секунд.</Note>}
      {notice && <Note icon="info">{notice}</Note>}
      <Glass className="guard">
        <span className="guard__mark"><Icon name="shield" size={20} /></span>
        <div><strong>Отчёт без секретов</strong><p>Результаты, состояния маршрутов и счётчики. Без ключей, ссылок прокси, конфигов, журналов и личных путей.</p></div>
        <Button icon="download" disabled={busy !== ""} onClick={() => void run("export", async () => { const path = await api.exportDiagnosticReport(); if (path) { setNotice(`Отчёт сохранён: ${fileName(path)}`); await load(); } })}>{busy === "export" ? "Сохранение…" : "Экспорт JSON"}</Button>
        {canSend && <Button icon="up" disabled={busy !== ""} onClick={() => void run("send", async () => { await api.sendErrorReport(); setNotice("Отчёт отправлен разработчикам. Спасибо!"); })}>{busy === "send" ? "Отправка…" : "Отправить разработчикам"}</Button>}
      </Glass>
      <Glass className="card">
        <header className="card-head"><span className="kicker">Готовность приложения</span><Button kind="ghost" icon="pulse" disabled={busy !== ""} onClick={() => void run("doctor", async () => setChecks(await api.runDoctor()))}>{busy === "doctor" ? "Проверка…" : "Проверить движок"}</Button></header>
        {items.map((item) => (
          <div className={`diag${open === item.name ? " diag--open" : ""}`} key={item.name}>
            <button type="button" aria-expanded={open === item.name} onClick={() => setOpen(open === item.name ? null : item.name)}><span>{item.name}</span><Badge tone={item.tone}>{item.status}</Badge><Icon name="chevron" size={14} className="diag__chev" /></button>
            <Collapse open={open === item.name}><p>{item.detail}</p></Collapse>
          </div>
        ))}
        {!items.length && <p className="empty">Загрузка…</p>}
      </Glass>
      {checks && <Glass className="card">
        <header className="card-head"><span className="kicker">Результаты проверки движка</span></header>
        {checks.length === 0 && <p className="empty">Проверок нет.</p>}
        {checks.map((c) => <Row key={c.id} title={<span className="mono">{c.id}</span>} note={c.reason}><Badge tone={doctorTone(c.status)}>{c.status}</Badge></Row>)}
      </Glass>}
    </div>
  );
}

/* ═════════════ Настройки ═════════════ */
const ytProfiles: Record<string, string> = { current: "Базовый способ", "media-sld": "Защита видеоподключений", "split-sld": "Разделение домена", "fake-sld": "Защита домена", split: "Разделение соединения", "split-forward": "Совместимый способ", overlap: "Альтернативный способ", "fake-forward": "Совместимая защита", "fake-split": "Дополнительная защита", "fake-overlap": "Альтернативная защита" };
const ytPhases: Record<string, string> = { waiting: "Проверка запускается", awaiting_media: "Сайт доступен — откройте видео для проверки видеосервера", stopped: "Начнёт работу после включения обхода", disabled: "YouTube исключён из текущего обхода", checking: "Проверяем соединение", healthy: "Проверенные подключения доступны", degraded: "Перепроверяем сбой", recovering: "Подбираем рабочий способ в фоне", recovered: "Рабочий способ заменён и проверен", network_down: "Контрольные сайты тоже недоступны", dns_error: "Прямое подключение к YouTube остановилось на DNS. Проверим адрес снова автоматически.", unavailable: "Проверенные способы пока не помогли — повторим автоматически", warp: "Прямой путь закрыт — YouTube идёт через туннель WARP" };
const ytTargets: Record<string, string> = { site: "YouTube", image: "Изображения", media_transport: "Видеосеть" };
const ytStages: Record<string, string> = { dns: "ошибка DNS", tcp: "нет соединения", tls: "не отвечает HTTPS", http: "нет ответа" };
const ytDNS: Record<string, string> = { not_found: "адрес не найден", timeout: "DNS не ответил", error: "ошибка DNS" };

function ReportTelegramRow() {
  const [link, setLink] = useState<ReportTelegramState>({ name: "", pending: false });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => {
    let active = true;
    void api.getReportTelegram().then((state) => { if (active) setLink(state); }).catch(() => {});
    return () => { active = false; };
  }, []);
  useEffect(() => {
    if (!link.pending || busy) return;
    let active = true;
    let timer: number;
    const poll = async () => {
      try {
        const state = await api.pollReportTelegram();
        if (!active) return;
        setError("");
        setLink(state);
        if (state.pending) timer = window.setTimeout(poll, 2500);
      } catch (e) {
        const state = await api.getReportTelegram().catch(() => null);
        if (!active) return;
        setError(String(e));
        if (state) setLink(state);
        if (!state || state.pending) timer = window.setTimeout(poll, 5000);
      }
    };
    timer = window.setTimeout(poll, 1500);
    return () => { active = false; window.clearTimeout(timer); };
  }, [link.pending, busy]);
  const change = async (action: () => Promise<ReportTelegramState>) => {
    setBusy(true);
    setError("");
    try { setLink(await action()); } catch (e) { setError(String(e)); }
    finally { setBusy(false); }
  };
  return <>
    <div className="setrow">
      <div><strong>Telegram для отчётов</strong><small role="status">{link.name || (link.pending ? "Нажмите Start в Telegram" : "По желанию · подписывает отчёты")}</small></div>
      {link.name ? <Button kind="ghost" disabled={busy} onClick={() => void change(api.unlinkReportTelegram)}>Отвязать</Button>
        : link.pending ? <Button kind="ghost" disabled={busy} onClick={() => void change(api.unlinkReportTelegram)}>Отменить</Button>
        : <Button kind="ghost" disabled={busy} onClick={() => void change(api.startReportTelegram)}>Привязать Telegram</Button>}
    </div>
    {error && <p role="alert" className="settings__note">{error}</p>}
  </>;
}

export function SettingsScreen({ motion, startup, onMotion, onStartup, baseDir, theme, onTheme }: { motion: boolean; startup: boolean; onMotion: (v: boolean) => void; onStartup: (v: boolean) => void; baseDir?: string; theme?: Theme; onTheme?: (t: Theme) => void }) {
  const tuning = usePoll<NetworkTuningView>(() => api.getNetworkTuning(loadOptions()), 1500);
  const [auto, setAuto] = useState(false);
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState("");
  const [reports, setReports] = useState<ErrorReportsState | null>(null);
  useEffect(() => { void api.getErrorReports().then(setReports).catch(() => {}); }, []);
  useEffect(() => { let alive = true; void api.getAutoStart().then((v) => { if (alive) setAuto(v); }).catch((e) => { if (alive) setError(String(e)); }).finally(() => { if (alive) setBusy(false); }); return () => { alive = false; }; }, []);
  const change = async (fn: () => Promise<void>) => { setBusy(true); setError(""); try { await fn(); } catch (e) { setError(String(e)); } finally { setBusy(false); } };
  const health = tuning.value?.health;
  const phase = health?.phase ?? "waiting";
  const tone: Tone = phase === "healthy" || phase === "recovered" || phase === "warp" ? "success" : phase === "unavailable" || phase === "network_down" || phase === "dns_error" || phase === "degraded" ? "warning" : "neutral";
  const themes: { id: Theme; label: string }[] = [{ id: "black", label: "Тёмная" }, { id: "light", label: "Светлая" }];
  return (
    <div className="page-body settings">
      <PageHead kicker="Под себя" title="Настройки" action={<p className="settings__note">Оформление, запуск и автоматическое восстановление связи.</p>} />
      <div className="setgrid">
        <section className="settile settile--wide settile--look" aria-label="Оформление">
          <div className="settile__col">
            <span className="settile__kicker">Оформление</span>
            <div className="themes" role="radiogroup" aria-label="Тема">
              {themes.map((t) => (
                <button key={t.id} type="button" role="radio" aria-checked={theme === t.id} className={`theme theme--${t.id}`} onClick={() => onTheme?.(t.id)}>
                  <span className="theme__view" aria-hidden="true"><i /><b /></span>
                  <span className="theme__label">{t.label}</span>
                </button>
              ))}
            </div>
          </div>
          <div className="settile__col settile__col--rows">
            <div className="setrow"><div><strong>Мягкие анимации</strong><small>Кнопка, переходы, живой фон</small></div><Toggle label="Мягкие анимации" checked={motion} onChange={onMotion} /></div>
            <div className="setrow"><div><strong>Стартовый экран</strong><small>Со следующего запуска</small></div><Toggle label="Стартовый экран" checked={startup} onChange={onStartup} /></div>
          </div>
        </section>
        <UpdateTile />
        <section className="settile settile--wide" aria-label="Связь">
          <header className="settile__head"><span className="settile__kicker">YouTube · автовосстановление</span><Badge tone={tone} pulse={phase === "checking" || phase === "recovering"}>Автоматически</Badge></header>
          <strong className="settile__lead">{ytPhases[phase] ?? "Проверка недоступна"}</strong>
          {health?.fresh && <div className="meta"><span>{ytProfiles[health.profile] ?? "Способ проверяется"}</span><span>{health.checkedAt ? `проверено в ${new Date(health.checkedAt).toLocaleTimeString("ru", { hour: "2-digit", minute: "2-digit" })}` : "проверяется"}</span>{health.switches > 0 && <span>замен: {health.switches}</span>}{health.rollbacks > 0 && <span>откатов: {health.rollbacks}</span>}</div>}
          {health?.fresh && health.checks.length > 0 && <div className="checks">{health.checks.map((c) => {
            const waitingMedia = c.target === "media_transport" && !health.mediaObserved;
            return <span key={c.target} className={`check check--${waitingMedia ? "idle" : c.ok ? "ok" : "fail"}`}><strong><i />{ytTargets[c.target] ?? "Проверка"}</strong><small>{waitingMedia ? "ждём видео" : c.ok ? `${c.ms} мс` : ytDNS[c.dns ?? ""] ?? ytStages[c.stage] ?? "сбой"}</small></span>;
          })}</div>}
          <div className="settile__foot">
            <p>При сбое Evasion сам пробует другие способы на тестовых соединениях и откатывает неудачные. Без интернета ничего не переключает.</p>
            <span className="settile__label">Память маршрутов Telegram</span>
            <Toggle label="Память проверенных маршрутов Telegram" checked={tuning.value?.telegram ?? true} disabled={!tuning.value || busy} onChange={(v) => void change(async () => { await api.setNetworkTuningSettings(true, v); await tuning.refresh(); })} />
          </div>
        </section>
        <section className="settile" aria-label="Система" aria-busy={busy}>
          <span className="settile__kicker">Система</span>
          {!isMac && <div className="setrow" data-tip="Запускать Evasion после входа и сразу подключаться"><strong>Автозапуск</strong><Toggle label="Автозапуск с Windows" checked={auto} disabled={busy} onChange={(v) => void change(async () => { await api.setAutoStart(v, loadOptions()); setAuto(await api.getAutoStart()); })} /></div>}
          {reports?.available && <div className="setrow" data-tip="Если обход не помогает или приложение падает, отправлять разработчику отчёт с журналом. IP-адреса, ключи и личные пути вырезаются."><strong>Отчёты об ошибках</strong><Toggle label="Отправлять отчёты об ошибках" checked={reports.enabled} disabled={busy} onChange={(v) => void change(async () => setReports(await api.setErrorReports(v)))} /></div>}
          {reports?.available && <ReportTelegramRow />}
          <button type="button" className="settile__folder" data-tip={baseDir || "%LOCALAPPDATA%\\Evasion"} onClick={() => void api.openDataFolder()}><Icon name="folder" size={15} />Папка данных</button>
        </section>
      </div>
      {(error || tuning.error) && <Note tone="warn" icon="alert">{error || tuning.error}</Note>}
    </div>
  );
}
