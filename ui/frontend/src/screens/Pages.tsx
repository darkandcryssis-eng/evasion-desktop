import type { SessionEdits } from "../SessionEdits";
import { keys, plane } from "../toolArt";
import { speedChart } from "../speedChart";
import { domainInfo, telegramActivity, youtubeChecks, youtubeProbeStatus } from "../serviceDetails";
import { canMove, Phrase } from "../Prism";
// Остальные разделы: сервисы, игры, Telegram, диагностика, настройки.
import { Picker } from "../Prism";
import { Sig } from "../Sig";
import { startVisibleLoop } from "../windowActivity";
import { UpdateTile } from "../Update";
import { useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { ClipboardSetText } from "../../wailsjs/runtime/runtime";
import {
  api, errorText, type AppState, type CustomIPs, type DiagnosticItem, type DiagnosticTone, type DiscordPresenceState, type ErrorReportsState, type GameFilterSettings, type GameFilterView, type GameProcess,
  type BrowserMusicView, type NetworkTuningView, type ReportTelegramState, type ProblemVerdict, type TargetGroup, type TelegramRoute, type TelegramState,
} from "../api";
import { loadOptions, servicesOff, type ServiceId } from "../preferences";
import { gameConnectionNote, gameStatus } from "../gameStatus";
import { copyAddressAndOpenMusicBrowser, musicBrowsers, type MusicBrowser } from "../musicBrowserSetup";
import { telegramBadge } from "../telegramBadge";
import { connectionLogs } from "../logFlow";
import { DisconnectJournalPanel, SpeedGraph } from "../components/TelegramInsights";
import { usePoll } from "../hooks";
import { Badge, BrandLogo, Button, Collapse, Dialog, Disclosure, Feed, Glass, Icon, Note, PageHead, Row, Segmented, Ticker, Toggle, fileName, traffic, type Tone } from "../ui";
import type { Page, Theme } from "../types";

// Автозапуск есть только в Windows-версии.
const isMac = navigator.userAgent.includes("Mac");

export function BrowserMusicSection() {
  const poll = usePoll<BrowserMusicView>(api.getBrowserMusic, 1500);
  const view = poll.value;
  const [browser, setBrowser] = useState<MusicBrowser>("chrome");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const act = async (fn: () => Promise<void>) => {
    setBusy(true); setError("");
    try { await fn(); await poll.refresh(); } catch (e) { setError(String(e)); } finally { setBusy(false); }
  };
  return <Glass className="card">
    <header className="card-head"><span className="kicker">Браузер</span>
      <Badge tone={view?.connected ? "success" : "neutral"}>{view?.connected ? "Расширение подключено" : "Нет подключения"}</Badge>
    </header>
    <Row title="Заменять треки в браузере" note="Работает, пока открыт Evasion.">
      <Toggle label="Заменять треки в браузере" checked={view?.enabled ?? false} disabled={!view || busy || Boolean(view.error)} onChange={(value) => void act(() => api.setBrowserMusicEnabled(value))} />
    </Row>
    <Row title="1. Открыть страницу расширений" note={musicBrowsers[browser].address}>
      <div className="inline">
        <Picker label="Браузер" value={browser} onChange={id => setBrowser(id as MusicBrowser)}
          options={Object.entries(musicBrowsers).map(([id, { name }]) => ({ id, label: name }))} />
        <Button kind="ghost" disabled={busy} onClick={() => void act(() => copyAddressAndOpenMusicBrowser(browser, ClipboardSetText, api.openBrowserMusic))}>Скопировать адрес и открыть браузер</Button>
      </div>
    </Row>
    <Row title="2. Выбрать папку расширения">
      <div className="inline">
        <Button kind="ghost" disabled={!view?.folder || busy || Boolean(view.error)} onClick={() => void act(async () => {
          if (!view?.folder || !await ClipboardSetText(view.folder)) throw new Error("Не удалось скопировать путь к расширению");
        })}>Скопировать путь к папке</Button>
        <Button kind="ghost" icon="folder" disabled={!view?.folder || busy || Boolean(view.error)} onClick={() => void act(api.openBrowserMusicFolder)}>Открыть папку</Button>
      </div>
    </Row>
    <Note icon="info">Вставьте адрес в адресную строку → Enter → включите «Режим разработчика» → «Загрузить распакованное» → нажмите «Скопировать путь к папке» → Ctrl+V → Enter → Enter.</Note>
    {view?.folder && <small className="path">{view.folder}</small>}
    {(error || view?.error) && <Note tone="warn" icon="alert">{error || view?.error}</Note>}
  </Glass>;
}

/* ═════════════ Сервисы ═════════════ */
const RU_ZONES = [".ru", ".рф", ".su", ".москва", "yandex", "vk", "mail.ru", "sber", "gosuslugi", "tbank", "ozon", "wildberries", "avito", "rutube", "kinopoisk"];

// Группы конфига собираются в сервисы: у Discord их пять, у остальных по одной.
type ServiceKey = "discord" | "youtube" | "instagram" | "telegram" | "other";
type Service = { id: string; kind: ServiceKey; name: string; note: string; groups: TargetGroup[] };
const discordParts: Record<string, string> = { discord_web: "Сайт и приложение", discord_gateway: "Соединение", discord_voice: "Звонки", discord_cdn: "Файлы", discord_updates: "Обновления" };
const serviceKinds: { kind: ServiceKey; test: RegExp; name: string; note: string }[] = [
  { kind: "discord", test: /^discord/, name: "Discord", note: "" },
  { kind: "youtube", test: /^(video|youtube)/, name: "YouTube", note: "Видео, превью, комментарии" },
  { kind: "instagram", test: /^instagram/, name: "Instagram и Threads", note: "Лента, сторис, Reels и обсуждения" },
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

// Domain names remain available on demand, separate from the human-readable headings.
const groupTip = (g: TargetGroup, on: boolean) => `${!on ? "Обход выключен" : g.active ? `Обход включён · стратегия ${g.active}` : "Обход включён"}\n${g.domains.join(", ")}`;

// Записи списка IP для плитки: без комментариев, в том виде, как их ввели.
const ipEntries = (text: string) => text.split("\n").map((l) => l.replace(/#.*/, "")).flatMap((l) => l.split(/[,;\s]+/)).filter(Boolean);

// Each service has one live region. Expanding it only reveals measurements and actions.
function ServiceLive({ status, tone }: { status: string; tone: "ok" | "fail" | "idle" | "busy" }) {
  const badge=useRef<HTMLSpanElement>(null);
  const previous=useRef(status);
  useLayoutEffect(() => {
    const node=badge.current;
    const changed=previous.current!==status;
    previous.current=status;
    if (!changed || !node || !canMove() || !node.animate) return;
    const row=node.closest(".service-item");
    const lag=row ? 46+Array.prototype.indexOf.call(row.parentElement!.children,row)*32 : 0;
    node.getAnimations().forEach(a=>a.cancel());
    node.animate([{opacity:0,transform:"translateY(2px) scale(.75)"},{opacity:1,transform:"none"}],
      {delay:lag+110,duration:316,fill:"backwards",easing:"cubic-bezier(.21,.6,.25,1)"});
  },[status]);
  return (
    <div className="svclive">
      <div className={`svclive__status svclive__status--${tone}`} role="status">
        <span ref={badge} className="service-symbol">
          <Sig kind={tone === "ok" ? "live" : tone === "busy" ? "sync" : tone === "fail" ? "danger" : status === "Без обхода" ? "direct" : status === "Готов к запуску" ? "ready" : /Ждём|видео|Подключ/.test(status) ? "wait" : "off"} />
        </span>
        <Phrase value={status} /></div>
    </div>
  );
}

function YoutubeDetails({ health, enabled, reading, domains }: {
  health: NetworkTuningView["health"]; enabled: boolean; reading: boolean; domains: string;
}) {
  const data = enabled && health?.fresh && health.phase !== "mobile_allowlist" ? health : undefined;
  const instruction = reading ? "Обновляем результаты…" :
    !data?.mediaObserved ? "Откройте видео на YouTube для проверки." :
    data.checkedAt ? "Проверено в " + new Date(data.checkedAt).toLocaleTimeString("ru") : "Результаты проверки";
  const method = data?.profile ? ytProfileName(data.profile) ?? data.profile : undefined;
  const hint = [method && "Способ обхода · " + method, domains].filter(Boolean).join("\n");
  return <>
    <p className="svc-instruction" data-tip={hint || undefined} tabIndex={hint ? 0 : undefined}>{instruction}</p>
    <dl className="svc-metrics svc-metrics--video">
      {youtubeChecks(health, enabled).map(({ target, check }) => (
        <div key={target}>
          <dt>{ytTargets[target]}</dt>
          <dd className={check && !check.ok && check.outcome !== "inconclusive" ? "svc-error" : undefined}>
            {!check ? "—" : check.ok ? check.ms + " мс" : ytCheckDetail(check)}
          </dd>
        </div>
      ))}
    </dl>
  </>;
}

function TelegramDetails({ state }: { state?: TelegramState }) {
  const active = state?.running ? state : undefined;
  return <dl className="svc-metrics">
    <div><dt>Соединений</dt><dd>{active?.active ?? "—"}</dd></div>
    <div><dt>Получено</dt><dd>{active ? traffic(active.bytesDown) : "—"}</dd></div>
    <div><dt>Отклик</dt><dd>{active && active.dialMs > 0 ? active.dialMs + " мс" : "—"}</dd></div>
  </dl>;
}

function DomainDetails({ groups }: { groups: TargetGroup[] }) {
  const info = domainInfo(groups);
  return <dl className="svc-facts">
    <div data-tip={info.domains || undefined} tabIndex={info.domains ? 0 : undefined}>
      <dt>Доменов</dt><dd>{info.count}</dd>
    </div>
    <div><dt>Способ обхода</dt><dd>{info.method}</dd></div>
  </dl>;
}

export function ServicesScreen({ state, onOpen, compact = false, journal, tuningData, refreshTuning, summary = false, edits }: {
  state: AppState | null; onOpen: (page: Page) => void; compact?: boolean; summary?: boolean; edits?: SessionEdits; journal?: () => void; tuningData?: NetworkTuningView; refreshTuning?: () => Promise<void>;
}) {
  const targets = usePoll<TargetGroup[]>(() => api.getTargets(), 4000);
  const [ips, setIPs] = useState<CustomIPs | null>(null);
  const [editing, setEditing] = useState(false);
  const [detailsId, setDetailsId] = useState<string | null>(null);
  const [ipError, setIPError] = useState("");
  useEffect(() => {
    if (summary) return;
    let disposed = false;
    api.getCustomIPs().then(v=>{ if (!disposed) {setIPs(v); setIPError("");} }).catch(e=>{ if (!disposed) setIPError(String(e)); });
    return () => { disposed=true; };
  }, [summary, edits?.revision]);
  const services = useMemo(() => groupServices(targets.value ?? []), [targets.value]);
  // Выключенные сервисы хранятся в параметрах подключения: движок не получает
  // их группы и не запускает их части.
  const off = edits?.off ?? servicesOff(loadOptions());
  const applied = state?.engine.options?.servicesOff;
  const removed = state?.ruGuard ?? [];
  const setService = (id: ServiceId, on: boolean) => {
    const next = on ? off.filter((x) => x !== id) : [...off.filter((x) => x !== id), id];
    edits?.save(next);
  };
  const isOn = (id: string) => !off.includes(id as ServiceId);
  const canToggle = (kind: ServiceKey): kind is "discord" | "youtube" | "instagram" => kind === "discord" || kind === "youtube" || kind === "instagram";
  const running = state?.engine?.phase === "running" || state?.engine?.phase === "starting";
  const live = state?.engine?.phase === "running";
  const telegram = state?.telegram;
  const tuning = usePoll<NetworkTuningView>(() => api.getNetworkTuning(loadOptions()), 3000, !compact);
  const health = (compact ? tuningData : tuning.value)?.health;
  const [reading, setReading] = useState(false);
  const refreshHealth = async () => {
    setReading(true);
    try { await (refreshTuning ?? tuning.refresh)(); }
    finally { setReading(false); }
  };
  const liveOf = (x: Service) => {
    const changed = (id: string) => applied !== undefined && applied.split(",").includes(id) === isOn(id);
    if (running && (changed(x.kind) || (x.kind === "discord" && changed("voice-warp"))))
      return <ServiceLive status="После переподключения" tone="busy" />;
    if (!isOn(x.kind)) return <ServiceLive status="Без обхода" tone="idle" />;
    if (state?.engine.phase === "starting" || state?.engine.phase === "stopping")
      return <ServiceLive status={running ? "Подключение" : "Отключение"} tone="busy" />;
    if (!live) return <ServiceLive status={state?.engine.phase === "failed" ? "Нет подключения" : "Готов к запуску"} tone="idle" />;
    if (health?.phase === "mobile_allowlist" && (x.kind === "youtube" || x.kind === "discord")) {
      return <ServiceLive status={ytPhases.mobile_allowlist} tone="fail" />;
    }
    if (x.kind === "youtube") {
      const probe = youtubeProbeStatus(health);
      if (probe) return <ServiceLive {...probe} />;
      const phase = health?.phase ?? "waiting";
      const tone = phase === "healthy" || phase === "recovered" ? "ok" : phase === "checking" || phase === "recovering" ? "busy" : phase === "unavailable" || phase === "network_down" || phase === "dns_error" || phase === "degraded" ? "fail" : "idle";
      return <ServiceLive status={phase === "awaiting_media" ? "Ждём видео" : ytPhases[phase] ?? "Проверка недоступна"} tone={tone} />;
    }
    return <ServiceLive status="Обход включён" tone="ok" />;
  };
  const telegramLive = () => {
    const phases: Record<string, string> = { stopped: "Прокси выключен", waiting: "Ждём Telegram", connecting: "Подключаемся", online: "Подключён", degraded: "Связь нестабильна" };
    const phase = telegram?.phase ?? "stopped";
    const tone = phase === "online" ? "ok" : phase === "connecting" ? "busy" : phase === "degraded" ? "fail" : "idle";
    return <ServiceLive status={phases[phase] ?? "Прокси выключен"} tone={tone} />;
  };
  const listed = services.filter(x => x.kind !== "telegram");
  // While targets load, keep the same stable shortcut rows. Custom groups
  // are always read from the engine and have no invented toggles.
  const entries = ipEntries(ips?.text ?? "");
  const shortcuts: Service[] = serviceKinds.filter(k => k.kind !== "telegram").map(k =>
    listed.find(x => x.kind === k.kind) ?? { ...k, id: k.kind, groups: [] });
  const rows: Service[] = [...(compact || !targets.value ? shortcuts : listed),
    { id: "telegram", name: "Telegram", kind: "telegram", groups: [], note: "" }];
  if (summary) return <div className="summary-grid">
    {[...shortcuts, rows[rows.length-1]].map(x => <div key={x.id}>
      <ServiceMark kind={x.kind} big /><div><strong>{x.name}</strong>
      {x.kind==="telegram" ? telegramLive() : liveOf(x)}</div>
    </div>)}
  </div>;
  const voice = <div className="svc-voice">
                      <span>Голосовая связь</span>
                      <div className="svc-voice__options" role="radiogroup" aria-label="Маршрут голоса Discord" aria-disabled={!isOn("discord")}>
                        {([false, true] as const).map((warp) => <label className="svc-voice__option" key={String(warp)}
                            data-tip={warp ? "Звонки и демонстрация экрана через WARP со следующего подключения" : "Звонки и демонстрация экрана напрямую со следующего подключения"}>
                          <input type="radio" name="discord-voice-route" checked={isOn("voice-warp") === warp} disabled={!isOn("discord")} onChange={() => setService("voice-warp", warp)} />
                          <span>{warp ? "WARP" : "Напрямую"}</span>
                        </label>)}
                      </div>
                    </div>;
  const guard = <div className="direct-card" tabIndex={0} data-tip={`Банки, Госуслуги, Яндекс, VK и зоны ${RU_ZONES.slice(0, 3).join(", ")} исключены заранее${removed.length ? `. Из config.json убрано: ${removed.join(", ")}` : ""}`}>
    <Icon name="shield" size={22} /><strong>Российские сервисы</strong><span>Напрямую, без обхода</span>
  </div>;
  const ipButton = <Button kind={compact ? "ghost" : "solid"} icon="plus" disabled={!ips || edits?.restoring}
    onClick={() => setEditing(true)}>{compact ? "Свои IP-адреса" : entries.length ? "Изменить список · " + entries.length : "Добавить"}</Button>;
  return <div className={compact ? "pr-quick" : "page-body pr-services"}>
    {compact ? <div className="home-label"><h2>Сервисы</h2><button onClick={() => onOpen("services")}>Все сервисы <Icon name="right" size={16} /></button></div>
      : <PageHead title="Сервисы" action={<Button icon="pulse" onClick={() => onOpen("diagnostics")}>Проверка связи</Button>} />}
    {targets.error && <Note tone="warn" icon="alert">{targets.error}</Note>}
    {ipError && <Note tone="warn" icon="alert">{ipError}</Note>}
    <div className="pr-services-grid">
      <div className="service-list">
        {rows.map(x => {
          const tg = x.kind === "telegram", expanded = detailsId === x.id;
          return <div className="service-item" key={x.id} data-kind={x.kind}>
            <div className="service-top">
              <button type="button" className="service-open" aria-expanded={expanded}
                data-tip={expanded ? "Свернуть подробности" : "Показать подробности"}
                onClick={() => setDetailsId(expanded ? null : x.id)}>
                <ServiceMark kind={x.kind} />
                <strong>{x.name}</strong>
                {tg ? telegramLive() : liveOf(x)}
                <Icon name="chevron" size={15} />
              </button>
              {canToggle(x.kind) ? <Toggle label={x.name} tip={(isOn(x.kind) ? "Отключить" : "Включить")+" обход для "+x.name} checked={isOn(x.kind)} disabled={edits?.restoring}
                onChange={v => canToggle(x.kind) && setService(x.kind, v)} /> :
                <div className="service-end">{tg && !compact && <button aria-label="Открыть настройки Telegram" data-tip="Открыть настройки Telegram" onClick={() => onOpen("telegram")}><Icon name="external" size={16} /></button>}</div>}
            </div>
            {!compact && x.kind === "discord" && voice}
            <Collapse open={expanded}><div className="service-details" data-service={x.kind}>
              {compact && x.kind === "discord" && voice}
              {tg && <TelegramDetails state={telegram} />}
              {x.kind === "youtube" && <YoutubeDetails health={health} enabled={live && isOn(x.kind)} reading={reading}
                domains={domainInfo(x.groups).domains} />}
              {x.kind === "instagram" && <DomainDetails groups={x.groups} />}
              {(x.kind === "discord" || x.kind === "other") && x.groups.length > 0 && <ul className="svcparts">
                {x.groups.map(group => <li key={group.name} tabIndex={expanded ? 0 : -1} data-tip={groupTip(group, live && isOn(x.kind))}>
                  <span>{discordParts[group.name] ?? group.name}</span>
                  {x.kind==="discord" && live && isOn(x.kind) ?
                    <small>{group.name==="discord_voice" ? (isOn("voice-warp") ? "WARP" : "Напрямую") : group.active || "Автоматически"}</small> :
                    <Sig kind={live && isOn(x.kind) ? "live" : "off"} />}
                </li>)}
              </ul>}
              <div className="service-links">
                {x.kind==="youtube" && <Button icon="refresh" disabled={reading} onClick={()=>void refreshHealth()} data-tip="Обновить результаты проверки YouTube">{reading ? "Обновляем…" : "Проверить снова"}</Button>}
                <Button kind="ghost" icon="external" onClick={() => onOpen(tg ? "telegram" : "diagnostics")}>{tg ? "Открыть Telegram" : "Проверка связи"}</Button>
              </div>
            </div></Collapse>
          </div>;
        })}
      </div>
      {compact ? <div className="quick-foot">{ipButton}<Button kind="ghost" onClick={journal}><svg width="16" height="16" viewBox="0 0 16 16" stroke="currentColor" fill="none" strokeLinecap="round" strokeWidth="1.25" aria-hidden="true"><path d="M2 4h12M2 8h12M2 12h8" /></svg>Журнал</Button></div> :
        <div className="pr-side"><section className="ipcard"><h2>Свои IP-адреса</h2><p>Для игр и приложений</p>
          <div className="layers" aria-hidden="true"><i /><i /><i><svg width="48" height="48" viewBox="0 0 24 24" fill="none"><circle cx="12" cy="12" r="10"/><path d="M2 12h20M12 2C6 7 6 17 12 22M12 2C18 7 18 17 12 22"/></svg></i></div>
          {ipButton}</section>{guard}</div>}
    </div>
    <Dialog open={editing} onClose={() => setEditing(false)} title="Свои IP-адреса" icon="plus">
      <CustomIPEditor running={running} initial={ips} onClose={v => { if (v) { edits?.remember(ips, v); setIPs(v); } setEditing(false); }} />
    </Dialog>
  </div>;
}

/* Свои IP и подсети: обход по адресу назначения. */
function CustomIPEditor({ running, initial, onClose }: { running: boolean; initial: CustomIPs | null; onClose: (saved?: CustomIPs) => void }) {
  const field = useRef<HTMLTextAreaElement>(null);
  const [text, setText] = useState(initial?.text ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => { if (error && !busy) field.current?.focus(); }, [error, busy]);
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
      <p className="ipeditor__hint">По одному адресу или подсети в строке. Можно добавить IPv4 и IPv6. Комментарии начинаются с #.</p>
      <textarea ref={field} className="field field--area mono" aria-label="Свои IP-адреса и подсети" spellCheck={false} rows={9} value={text} disabled={busy} data-autofocus
        placeholder={"# комментарий\n203.0.113.7\n203.0.113.0/24\n2001:db8::/48"} onChange={(e) => { setText(e.target.value); setError(""); }} />
      {error ? <Note tone="warn" icon="alert">{error}</Note> : <small>{running ? "Изменения вступят в силу после переподключения." : "Изменения вступят в силу при запуске обхода."}</small>}
      <div className="dialog-foot">
        <Button kind="ghost" disabled={busy} onClick={() => onClose()}>Отмена</Button>
        <Button kind="solid" disabled={busy || text === (initial?.text ?? "")} onClick={() => void save()}>{busy ? "Сохраняем…" : "Сохранить"}</Button>
      </div>
    </Glass>
  );
}

/* ═════════════ Игры ═════════════ */
const gameDefaults: GameFilterSettings = { adaptive: true, mode: "auto", protocol: "both", executables: [], onDemand: true };
const gameModes = [
  { id: "auto", label: "Авто", hint: "Усиливать обход, если игра не отвечает" },
  { id: "gentle", label: "Мягко", hint: "Минимальное вмешательство" },
  { id: "balanced", label: "Средне", hint: "Перекрытие первого пакета" },
  { id: "strong", label: "Сильно", hint: "Ложный пакет + перекрытие" },
];
const protocols = [{ id: "both", label: "TCP + UDP" }, { id: "tcp", label: "TCP" }, { id: "udp", label: "UDP" }];

export function GamesScreen({ onNavigate, onHint }: { onHint?: (text:string)=>void; onNavigate: (p: Page) => void }) {
  const poll = usePoll<GameFilterView>(() => api.getGameFilter(), 1500);
  const view = poll.value;
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const settings: GameFilterSettings = { ...gameDefaults, ...(view?.settings ?? {}) };
  if (settings.mode === "off") settings.mode = "auto";
  const active = Boolean(view?.engineRunning && view.activeMode !== "off");
  const armed = Boolean(view?.armed);
  const on = active || armed;
  const status = gameStatus(view, busy, poll.error);
  const note = poll.error ? "" : gameConnectionNote(view);
  const anyGame = settings.executables.length > 0;
  useEffect(() => {
    onHint?.(!anyGame ? "" : on ? "Игровой режим включён" : "Можно включить обход");
    return () => onHint?.("");
  }, [anyGame,on,onHint]);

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
  const [procs, setProcs] = useState<GameProcess[] | null>(null);
  const [query, setQuery] = useState("");
  const loadProcs = async () => {
    try { setProcs(await api.listGameProcesses()); }
    catch (e) { setProcs(null); setError(String(e)); }
  };
  const pick = async (path: string) => {
    if (settings.executables.some((p) => p.toLowerCase() === path.toLowerCase())) return;
    await persist({ executables: [...settings.executables, path] }, on);
  };
  const found = (procs ?? []).filter((p) => !settings.executables.some((e) => e.toLowerCase() === p.path.toLowerCase())
    && (p.name + " " + p.path).toLowerCase().includes(query.trim().toLowerCase()));
  const shown = error || poll.error || view?.error || "";

  return (
    <div className="page-body">
      <PageHead title="Игры" action={<Button kind="solid" icon="power" disabled={!view || busy || (!on && !anyGame)} onClick={() => void toggle()}>{busy ? "Подождите…" : on ? "Выключить" : "Включить"}</Button>} />
      {shown && <Note tone="warn" icon="alert">{shown}{shown.toLowerCase().includes("windivert") && <> <button type="button" className="link" onClick={() => onNavigate("diagnostics")}>Проверить драйвер</button></>}</Note>}

      <Glass className="card">
        <header className="card-head"><span className="kicker">Выбранные игры <small>{settings.executables.length} / 16</small></span>
          <Button icon="plus" disabled={!view || busy || settings.executables.length >= 16} onClick={() => { setQuery(""); setProcs([]); void loadProcs(); }}>Добавить игру</Button>
        </header>
        {!anyGame && <Note icon="info">Запустите игру и выберите её из списка запущенных программ или укажите .exe. Обход затронет и запущенные из него игры.</Note>}
        {settings.executables.map((path) => (
          <Row key={path} title={<span className="game-title" data-tip={path}><Icon name="game" size={20} />{fileName(path)}</span>}><Button kind="ghost" icon="trash" aria-label={`Убрать ${fileName(path)}`} disabled={busy} onClick={() => void persist({ executables: settings.executables.filter((p) => p !== path) }, on)} /></Row>
        ))}
        <Dialog open={!!procs} onClose={() => setProcs(null)} title="Добавить игру" icon="game">
          <div className="card__foot"><Button icon="plus" disabled={!view || busy || settings.executables.length >= 16} onClick={() => { setProcs(null); void add(); }}>Указать файл</Button><small>Без браузеров, магазинов и системных программ</small></div>
          {procs && <div className="procs">
          <div className="procs__bar"><input className="procs__search" type="search" data-autofocus placeholder="Поиск по имени, например albion" value={query} onChange={(e) => setQuery(e.target.value)} aria-label="Поиск запущенной программы" /><Button kind="ghost" onClick={() => void loadProcs()}>Обновить</Button></div>
          <div className="procs__list">
            {found.map((p) => <button type="button" key={p.path} className="procs__item" disabled={busy || settings.executables.length >= 16} onClick={() => { setProcs(null); void pick(p.path); }}><strong>{p.name}</strong><span className="path">{p.path}</span></button>)}
            {found.length === 0 && <small className="procs__empty">{procs.length === 0 ? "Запущенных программ не найдено. Запустите игру и нажмите «Обновить»." : "Ничего не найдено. Запустите игру и нажмите «Обновить»."}</small>}
          </div>
          </div>}
        </Dialog>
      </Glass>

      <Glass className="card game-settings">
        <Row title="Только пока игра запущена" ><Toggle label="Только пока игра запущена" checked={!!settings.onDemand} disabled={!view || busy} onChange={(v) => void persist({ onDemand: v }, on)} /></Row>
        <Row title={<span data-tip={gameModes.find((m) => m.id === settings.mode)?.hint}>Сила обхода</span>}><Segmented label="Сила обхода" value={settings.mode} options={gameModes} disabled={!view || busy} onChange={(mode) => void persist({ mode }, on)} /></Row>
        <Row title="Тип соединения"><Segmented label="Игровые протоколы" value={settings.protocol} options={protocols} disabled={!view || busy} onChange={(protocol) => void persist({ protocol }, on)} /></Row>
      </Glass>

      <Glass className="card motif playzone">
        <div className="art" aria-hidden="true">{keys}</div>
        <header className="card-head" data-tip={active && note ? note : settings.onDemand ? "Включается с игрой, выключается после выхода" : "Работает до выключения"}>
          <span className="kicker">Активность</span><Badge tone={poll.error || view?.error ? "warning" : active ? "success" : armed ? "accent" : "neutral"}>{status}</Badge>
        </header>
        <div className="hello">
          <div><strong><Ticker value={view?.stats.connections ?? 0} /></strong><span>{view?.stats.tunnel ? "через маршрут" : "соединений"}</span></div>
          <div><strong><Ticker value={view?.stats.udp ?? 0} /></strong><span>UDP</span></div>
          <div><strong><Ticker value={view?.stats.tlsApplied ?? 0} /></strong><span>TLS</span></div>
          <div className={(view?.stats.errors ?? 0) > 0 ? "hello--warn" : ""}><strong><Ticker value={view?.stats.errors ?? 0} /></strong><span>ошибок</span></div>
        </div>
        {view?.stats.tunnel && <Note>Получено {traffic(view.stats.tunnelReceived ?? 0)} · отправлено {traffic(view.stats.tunnelSent ?? 0)}</Note>}
        {active && note && <Note icon="info">{note}</Note>}
      </Glass>

    </div>
  );
}

/* ═════════════ Telegram ═════════════ */
const routeLabels: Record<string, string> = { untested: "Не проверен", checking: "Проверка", verified: "Telegram ответил", opened: "Канал открыт", cooldown: "Пауза после сбоя", failed: "Нет ответа" };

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
    try { await fn(); } catch (e) { setNotice(errorText(e)); } finally { setBusy(false); onRefresh(); }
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
  const chart = speedChart(state?.speeds ?? []);
  const scale = Math.max(chart.up.scale,chart.down.scale);
  const points = (lane: typeof chart.up) => lane.points.split(" ").map(pair => {
    const [x,y] = pair.split(",").map(Number);
    return x+","+ (104-(104-y)*lane.scale/scale);
  }).join(" ");
  const down = chart.count>1 ? points(chart.down) : "";
  const waiting = state?.running && state.phase==="waiting";
  const activity = telegramActivity(state);
  const details = <>
        {state?.running && <div className="inline">
          <Button kind="solid" icon="external" disabled={busy} onClick={() => void run(() => api.openTelegramProxy())}>Подключить в Telegram</Button>
          <Button icon="copy" disabled={busy || !state.link} onClick={() => void copy()}>Скопировать ссылку</Button>
        </div>}
  </>;
  return (
    <div className="page-body">
      <PageHead title="Telegram"
        action={<Button kind="solid" icon="power" disabled={busy || !state} onClick={() => void toggle()}>{busy ? "Подождите…" : state?.running ? "Выключить Telegram" : "Включить Telegram"}</Button>} />
      {notice && <Note icon="info">{notice}</Note>}
      {!state?.running && state?.error && <Note tone="warn" icon="alert">{state.error}</Note>}
      <Glass className="card telegram-card">
        <div className="motif air">
          <div className="art" aria-hidden="true">{plane}</div>
          <Badge tone={badge.tone}>{state?.phase==="online" ? "Подключён" : badge.label}</Badge>
          <h2>Сообщения и звонки</h2>
          <div className="speed-readout">
            <span>↓ Приём <b>{traffic(chart.current?.down ?? 0)}/с</b></span>
            <span>↑ Отдача <b>{traffic(chart.current?.up ?? 0)}/с</b></span>
            <span>Отклик <b>{state?.dialMs ? state.dialMs+" мс" : "—"}</b></span>
          </div>
        </div>
        <div className="traffic-plot" data-tip="Скорость Telegram за последние две минуты">
          <svg viewBox="0 0 600 104" role="img" aria-label="Приём и отдача за две минуты">
            <defs><linearGradient id="rx" x2="1" y2="1"><stop stopColor="#279cff" stopOpacity=".33"/><stop offset="1" stopColor="#279cff" stopOpacity=".025"/></linearGradient></defs>
            <path d="M0 34h600M0 60h600M0 86h600" stroke="currentColor" opacity=".23" strokeDasharray="2 6" />
            {down && <>
              <polygon points={down.split(",")[0]+",104 "+down+" 600,104"} fill="url(#rx)"/>
              <polyline pathLength="1" points={down} fill="none" stroke="#4089ff" strokeWidth="2"/>
              <polyline pathLength="1" points={points(chart.up)} fill="none" stroke="#ff8035" strokeWidth="2"/>
            </>}
          </svg>
          {!down && <small>{state?.running ? "Измеряем скорость…" : "Включите Telegram"}</small>}
        </div>
        <div className="hello">
          <div><strong><Ticker value={state?.active ?? 0} /></strong><span>Соединений</span></div>
          <div><strong>{traffic(state?.bytesDown ?? 0)}</strong><span>получено</span></div>
          <div><strong>{traffic(state?.bytesUp ?? 0)}</strong><span>отправлено</span></div>
          <div className={(state?.failures ?? 0) > 0 ? "hello--warn" : ""}><strong><Ticker value={state?.failures ?? 0} /></strong><span>ошибок</span></div>
        </div>
        {waiting && <><Note>Подтвердите прокси в Telegram. Статус обновится после обмена данными.</Note>{details}</>}
      </Glass>
      <div className="tool-list">
      <Disclosure icon="settings" title="Параметры подключения">
        <p className="lead">{state?.route || (state?.running ? "Локальный прокси готов" : "Подключение выключено")}</p>
        {!waiting && details}
        <Row title="Локальный порт" note="Для изменения выключите Telegram"><input className="field field--num" type="number" min={1024} max={65535} aria-label="Локальный порт" value={port ?? state?.port ?? 17655} disabled={state?.running || busy} onChange={(e) => setPort(e.target.value)} /></Row>
        <Row title="Запасные серверы" note="Если прямое подключение недоступно"><Toggle label="Запасные серверы" checked={community ?? state?.community ?? true} disabled={state?.running || busy} onChange={setCommunity} /></Row>
      </Disclosure>
      <Disclosure icon="route" title="Маршруты">
        <div className="inline"><Button kind="ghost" icon="refresh" disabled={checking} onClick={() => void check()}>{checking ? "Проверяем…" : "Проверить резерв"}</Button></div>
        {list.length === 0 && <p className="empty">Запустите проверку подключений</p>}
        <div className="routes">{list.map((r) => (
          <div className="route" key={r.id}>
            <div><strong>{r.host}</strong><small>{r.kind}{r.checkedAt ? ` · ${new Date(r.checkedAt).toLocaleTimeString("ru", { hour: "2-digit", minute: "2-digit" })}` : ""}{r.reason && (r.status === "failed" || r.status === "cooldown") ? ` · ${r.reason}` : ""}</small></div>
            <span className="mono">{r.latencyMs > 0 ? `${r.latencyMs} мс` : "—"}</span>
            <Badge tone={r.status === "verified" ? "success" : r.status === "failed" || r.status === "cooldown" ? "warning" : "neutral"}>{routeLabels[r.status] || "Не проверен"}</Badge>
          </div>
        ))}</div>
      </Disclosure>

      <Disclosure icon="pulse" title="Журнал Telegram">
        <dl className="svc-facts tg-overview">
          <div><dt>Соединений за сессию</dt><dd>{state?.connections ?? "—"}</dd></div>
          <div><dt>Последние данные</dt><dd>{activity.last}</dd></div>
          <div><dt>Обмен данными</dt><dd>{activity.exchange}</dd></div>
        </dl>
      </Disclosure>
      <Disclosure icon="pulse" title="График и события" className="tg-diagnostics">
        <SpeedGraph samples={state?.speeds} running={!!state?.running} />
        <DisconnectJournalPanel disconnects={state?.disconnects} switches={state?.switches} />
        <Disclosure title="События Telegram" icon="pulse">
          <Feed logs={state?.logs ?? []} />
        </Disclosure>
      </Disclosure>
      </div>
    </div>
  );
}

/* ═════════════ Диагностика ═════════════ */

const verdictBadge: Record<string, [Tone, string]> = { ok: ["success", "Работает"], fail: ["warning", "Сбой"], unknown: ["neutral", "Не проверено"], off: ["neutral", "Выключен"] };

export function DiagnosticsScreen({ state, onHint }: { state: AppState | null; onHint?: (text:string)=>void }) {
  const logs = useMemo(() => connectionLogs(state), [state]);
  const hello = state?.engine.phase === "running" ? state.engine.hello : undefined;
  const [items, setItems] = useState<DiagnosticItem[]>([]);
  const [open, setOpen] = useState<string | null>(null);
  const [verdicts, setVerdicts] = useState<ProblemVerdict[] | null>(null);
  const [busy, setBusy] = useState<"" | "check" | "save" | "copy" | "send">("");
  const [notice, setNotice] = useState("");
  const [canSend, setCanSend] = useState(false);
  const [attempt, setAttempt] = useState<"idle" | "running" | "complete" | "error">("idle");
  const hasResults = !!verdicts?.length;
  const failed = verdicts?.filter((v) => v.status === "fail").length ?? 0;
  const checked = verdicts?.filter((v) => v.status === "ok" || v.status === "fail").length ?? 0;
  const incomplete = !checked || !!verdicts?.some((v) => !["ok", "fail", "off"].includes(v.status));
  const summary: [Tone, string] = failed ? ["warning", `Сбоев: ${failed}`]
    : !checked ? ["neutral", verdicts?.length ? "Нет проверенных сервисов" : "Нет результатов"]
    : incomplete ? ["neutral", "Проверка неполная"] : ["success", "Сбоев нет"];
  useEffect(() => {
    onHint?.(attempt === "running" ? "Проверяем связь…" : attempt === "error" ? "Проверка не завершилась"
      : attempt === "complete" ? incomplete ? "Проверка неполная" : "Проверка завершена" : "");
    return () => onHint?.("");
  }, [attempt,incomplete,onHint]);
  const load = async () => { try { setItems(await api.getDiagnostics()); } catch (e) { setNotice(String(e)); } };
  useEffect(() => { void load(); void api.getErrorReports().then((r) => setCanSend(r.available)).catch(() => {}); }, []);
  const run = async (kind: "check" | "save" | "copy" | "send", fn: () => Promise<void>) => {
    setBusy(kind);
    setNotice("");
    if (kind === "check") { setVerdicts(null); setAttempt("running"); }
    try {
      await fn();
      if (kind === "check") setAttempt("complete");
    } catch (e) {
      if (kind === "check") { setVerdicts(null); setAttempt("error"); }
      setNotice(String(e));
    } finally { setBusy(""); }
  };
  return (
    <div className="page-body">
      <PageHead title="Проверка связи"
        action={<Button kind="solid" icon="pulse" disabled={busy !== ""} onClick={() => void run("check", async () => { setVerdicts(await api.runProblemCheck()); await load(); })}>{busy === "check" ? "Проверяем…" : "Начать проверку"}</Button>} />
      <Glass className="card verdicts" aria-busy={busy === "check"}>
        <header className="card-head"><span className="kicker">Состояние сервисов</span>{!verdicts && <small>{attempt === "running" ? "Проверяем связь…" : attempt === "error" ? "Проверка не завершилась" : "За текущую сессию"}</small>}{verdicts && <Badge tone={summary[0]}>{summary[1]}</Badge>}</header>
        {attempt === "idle" && <ServicesScreen state={state} onOpen={()=>{}} summary />}
        {verdicts?.map((v, i) => {
          const [tone, label] = verdictBadge[v.status] ?? verdictBadge.unknown;
          return <div className="verdict" key={v.id} style={{ animationDelay: `${i * 50}ms` }}><strong>{v.name}</strong><span>{v.text}</span><Badge tone={busy === "check" ? "accent" : tone} pulse={busy === "check"}>{busy === "check" ? "Проверяем" : label}</Badge></div>;
        })}
      </Glass>
      <Glass className="card report-card">
        <header className="card-head"><span className="kicker">Отчёт</span>
        <div className="inline">
          <Button icon="download" disabled={!hasResults || busy !== ""} onClick={() => void run("save", async () => { const path = await api.saveProblemReport(); if (path) setNotice(`Отчёт сохранён: ${fileName(path)}`); })}>{busy === "save" ? "Сохраняем…" : "Сохранить отчёт"}</Button>
          <Button icon="copy" disabled={!hasResults || busy !== ""} onClick={() => void run("copy", async () => { await api.copyProblemReport(); setNotice("Отчёт скопирован в буфер обмена"); })}>Скопировать</Button>
          {hasResults && canSend && <Button kind="ghost" icon="up" data-tip="Отправить разработчику отчёт с журналом и результатами проверок" disabled={busy !== ""} onClick={() => void run("send", async () => { await api.sendErrorReport(); setNotice("Отчёт отправлен"); })}>Отправить</Button>}
        </div></header>
        <p>{!hasResults && "Сначала запустите проверку. "}В отчёте есть адреса серверов. Проверьте его перед отправкой.</p>
      </Glass>
      {notice && <Note icon="info">{notice}</Note>}
      <div className="tool-list">
      <Disclosure icon="pulse" title="Журнал подключения">
        {hello && (
          <div className="hello">
            <div><strong><Ticker value={hello.complete} /></strong><span>целых</span></div>
            <div><strong><Ticker value={hello.assembled} /></strong><span>собрано</span></div>
            <div className={hello.skipped > 0 ? "hello--warn" : ""}><strong><Ticker value={hello.skipped} /></strong><span>пропущено</span></div>
            <div><strong><Ticker value={hello.retransmits} /></strong><span>повторов</span></div>
          </div>
        )}
        {hello?.reasons && <Note>Причины пропусков: {hello.reasons}</Note>}
        <Feed logs={logs} onSave={api.saveLogReport} onCopy={api.copyLogReport} />
      </Disclosure>
      <Disclosure icon="settings" title="Диагностика системы">
        {items.map((item) => (
          <div className={`diag${open === item.name ? " diag--open" : ""}`} key={item.name}>
            <button type="button" aria-expanded={open === item.name} onClick={() => setOpen(open === item.name ? null : item.name)}><span>{item.name}</span><Badge tone={item.tone}>{item.status}</Badge><Icon name="chevron" size={14} className="diag__chev" /></button>
            <Collapse open={open === item.name}><p>{item.detail}</p></Collapse>
          </div>
        ))}
        {!items.length && <p className="empty">Загрузка…</p>}
      </Disclosure>
      </div>
    </div>
  );
}

/* ═════════════ Настройки ═════════════ */
const ytProfiles: Record<string, string> = { current: "Базовый способ", "media-sld": "Защита видеоподключений", "split-sld": "Разделение домена", "badsum-split": "Ложная контрольная сумма", "fake-sld": "Защита домена", split: "Разделение соединения", "split-forward": "Совместимый способ", overlap: "Альтернативный способ", "fake-forward": "Совместимая защита", "fake-split": "Дополнительная защита", "fake-overlap": "Альтернативная защита" };
const ytProfileName = (name: string = ""): string | undefined => ytProfiles[name] ?? (name.startsWith("evo-") ? "Выведенный способ" : undefined);
const ytPhases: Record<string, string> = { waiting: "Готовимся к проверке", awaiting_media: "Откройте видео для проверки", stopped: "Включите обход", disabled: "YouTube исключён из обхода", checking: "Проверяем соединение", healthy: "Проверенные адреса доступны", degraded: "Перепроверяем сбой", recovering: "Подбираем подключение", recovered: "Подключение восстановлено", network_down: "Проверьте интернет", dns_error: "Адрес не найден — проверим снова", inconclusive: "Проверка не дала результата — повторим", mobile_allowlist: "Похоже на режим белых списков: российские сайты отвечают, внешние недоступны. Автоподбор приостановлен.", unavailable: "Нет подключения — попробуем снова" };
const ytTargets: Record<string, string> = { site: "Сайт", image: "Превью", media_transport: "Видео" };
const ytStages: Record<string, string> = { dns: "ошибка DNS", tcp: "нет соединения", udp: "нет ответа UDP", tls: "сбой TLS", http: "не прошла проверка HTTP", transfer: "сбой передачи данных" };
const ytDNS: Record<string, string> = { not_found: "адрес не найден", timeout: "DNS не ответил", error: "ошибка DNS" };
function ytCheckDetail(c: {stage: string; dns?: string; outcome?: string; reason?: string}) {
  if (c.reason === "strategy_not_applied") return "стратегия не применена";
  if (c.reason === "timeout" && c.stage !== "dns") return "истекло время ожидания";
  return ytDNS[c.dns ?? ""] ?? ytStages[c.stage] ?? (c.outcome === "inconclusive" ? "не проверено" : "сбой");
}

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
    let delay = 2500;
    const poll = async () => {
      try {
        const state = await api.pollReportTelegram();
        if (!active) return;
        setError("");
        setLink(state);
        delay = 2500;
      } catch (e) {
        const state = await api.getReportTelegram().catch(() => null);
        if (!active) return;
        setError(String(e));
        if (state) setLink(state);
        delay = 5000;
      }
    };
    const loop = startVisibleLoop(poll, () => delay);
    return () => { active = false; loop.stop(); };
  }, [link.pending, busy]);
  const change = async (action: () => Promise<ReportTelegramState>) => {
    setBusy(true);
    setError("");
    try { setLink(await action()); } catch (e) { setError(String(e)); }
    finally { setBusy(false); }
  };
  return <>
    <div className="setrow">
      <div><strong data-tip="Подписывать отчёты своим именем">Telegram для отчётов</strong>{(link.name || link.pending) && <small role="status">{link.name || "Нажмите Start в Telegram"}</small>}</div>
      {link.name ? <Button kind="ghost" disabled={busy} onClick={() => void change(api.unlinkReportTelegram)}>Отвязать</Button>
        : link.pending ? <Button kind="ghost" disabled={busy} onClick={() => void change(api.unlinkReportTelegram)}>Отменить</Button>
        : <Button kind="ghost" disabled={busy} onClick={() => void change(api.startReportTelegram)}>Привязать</Button>}
    </div>
    {error && <p role="alert" className="settings__note">{error}</p>}
  </>;
}

export function SettingsScreen({ motion, startup, onMotion, onStartup, baseDir, theme, onTheme }: { motion: boolean; startup: boolean; onMotion: (v: boolean) => void; onStartup: (v: boolean) => void; baseDir?: string; theme?: Theme; onTheme?: (t: Theme, source: HTMLElement) => void }) {
  const tuning = usePoll<NetworkTuningView>(() => api.getNetworkTuning(loadOptions()), 1500);
  const [auto, setAuto] = useState(false);
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState("");
  const [reports, setReports] = useState<ErrorReportsState | null>(null);
  const [removing, setRemoving] = useState(false);
  const [presence, setPresence] = useState<DiscordPresenceState | null>(null);
  const [relearning, setRelearning] = useState(false);
  const [notice, setNotice] = useState("");
  useEffect(() => { void api.getErrorReports().then(setReports).catch(() => {}); }, []);
  useEffect(() => { void api.getDiscordPresence().then(setPresence).catch(() => {}); }, []);
  useEffect(() => { let alive = true; void api.getAutoStart().then((v) => { if (alive) setAuto(v); }).catch((e) => { if (alive) setError(String(e)); }).finally(() => { if (alive) setBusy(false); }); return () => { alive = false; }; }, []);
  const change = async (fn: () => Promise<void>) => { setBusy(true); setError(""); try { await fn(); } catch (e) { setError(String(e)); } finally { setBusy(false); } };
  const health = tuning.value?.health;
  const probe = youtubeProbeStatus(health);
  const phase = probe?.tone === "ok" ? "healthy" : probe?.tone === "fail" ? "degraded" : health?.phase ?? "waiting";
  const tone: Tone = phase === "healthy" || phase === "recovered" ? "success" : phase === "unavailable" || phase === "network_down" || phase === "dns_error" || phase === "degraded" || phase === "mobile_allowlist" ? "warning" : "neutral";
  const themes: { id: Theme; label: string }[] = [{ id: "light", label: "Светлая" }, { id: "black", label: "Тёмная" }];
  return (
    <div className="page-body settings">
      <PageHead title="Настройки" />
      <div className="setgrid">
        <section className="settile settile--wide settile--look" aria-label="Оформление">
          <div className="settile__col">
            <span className="settile__kicker">Оформление</span>
            <div className="themes" role="radiogroup" aria-label="Тема">
              {themes.map((t, i) => (
                <button key={t.id} type="button" role="radio" aria-checked={theme === t.id} tabIndex={theme === t.id ? 0 : -1} className={`theme theme--${t.id}`}
                  onClick={e => onTheme?.(t.id, e.currentTarget)}
                  onKeyDown={e => {
                    let next = -1;
                    if (e.key === "ArrowRight" || e.key === "ArrowDown") next = (i + 1) % themes.length;
                    else if (e.key === "ArrowLeft" || e.key === "ArrowUp") next = (i - 1 + themes.length) % themes.length;
                    else if (e.key === "Home") next = 0;
                    else if (e.key === "End") next = themes.length - 1;
                    if (next < 0) return;
                    e.preventDefault();
                    const btn = e.currentTarget.parentElement?.querySelectorAll<HTMLButtonElement>("button[role='radio']")[next];
                    if (btn) { onTheme?.(themes[next].id, btn); btn.focus(); }
                  }}>
                  <svg width="14" height="14" aria-hidden="true" viewBox="0 0 24 24" stroke="currentColor" strokeWidth="1.7" fill="none" strokeLinecap="round">{t.id==="light"?<><circle cx="12" cy="12" r="5"/><path d="M12 1V3M12 21V23M1 12H3M21 12H23M4 4L5.5 5.5M18.5 18.5L20 20M4 20L5.5 18.5M18.5 5.5L20 4"/></>:<path d="M21 14A9 9 0 0 1 10 3A9 9 0 1 0 21 14Z"/>}</svg>
                  <span className="theme__label">{t.label}</span>
                </button>
              ))}
            </div>
          </div>
          <div className="settile__col settile__col--rows">
            <div className="setrow"><div><strong>Анимации</strong></div><Toggle label="Анимации" tip="Движение Ви, подсветки и переходы" checked={motion} onChange={onMotion} /></div>
            <div className="setrow" data-tip="Со следующего запуска"><div><strong>Заставка</strong></div><Toggle label="Заставка" tip="Показывать оранжевую полосу при запуске" checked={startup} onChange={onStartup} /></div>
          </div>
        </section>
        <UpdateTile />
        <section className="settile settile--wide" aria-label="Связь">
          <header className="settile__head"><span className="settile__kicker"><BrandLogo name="youtube" size={23} />YouTube</span><Badge tone={tone} pulse={phase === "checking" || phase === "recovering"}>Автоматически</Badge></header>
          <strong className="settile__lead" tabIndex={0} data-tip={health?.fresh && phase !== "mobile_allowlist" ? [
            health.checkedAt ? `Проверено в ${new Date(health.checkedAt).toLocaleTimeString("ru", { hour:"2-digit", minute:"2-digit" })}` : "Проверяем…",
            ytProfileName(health.profile) ?? "Способ проверяется", `Замен: ${health.switches ?? 0}`, `Откатов: ${health.rollbacks ?? 0}`,
          ].join(" · ") : undefined}>{probe?.status ?? ytPhases[phase] ?? "Проверка недоступна"}</strong>
          {health?.fresh && health.checks.length > 0 && <div className="checks">{health.checks.map((c) => {
            const waitingMedia = c.target === "media_transport" && !health.mediaObserved;
            return <span key={c.target} className={`check check--${waitingMedia || c.outcome === "inconclusive" ? "idle" : c.ok ? "ok" : "fail"}`}><strong><Sig kind={waitingMedia ? "wait" : c.ok ? "done" : "danger"} />{ytTargets[c.target] ?? "Проверка"}</strong><small>{waitingMedia ? "ждём видео" : c.ok ? `${c.ms} мс` : ytCheckDetail(c)}</small></span>;
          })}</div>}
          <button type="button" className="settile__folder" disabled={busy} data-tip="Стереть способы обхода, выученные в этой сети, и подобрать их заново. Настройки, WARP и другие сети не затрагиваются" onClick={() => { setNotice(""); setRelearning(true); }}><Icon name="refresh" size={15} />Подобрать заново для этой сети</button>
        </section>
        <section className="settile telegram-pref">
          <span className="settile__kicker">Telegram</span>
          <div className="settile__foot" data-tip="Сохранять проверенные подключения для следующего запуска Telegram">
            <span className="settile__label">Помнить подключения</span>
            <Toggle label="Помнить подключения Telegram" checked={tuning.value?.telegram ?? true} disabled={!tuning.value || busy} onChange={(v) => void change(async () => { await api.setNetworkTuningSettings(true, v); await tuning.refresh(); })} />
          </div>
        </section>
        <section className="settile" aria-label="Система" aria-busy={busy}>
          <span className="settile__kicker">Система</span>
          {!isMac && <div className="setrow" data-tip="Запускать Evasion после входа и сразу подключаться"><strong>Запуск с Windows</strong><Toggle label="Запуск с Windows" checked={auto} disabled={busy} onChange={(v) => void change(async () => { await api.setAutoStart(v, loadOptions()); setAuto(await api.getAutoStart()); })} /></div>}
          {presence && <div className="setrow" data-tip="По желанию: пока приложение работает, в профиле Discord виден нейтральный статус «Активно» с таймером"><strong>Статус в Discord</strong><Toggle label="Статус в Discord" checked={presence.enabled} disabled={busy} onChange={(v) => void change(async () => setPresence(await api.setDiscordPresence(v)))} /></div>}
          {reports?.available && <div className="setrow" data-tip="Если обход не помогает или приложение падает, отправлять разработчику отчёт с журналом. IP-адреса, ключи и личные пути вырезаются."><strong>Отчёты об ошибках</strong><Toggle label="Отправлять отчёты об ошибках" checked={reports.enabled} disabled={busy} onChange={(v) => void change(async () => setReports(await api.setErrorReports(v)))} /></div>}
          {reports?.available && <ReportTelegramRow />}
          <button type="button" className="settile__folder" data-tip={baseDir || "%LOCALAPPDATA%\\Evasion"} onClick={() => void api.openDataFolder()}><Icon name="folder" size={15} />Папка данных</button>
          {!isMac && <button type="button" className="settile__folder settile__folder--danger" data-tip="Остановить обход, убрать все изменения в системе и удалить программу" onClick={() => setRemoving(true)}><Icon name="trash" size={15} />Удалить Evasion</button>}
        </section>
      </div>
      {(error || tuning.error) && <Note tone="warn" icon="alert">{error || tuning.error}</Note>}
      {notice && !error && <Note icon="refresh">{notice}</Note>}
      <Dialog open={relearning} onClose={() => setRelearning(false)} icon="refresh" title="Подобрать заново?" text="Способы обхода, выученные в этой сети для Discord, YouTube, Telegram и Instagram, будут стёрты. Если обход включён, он перезапустится и подберёт их заново; первые минуты возможны срывы."><Button kind="ghost" data-autofocus onClick={() => setRelearning(false)}>Отмена</Button><Button kind="solid" onClick={() => { setRelearning(false); void change(async () => { setNotice(await api.relearnNetwork()); await tuning.refresh(); }); }}>Подобрать</Button></Dialog>
      <Dialog open={removing} onClose={() => setRemoving(false)} icon="power" title="Удалить Evasion?" text="Обход остановится, правки hosts и автозапуск будут сняты, папка данных, драйвер и сам Evasion.exe удалятся. Настройки не сохранятся."><Button kind="ghost" data-autofocus onClick={() => setRemoving(false)}>Отмена</Button><Button kind="solid" onClick={() => { setRemoving(false); void change(() => api.uninstall()); }}>Удалить</Button></Dialog>
    </div>
  );
}
