import type { SessionEdits } from "../SessionEdits";
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { api, type EnginePhase, type NetworkTuningView, type StartOptions } from "../api";
import type { EngineController } from "../useEngine";
import { loadOptions, useConnectionOptions, readPreference, savePreference } from "../preferences";
import { connectionLogs } from "../logFlow";
import { gameEvents, type Said } from "../logPhrases";
import { useElapsed, usePoll } from "../hooks";
import { ServicesScreen } from "./Pages";
import type { Page } from "../types";
import { Picker, Phrase } from "../Prism";
import { startVisibleLoop, watchWindowFocus } from "../windowActivity";
import { Button, Dialog, Feed, Note, Row, Toggle } from "../ui";

const voiceOptions = [
  { id: "ttl", label: "Обычный", hint: "TTL" },
  { id: "badsum", label: "Запасной", hint: "Checksum" },
  { id: "ttl-quic", label: "TTL + QUIC" },
  { id: "badsum-quic", label: "Checksum + QUIC" },
  { id: "off", label: "Без обработки" },
];
const quicOptions: { id: string; label: string; hint: string }[] = [
  { id: "off", label: "Не менять", hint: "Обычный выбор" },
  { id: "block", label: "Блокировать", hint: "Перевести браузер на TCP" },
  { id: "desync", label: "Десинк", hint: "Экспериментально" },
  { id: "fake", label: "Подделка", hint: "YouTube по QUIC, остальное на TCP" },
];
const telegramModes: { id: TelegramMode; label: string; hint: string }[] = [
  { id: "ask", label: "Спрашивать", hint: "Уточнять при каждом включении" },
  { id: "yes", label: "Всегда", hint: "Запускать прокси вместе с обходом" },
  { id: "no", label: "Никогда", hint: "Только обход" },
];
export type TelegramMode = "ask" | "yes" | "no";
export function telegramMode(): TelegramMode {
  const v = readPreference("evasion-connect-telegram");
  return v === "yes" || v === "no" ? v : "ask";
}

const titles: Record<EnginePhase, string> = {
  stopped: "Всё готово к запуску", starting: "Секунду, соединяем", running: "Вы подключены",
  stopping: "Возвращаем сеть", failed: "Не удалось подключиться",
};

type Props = { applying?: boolean; edits?: SessionEdits; presentation?: EnginePhase; engine: EngineController; onConnect: (o: StartOptions) => void; onOpen: (p: Page) => void };

export function HomeScreen({ engine, onConnect, onOpen, presentation, edits, applying }: Props) {
  const { state, busy, error, stop } = engine;
  const [panel, setPanel] = useState<"settings" | "log" | null>(null);
  const [options, patchOptions] = useConnectionOptions();
  const update = (patch: Partial<StartOptions>) => patchOptions({ ...patch, servicesOff: loadOptions().servicesOff });
  const [tgMode, setTgMode] = useState<TelegramMode>(telegramMode);
  const current = state?.engine.phase ?? "stopped";
  const phase = presentation ?? current;
  const running = phase === "running";
  const active = running || phase === "starting" || phase === "stopping";
  const ready = !!state && state.elevated && state.payload.engine && (state.payload.config || state.userConfig);
  const waiting = busy || phase === "starting" || phase === "stopping" || (!state && !error);
  const locked = waiting || (!active && !ready);
  const network = usePoll<NetworkTuningView>(() => api.getNetworkTuning(loadOptions()), 3000);
  const tuning = network.value;
  const hello = state?.engine.hello;
  const label = phase === "starting" || phase === "stopping" ? "Подождите" :
    running ? "Отключить" : phase === "failed" ? "Повторить" : "Подключить";
  const displayed = state && phase !== current ? { ...state, engine: { ...state.engine, phase } } : state;
  const press = () => {
    if (locked) return;
    if (running) void stop();
    else onConnect(loadOptions());
  };

  return <div className="dashboard" data-phase={phase}>
    <div className="home-heading">
      <h1 aria-live="polite"><Phrase value={state ? phase==="starting" && applying ? "Переподключаемся" : titles[phase] : "Загрузка…"} /></h1>
      <button type="button" className="pr-power" data-tip="Ctrl + Enter" aria-pressed={running}
        aria-disabled={locked} aria-busy={waiting} onClick={press}>
        <svg className="powerGlyph" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.85" strokeLinecap="round" aria-hidden="true"><g transform="rotate(-90 12 12)"><circle cx="12" cy="12" r="8.6" pathLength="100" strokeDasharray="78 22" strokeDashoffset="-11"/></g><path d="M12 2.3V11"/></svg><Phrase value={label} />
      </button>
      <button type="button" className="params" data-tip="Параметры подключения" aria-label="Параметры подключения"
        onClick={() => setPanel("settings")}><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" aria-hidden="true"><path d="M3 7H9M15 7H21M3 17H5M11 17H21M15 7a3 3 0 1 1-6 0 3 3 0 1 1 6 0M11 17a3 3 0 1 1-6 0 3 3 0 1 1 6 0"/></svg></button>
    </div>
    <section className={"prism " + (phase==="starting" && applying ? "restarting" : phase)} aria-label="Сессия">
      <div className="heat ember" /><div className="flame"><div className="heat" /></div><div className="reed" />
      {wave}
      <div className="metrics"><span>Время сессии</span>
        <SessionReadout startedAt={state?.engine.startedAt} running={running}
          holding={phase==="stopping" || (phase==="starting" && !!applying)}
          connections={active && hello ? hello.complete + hello.assembled : 0}
          switches={active && tuning?.health?.fresh ? tuning.health.switches : 0} />
      </div>
      <div className="ticks" />
    </section>
      <div className="connection-notices">
        {state && !state.elevated && <Note tone="warn" icon="alert">Запустите Evasion от имени администратора</Note>}
        {state && !state.payload.engine && <Note tone="warn" icon="alert">В сборке нет файлов обхода. Скачайте Evasion.exe заново.</Note>}
        {state && !state.payload.config && !state.userConfig && <Note tone="warn" icon="alert">Нет настроек подключения. Откройте «Проверку связи».</Note>}
        {error && <Note tone="warn" icon="alert">{error}</Note>}
        {running && state?.engine.notice && <Note icon="info">{state.engine.notice}</Note>}
      </div>

    <ServicesScreen edits={edits} state={displayed} onOpen={onOpen} compact tuningData={tuning} refreshTuning={network.refresh} journal={() => setPanel("log")} />
    {state?.engine.discord && <footer className="home__foot">{state.engine.discord}</footer>}
    <Dialog open={panel === "settings"} onClose={() => setPanel(null)} title="Параметры подключения" icon="settings">
      <div className="connect-options">

            <Row title={<span data-tip="Обычно подходит TTL">Звонки Discord</span>}>
              <Picker label="Голос Discord" value={options.voice} options={voiceOptions} onChange={voice => update({ voice })} />
            </Row>
            <Row title="QUIC">
              <Picker label="QUIC" value={options.quic} options={quicOptions} onChange={(quic) => update({ quic })} />
            </Row>
            <Row title="Включать Telegram вместе с обходом">
              <Picker label="Telegram-прокси" value={tgMode} options={telegramModes} onChange={(v) => { setTgMode(v as TelegramMode); savePreference("evasion-connect-telegram", v); }} />
            </Row>
            <Row title={<span data-tip="YouTube — с усиленным обходом, QUIC выключен">Сильный обход сразу</span>}>
              <Toggle label="Сильный обход сразу" checked={options.boost} onChange={(v) => update({ boost: v })} />
            </Row>
            <Row title={<span data-tip="При включении обхода">Перезапускать Discord</span>}><Toggle label="Перезапускать Discord" checked={options.restartDiscord} onChange={(v) => update({ restartDiscord: v })} /></Row>
            <Row title={<span data-tip="Записывать события, не меняя соединения">Только наблюдать</span>}><Toggle label="Только наблюдать" checked={options.observe} onChange={(v) => update({ observe: v })} /></Row>
        <div className="dialog-foot">{active && <small>Изменения применятся при следующем подключении</small>}<Button kind="solid" onClick={()=>setPanel(null)}>Готово</Button></div>
      </div>
    </Dialog>
    <Dialog open={panel === "log"} onClose={() => setPanel(null)} title="Журнал подключения" icon="layers">
      <Journal state={state} running={running} />
      <div className="dialog-foot">
        <Button onClick={()=>{setPanel(null);onOpen("diagnostics");}} icon="pulse">Проверка связи</Button>
        <Button kind="solid" onClick={()=>setPanel(null)}>Готово</Button>
      </div>
    </Dialog>
  </div>;
}

function Journal({ state, running }: { state: EngineController["state"]; running: boolean }) {
  const logs = useMemo(() => connectionLogs(state), [state]);
  // The feed names the games the user added: which are awaited and which are running.
  const [games, setGames] = useState<Said[]>([]);
  useEffect(() => {
    if (!running) { setGames([]); return; }
    let stopped = false, round = 0, last = "";
    const check = async () => {
      try {
        const view = await api.getGameFilter();
        const executables = view.settings.mode === "off" ? [] : view.settings.executables;
        const live = view.running ?? [];
        const texts = gameEvents(executables, live, 0).map((e) => e.text).join("|");
        if (texts !== last) { last = texts; round++; }
        if (!stopped) setGames(gameEvents(executables, live, round));
      } catch { /* the feed just says nothing about games */ }
    };
    const loop = startVisibleLoop(check, 5000, watchWindowFocus);
    return () => { stopped = true; loop.stop(); };
  }, [running]);

  return <div className="session-log">
    {games.map((item, index) => <p key={index}>{item.text}</p>)}
    <Feed logs={logs} onSave={api.saveLogReport} onCopy={api.copyLogReport} />
  </div>;
}

const wave = <div className="signal" aria-hidden="true">
  {Array.from({ length: 60 }, (_,i) => {
    const height=4+Math.sin(i*.25)**2*(7+Math.sin(i*.074)**4*100)+Math.sin(i*.113)**6*28+Math.sin(i*2.7)*3;
    return <i key={i} style={{height, ["--i" as string]: i}} />;
  })}
</div>;

const faces: Record<string, number[]> = {'0':[14,17,17,17,17,17,14],'1':[4,12,4,4,4,4,14],'2':[14,17,1,2,4,8,31],'3':[30,1,1,14,1,1,30],'4':[2,6,10,18,31,2,2],'5':[31,16,16,30,1,1,30],'6':[14,16,16,30,17,17,14],'7':[31,1,2,4,8,8,8],'8':[14,17,17,14,17,17,14],'9':[14,17,17,15,1,1,14],':':[0,1,1,0,1,1,0],'–':[0,0,0,31,0,0,0]};
// Keep the last sampled session visible until the orange ribbon has withdrawn.
function SessionReadout({ startedAt, running, holding, connections, switches }: {
  startedAt?: string; running: boolean; holding: boolean; connections: number; switches: number;
}) {
  const elapsed = useElapsed(startedAt, running);
  const last = useRef({ elapsed, connections, switches });
  useLayoutEffect(() => {
    if (!holding) last.current = { elapsed, connections, switches };
  }, [holding, elapsed, connections, switches]);
  const sample = holding ? last.current : { elapsed, connections, switches };
  const clock = useMemo(() => <SessionTimer elapsed={sample.elapsed} />, [sample.elapsed]);
  return <>
    {clock}
    <div className="totals">
      <span className="total"><b><Phrase value={String(sample.connections)} /></b> соединений</span>
      <span className="total"><b><Phrase value={String(sample.switches)} /></b> переключений</span>
    </div>
  </>;
}

function SessionTimer({ elapsed }: { elapsed: string }) {
  let offset = 2;
  return <svg className="matrix" viewBox={`0 0 ${161 + (elapsed.length - 8) * 24} 28`} fill="currentColor" role="img" aria-label={elapsed}>
    {Array.from(elapsed, (char,index)=>{
      const x=offset, cols=char===":"?1:5;
      offset+=cols===1?10:24;
      return <g key={index}>{faces[char]?.map((row,y)=>Array.from({length:cols},(_,i)=>
        <circle key={i} cx={x+(cols-1-i)*4} cy={y*4+2} r={1.67} fillOpacity={row&(1<<i)?1:0} />))}</g>;
    })}
  </svg>;
}
