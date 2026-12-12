import { SessionNotice, useSessionEdits } from "./SessionEdits";
import type { EnginePhase } from "./api";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import appLogo from "../../assets/logo.svg";
import { EventsEmit, EventsOn, WindowMinimise, WindowIsMinimised } from "../wailsjs/runtime/runtime";
import { api, type StartOptions } from "./api";
import { useEngine } from "./useEngine";
import { UpdateBanner, useUpdateAvailable } from "./Update";
import { loadOptions, readPreference, savePreference } from "./preferences";
import { Boundary, Button, Dialog, Icon, Tips, type IconName } from "./ui";
import { HomeScreen, telegramMode } from "./screens/Home";
import { DiagnosticsScreen, GamesScreen, ServicesScreen, SettingsScreen, TelegramScreen } from "./screens/Pages";
import { MusicScreen } from "./screens/MusicScreen";
import { ToolPage, ToolsScreen, toolPages } from "./screens/ToolsScreen";
import type { Page, Theme } from "./types";
import { Companion } from "./Companion";
import { revealTheme, endReveal, canMove } from "./Prism";
import { setTrayHidden, watchWindowFocus, watchMinimise, setMinimised } from "./windowActivity";

const pages: { id: Page; title: string; icon: IconName }[] = [
  { id: "home", title: "Главная", icon: "home" }, { id: "services", title: "Сервисы", icon: "layers" },
  { id: "tools", title: "Инструменты", icon: "tools" }, { id: "settings", title: "Настройки", icon: "settings" },
];
const storedFlag = (key: string, fallback: boolean) => { const value = readPreference(key); return value === null ? fallback : value === "true"; };

export default function App() {
  const [startup, setStartup] = useState(() => storedFlag("evasion-ui-startup", true));
  const [motion, setMotion] = useState(() => storedFlag("evasion-ui-motion", true));
  const [booting, setBooting] = useState(() => startup && motion && !matchMedia("(prefers-reduced-motion: reduce)").matches);
  const [page, setPage] = useState<Page>("home");
  const [toolHint, setToolHint] = useState("");
  const [shown, showPage] = useState<Page>(page);
  const [theme, setTheme] = useState<Theme>(() => readPreference("evasion-ui-theme") === "light" ? "light" : "black");
  const [closing, setClosing] = useState(false);
  const [pending, setPending] = useState<StartOptions | null>(null);
  // Разовый вопрос про отчёты об ошибках: показывается, пока пользователь не ответил.
  const [askReports, setAskReports] = useState(false);
  const engine = useEngine();
  const sessionPhase = useSessionPhase(engine, motion);
  const edits = useSessionEdits(engine);
  const [applying, setApplying] = useState(false);
  useEffect(() => {
    if (!engine.busy && sessionPhase!=="starting") setApplying(false);
  },[engine.busy,sessionPhase]);
  const viewport = useRef<HTMLElement>(null);
  const targetPage = useRef(page);
  const entrance = useRef("");
  const leaving = useRef<Animation | null>(null);
  const minimise = useRef<() => void>(WindowMinimise);
  useLayoutEffect(() => {
    if (!navigator.userAgent.includes("Windows") || typeof ResizeObserverEntry === "undefined" || !("devicePixelContentBoxSize" in ResizeObserverEntry.prototype)) return;
    // Moving a fixed-size window between monitors can change its physical bounds.
    const observer = new ResizeObserver(() => EventsEmit("evasion:window-bounds"));
    observer.observe(document.documentElement, { box: "device-pixel-content-box" });
    return () => observer.disconnect();
  }, []);
  useLayoutEffect(() => {
    const watcher = watchMinimise(WindowIsMinimised);
    minimise.current = () => {
      setMinimised(true);
      WindowMinimise();
      watcher.check();
    };
    const off = EventsOn("evasion:window", (state: unknown) => {
      if (state === "shown") watcher.restore();
      if (state === "hidden" || state === "shown") setTrayHidden(state === "hidden");
    });
    // Все CSS-анимации (живой фон, орбита, плитки) замирают, когда окно не в фокусе.
    const unwatch = watchWindowFocus((active) => {
      if (!active) {
        endReveal();
        setBooting(false);
        if (leaving.current) { leaving.current.cancel(); leaving.current=null; showPage(targetPage.current); }
        document.querySelectorAll(".phrase span, .rail-marker, .stage__page").forEach(el=>{
          for (const a of el.getAnimations()) if (!("animationName" in a)) a.finish();
        });
      }
      document.documentElement.toggleAttribute("data-window-hidden", !active);
    });
    return () => { off(); unwatch(); watcher.stop(); endReveal(); };
  }, []);
  useLayoutEffect(() => {
    document.documentElement.dataset.theme = theme;
    document.documentElement.dataset.motion = motion ? "full" : "reduced";
    delete document.documentElement.dataset.skin;
    if (!motion) endReveal();
  }, [theme, motion, page]);
  useEffect(() => {
    // Keep the native tray in sync; landscape selection is intentionally retired.
    const sync = () => { void api.setTrayPreferences(theme, loadOptions(), "minimal").catch(() => {}); };
    sync(); window.addEventListener("evasion:options-changed", sync);
    return () => window.removeEventListener("evasion:options-changed", sync);
  }, [theme]);
  useEffect(() => EventsOn("evasion:navigate", (tab: unknown) => {
    if (tab === "Диагностика") { setClosing(false); setPending(null); setPage("diagnostics"); }
    // F_ckCensor, запущенный отдельно, просит показать окно — открываем «Музыку»
    if (tab === "Музыка") { setClosing(false); setPending(null); setPage("music"); }
  }), []);
  useEffect(() => {
    savePreference("evasion-ui-theme", theme);
    savePreference("evasion-ui-motion", String(motion));
    savePreference("evasion-ui-startup", String(startup));
  }, [motion, startup, theme]);
  useLayoutEffect(() => {
    const stage = viewport.current;
    const splash = stage?.parentElement?.querySelector<HTMLElement>(".prism-boot");
    const hero = stage?.querySelector<HTMLElement>(".prism");
    if (!booting || !stage || !splash || !hero) return;
    const align = () => {
      const area = hero.getBoundingClientRect(), box = splash.getBoundingClientRect();
      splash.style.setProperty("--lx", (area.left-box.left)+"px");
      splash.style.setProperty("--ly", (area.top-box.top)+"px");
      splash.style.setProperty("--lw", area.width+"px");
      splash.style.setProperty("--lh", area.height+"px");
    };
    align();
    const observer = new ResizeObserver(align);
    observer.observe(stage);
    observer.observe(hero);
    stage.inert = true;
    return () => { observer.disconnect(); stage.inert = false; };
  }, [booting, shown]);
  useEffect(() => {
    if (!booting) return;
    const timer = window.setTimeout(() => setBooting(false), 2320);
    return () => window.clearTimeout(timer);
  }, [booting]);
  useEffect(() => {
    if (booting) return;
    let alive = true;
    const timer = window.setTimeout(() => { void api.getErrorReports().then((r) => { if (alive && r.available && !r.asked) setAskReports(true); }).catch(() => {}); }, 1200);
    return () => { alive = false; window.clearTimeout(timer); };
  }, [booting]);
  const answerReports = (enabled: boolean) => { setAskReports(false); void api.setErrorReports(enabled).catch(() => {}); };
  // Commit one page at a time. During a quick sequence of clicks only the
  // final destination mounts, and the marker and Vi react immediately.
  useLayoutEffect(() => {
    targetPage.current=page;
    const pane=viewport.current?.firstElementChild as HTMLElement | null;
    if (!pane) return;
    if (page===shown || !canMove() || booting || !pane.animate) {
      if (leaving.current && page===shown && canMove() && !booting) {
        const {opacity,transform}=getComputedStyle(pane);
        leaving.current.cancel();
        entrance.current="";
        pane.animate([{opacity,transform},{opacity:1,transform:"none"}],
          {duration:215,easing:"cubic-bezier(.16,.71,.24,1)"});
      } else leaving.current?.cancel();
      leaving.current=null;
      pane.inert=false;
      if (page!==shown) showPage(page);
      return;
    }
    const deep=toolPages.includes(page), back=toolPages.includes(shown);
    const dir=back || pages.findIndex(p=>p.id===page)<pages.findIndex(p=>p.id===shown) ? -1 : 1;
    entrance.current=deep||back ? "translateX("+(deep?14:-14)+"px)" : "translateY("+7*dir+"px)";
    if (leaving.current) return;
    pane.inert=true;
    const {opacity,transform}=getComputedStyle(pane);
    pane.getAnimations().forEach(a=>a.cancel());
    const exit=pane.animate([{opacity,transform},{opacity:0,transform:deep?"translateX(-5px)":back?"translateX(5px)":"translateY(-2px)"}],
      {duration:110,fill:"forwards",easing:"cubic-bezier(.3,0,.7,1)"});
    leaving.current=exit;
    exit.onfinish=()=>{
      if (leaving.current!==exit) return;
      leaving.current=null;
      showPage(targetPage.current);
    };
  },[page,shown,booting,motion]);
  useLayoutEffect(()=>{
    const stage=viewport.current;
    if (!stage) return;
    stage.scrollTop=0;
    const pane=stage.firstElementChild, transform=entrance.current;
    entrance.current="";
    if (pane && canMove() && transform && !booting) pane.animate([{opacity:.06,transform},{opacity:1,transform:"none"}],
      {duration:315,easing:"cubic-bezier(.16,.71,.24,1)"});
  },[shown]);
  // The illustration finishes its gesture even when the pointer leaves early.
  useEffect(() => {
    const stage = viewport.current;
    if (!stage || !motion || (shown!=="tools" && !toolPages.includes(shown))) return;
    const art = Array.from(stage.querySelectorAll<HTMLElement>(".tile, .motif"));
    const timers = new Map<HTMLElement, number>();
    const play = (el: HTMLElement) => {
      if (!canMove() || timers.has(el)) return;
      el.classList.add("inMotion");
      timers.set(el, window.setTimeout(() => {
        el.classList.remove("inMotion");
        timers.delete(el);
      }, 1640));
    };
    const enter = (event: Event) => play(event.currentTarget as HTMLElement);
    for (const el of art) {
      el.addEventListener("pointerenter", enter);
      el.addEventListener("focus", enter);
    }
    const intro = art.find(el => el.classList.contains("motif"));
    const initial = intro ? window.setTimeout(() => play(intro), 285) : undefined;
    return () => {
      window.clearTimeout(initial);
      for (const el of art) {
        el.removeEventListener("pointerenter", enter);
        el.removeEventListener("focus", enter);
        window.clearTimeout(timers.get(el));
        el.classList.remove("inMotion");
      }
    };
  },[shown,motion]);
  const requestConnect = useCallback((options: StartOptions) => {
    const mode = telegramMode();
    if (mode === "ask") { setPending(options); return; }
    void engine.connect(options, mode === "yes");
  }, [engine]);
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      const target = event.target as HTMLElement | null;
      if (document.querySelector('[role="dialog"]') || !event.ctrlKey || event.key !== "Enter" || event.repeat || event.altKey || event.shiftKey || closing || pending || booting || target?.closest("input, textarea, select, [contenteditable=true]")) return;
      event.preventDefault();
      const state = engine.state, phase = state?.engine.phase;
      if (engine.busy || sessionPhase==="starting" || sessionPhase==="stopping" || !phase || phase === "starting" || phase === "stopping") return;
      if (phase === "running") void engine.stop();
      else if (state?.elevated && state.payload.engine && (state.payload.config || state.userConfig)) requestConnect(loadOptions());
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [engine, closing, pending, booting, requestConnect, sessionPhase]);
  const phase = sessionPhase;
  const changeTheme = (next: Theme, source: HTMLElement) => {
    if (next === theme) return;
    if (canMove()) revealTheme(source);
    setTheme(next);
  };
  useLayoutEffect(() => endReveal(), [page]);
  const renderPage = () => {
    switch (shown) {
      case "services": return <ServicesScreen edits={edits} state={engine.state} onOpen={setPage} />;
      case "tools": return <ToolsScreen state={engine.state} onOpen={setPage} />;
      case "games": return <ToolPage onBack={() => setPage("tools")}><GamesScreen onNavigate={setPage} onHint={setToolHint} /></ToolPage>;
      case "music": return <ToolPage onBack={() => setPage("tools")}><MusicScreen onHint={setToolHint} /></ToolPage>;
      case "telegram": return <ToolPage onBack={() => setPage("tools")}><TelegramScreen state={engine.state?.telegram} onRefresh={engine.refresh} /></ToolPage>;
      case "diagnostics": return <ToolPage onBack={() => setPage("tools")}><DiagnosticsScreen state={engine.state} onHint={setToolHint} /></ToolPage>;
      case "settings": return <SettingsScreen motion={motion} startup={startup} onMotion={setMotion} onStartup={setStartup} baseDir={engine.state?.baseDir} theme={theme} onTheme={changeTheme} />;
      default: return <HomeScreen edits={edits} applying={applying} presentation={sessionPhase} engine={engine} onOpen={setPage} onConnect={requestConnect} />;
    }
  };
  return (
    <main className={theme === "black" ? "shell dark" : "shell"} data-palette={theme} data-phase={phase} data-page={shown} data-launch={booting || undefined}>
      <header className="bar">
        <button type="button" className="brand" aria-label="Повторить запуск Evasion" data-tip="Повторить заставку"
          onClick={()=>{ if (!booting && canMove()) { setPage("home"); setBooting(true); } }}>
          <img className="brand__mark" src={appLogo} width="41" height="23" alt="" aria-hidden="true" /><span className="brand__name">evasion</span>
        </button>
        <SessionNotice edits={edits} busy={engine.busy || phase!=="running"} onApply={() => {
          if (engine.busy || phase!=="running" || edits.restoring) return;
          setPage("home");
          setApplying(true);
          void engine.reconnect(loadOptions());
        }} />
        <Navigation hint={page==="services" && edits.pending ? "Есть изменения" :
          shown===page && toolPages.includes(page) ? toolHint : ""} page={page} onChange={setPage} phase={phase} motion={motion} booting={booting} />
      </header>
      <div className="window-strip">
        <div className="bar__tools">
          <div className="window-actions">
            <button type="button" className="tool" data-tip="Свернуть" aria-label="Свернуть" onClick={() => minimise.current()}><Icon name="minus" size={16} /></button>
            <button type="button" className="tool tool--close" data-tip="Закрыть Evasion" aria-label="Закрыть" onClick={() => setClosing(true)}><Icon name="x" size={16} /></button>
          </div>
        </div>
      </div>
      <UpdateBanner />
      <section className="stage" ref={viewport}>
        <div className="stage__page" key={shown}><Boundary resetKey={shown}>{renderPage()}</Boundary></div>
      </section>
      {booting && <div className="prism-boot" aria-live="polite">
        <div className="veil" /><div className="splashword"><img src={appLogo} alt="" width="63" />evasion</div>
        <div className="ribbon"><div className="heat" /><div className="reed" /></div>
      </div>}
      <Dialog open={closing} onClose={() => setClosing(false)} icon="power" title="Закрыть Evasion?"
        text="Если свернуть окно в трей, Evasion продолжит работать. При выходе подключение прервётся.">
        <Button kind="ghost" onClick={() => void api.exitApplication()}>Выйти</Button>
        <Button kind="solid" data-autofocus onClick={() => { setClosing(false); void api.minimiseToTray(); }}>Свернуть в трей</Button>
      </Dialog>
      <Dialog open={pending !== null} onClose={() => setPending(null)} icon="send" title="Подключить Telegram?" text="При первом запуске подтвердите подключение в Telegram. Изменить этот выбор можно в параметрах подключения."><Button kind="ghost" onClick={() => { const options = pending; setPending(null); if (options) void engine.connect(options, false); }}>Без Telegram</Button><Button kind="solid" data-autofocus onClick={() => { const options = pending; setPending(null); if (options) void engine.connect(options, true); }}>Подключить</Button></Dialog>
      <Dialog open={askReports && !closing && pending === null} onClose={() => setAskReports(false)} icon="shield" title="Отправлять отчёты о сбоях?" text="При сбое отправляются версия приложения, тип ошибки, журнал и результаты проверок. IP-адреса, ключи, ссылки и личные пути удаляются. Сервер сохраняет провайдера и примерный город, определённые по IP, но не сам IP. Telegram привязывается по желанию. Отправку можно отключить в «Настройках»."><Button kind="ghost" onClick={() => answerReports(false)}>Не отправлять</Button><Button kind="solid" data-autofocus onClick={() => answerReports(true)}>Отправлять</Button></Dialog>
      <Tips />
    </main>
  );
}

function Navigation({ page, onChange, phase, motion, booting, hint }: {
  hint:string;
  page: Page; onChange: (p:Page)=>void; phase:EnginePhase; motion:boolean; booting:boolean
}) {
  const update = useUpdateAvailable();
  const current = toolPages.includes(page) ? "tools" : page;
  const marker = useRef<HTMLSpanElement>(null);
  useLayoutEffect(() => {
    const bar=marker.current, tab=bar?.parentElement?.querySelector<HTMLElement>(".rail-tab[aria-current]");
    if (!bar || !tab) return;
    const y=tab.offsetTop, {transform,opacity}=getComputedStyle(bar);
    const start=transform==="none"?y:new DOMMatrix(transform).m42;
    const distance=y-start;
    bar.getAnimations().forEach(a=>a.cancel());
    bar.style.transform="translateY("+y+"px)";
    if (!canMove() || !distance) return;
    const pose=(top:number,o=1,s=1)=>({transform:"translateY("+top+"px) scale("+s+")",opacity:o});
    const far=Math.abs(distance)>163, d=Math.sign(distance);
    const frames=far?[pose(start,+opacity),{...pose(start+d*5,0,.958),offset:.36},{...pose(y-d*6,0,.964),offset:.37},pose(y)]:
      [pose(start,+opacity),pose(y)];
    bar.animate(frames,{duration:far?445:Math.min(450,310+Math.abs(distance)*1.1),
      easing:far?"cubic-bezier(.36,.1,.25,1)":"cubic-bezier(.34,.04,.16,1)"});
  },[current]);
  return (
    <nav className="rail" aria-label="Разделы приложения">
      <span className="rail-marker" ref={marker} aria-hidden="true" />
      {pages.map(p => (
        <button key={p.id} type="button" className="rail-tab" aria-label={p.title}
          data-tip={p.id === "settings" && update ? "Доступно обновление" : undefined}
          aria-current={current === p.id ? "page" : undefined} onClick={() => { if (!booting) onChange(p.id); }}>
          <Icon name={p.icon} size={19} />{p.title}
          {p.id === "settings" && update && <span className="nav__alert" aria-label="Доступно обновление">!</span>}
        </button>
      ))}
      <Companion hint={hint} phase={phase} page={page} motion={motion} booting={booting} />
    </nav>
  );
}

// Keep a short visual cycle independent of IPC latency. Only hold successful
// transitions. Errors, focus loss and reduced motion always settle immediately.
function useSessionPhase(engine: ReturnType<typeof useEngine>, motion: boolean): EnginePhase {
  const phase = engine.state?.engine.phase ?? "stopped";
  const [cycle, setCycle] = useState<"starting"|"stopping"|null>(null);
  const wasBusy = useRef(false);
  const direction = useRef<EnginePhase>("starting");
  const timer = useRef(0);
  useLayoutEffect(() => {
    const cancel = () => { window.clearTimeout(timer.current); setCycle(null); };
    const begun = engine.busy && !wasBusy.current;
    wasBusy.current = engine.busy;
    if (begun) direction.current = !engine.reconnecting && (phase==="running" || phase==="stopping") ? "stopping" : "starting";
    if (!motion || !canMove() || (!engine.busy && (engine.error || phase==="failed"))) {
      cancel();
    } else if (begun) {
      const stop = direction.current==="stopping";
      window.clearTimeout(timer.current);
      setCycle(stop ? "stopping" : "starting");
      timer.current = window.setTimeout(cancel, stop ? 1180 : 1430);
    }
  }, [engine.busy, engine.error, engine.reconnecting, phase, motion]);
  useLayoutEffect(() => {
    const off = watchWindowFocus(on => {
      if (!on) { window.clearTimeout(timer.current); setCycle(null); }
    });
    return () => { off(); window.clearTimeout(timer.current); };
  }, []);
  if (engine.busy && wasBusy.current) return direction.current;
  if (engine.error || phase==="failed") return phase;
  if (cycle && (engine.busy || phase===(cycle==="starting"?"running":"stopped"))) return cycle;
  return phase;
}
