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
import { Vee, revealTheme, endReveal, canMove } from "./Prism";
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
  const [theme, setTheme] = useState<Theme>(() => readPreference("evasion-ui-theme") === "light" ? "light" : "black");
  const [closing, setClosing] = useState(false);
  const [pending, setPending] = useState<StartOptions | null>(null);
  // Разовый вопрос про отчёты об ошибках: показывается, пока пользователь не ответил.
  const [askReports, setAskReports] = useState(false);
  const engine = useEngine();
  const viewport = useRef<HTMLElement>(null);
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
      if (!active) endReveal();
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
  useEffect(() => {
    if (!booting) return;
    const timer = window.setTimeout(() => setBooting(false), 2300);
    return () => window.clearTimeout(timer);
  }, [booting]);
  useEffect(() => {
    if (booting) return;
    let alive = true;
    const timer = window.setTimeout(() => { void api.getErrorReports().then((r) => { if (alive && r.available && !r.asked) setAskReports(true); }).catch(() => {}); }, 1200);
    return () => { alive = false; window.clearTimeout(timer); };
  }, [booting]);
  const answerReports = (enabled: boolean) => { setAskReports(false); void api.setErrorReports(enabled).catch(() => {}); };
  useLayoutEffect(() => { if (viewport.current) viewport.current.scrollTop = 0; }, [page]);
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
      if (engine.busy || !phase || phase === "starting" || phase === "stopping") return;
      if (phase === "running") void engine.stop();
      else if (state?.elevated && state.payload.engine && (state.payload.config || state.userConfig)) requestConnect(loadOptions());
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [engine, closing, pending, booting, requestConnect]);
  const phase = engine.state?.engine.phase ?? "stopped";
  const changeTheme = (next: Theme, source: HTMLElement) => {
    if (next === theme) return;
    if (canMove()) revealTheme(source);
    setTheme(next);
  };
  useLayoutEffect(() => endReveal(), [page]);
  const renderPage = () => {
    switch (page) {
      case "services": return <ServicesScreen state={engine.state} onOpen={setPage} />;
      case "tools": return <ToolsScreen state={engine.state} onOpen={setPage} />;
      case "games": return <ToolPage onBack={() => setPage("tools")}><GamesScreen onNavigate={setPage} /></ToolPage>;
      case "music": return <ToolPage onBack={() => setPage("tools")}><MusicScreen /></ToolPage>;
      case "telegram": return <ToolPage onBack={() => setPage("tools")}><TelegramScreen state={engine.state?.telegram} onRefresh={engine.refresh} /></ToolPage>;
      case "diagnostics": return <ToolPage onBack={() => setPage("tools")}><DiagnosticsScreen state={engine.state} /></ToolPage>;
      case "settings": return <SettingsScreen motion={motion} startup={startup} onMotion={setMotion} onStartup={setStartup} baseDir={engine.state?.baseDir} theme={theme} onTheme={changeTheme} />;
      default: return <HomeScreen engine={engine} onOpen={setPage} onConnect={requestConnect} />;
    }
  };
  return (
    <main className={theme === "black" ? "shell dark" : "shell"} data-palette={theme} data-phase={phase} data-page={page}>
      <header className="bar">
        <div className="brand" aria-label="Evasion"><img className="brand__mark" src={appLogo} width="38" height="22" alt="" aria-hidden="true" /><span className="brand__name">evasion</span></div>
        <Navigation page={page} onChange={setPage} phase={phase} />
      </header>
      <div className="window-strip">
        <div className="bar__tools">
          <div className="window-actions">
            <button type="button" className="tool" data-tip="Свернуть" aria-label="Свернуть" onClick={() => minimise.current()}><Icon name="minus" size={16} /></button>
            <button type="button" className="tool tool--close" data-tip="Закрыть" aria-label="Закрыть" onClick={() => setClosing(true)}><Icon name="x" size={16} /></button>
          </div>
        </div>
      </div>
      <UpdateBanner />
      <section className="stage" ref={viewport}>
        <div className="stage__page" key={page}><Boundary resetKey={page}>{renderPage()}</Boundary></div>
      </section>
      {booting && <div className="prism-boot" aria-live="polite">
        <div className="veil" /><div className="splashword"><img src={appLogo} alt="" width="68" />evasion</div>
        <div className="ribbon"><div className="heat" /><div className="reed" /></div>
      </div>}
      <Dialog open={closing} onClose={() => setClosing(false)} icon="power" title="Закрыть Evasion?"><button type="button" className="choice" onClick={() => { setClosing(false); void api.minimiseToTray(); }}><Icon name="tray" size={20} /><span><strong>Свернуть в трей</strong><small>Обход продолжит работать</small></span></button><button type="button" className="choice choice--quit" onClick={() => void api.exitApplication()}><Icon name="power" size={20} /><span><strong>Выйти</strong><small>Выключить обход и закрыть Evasion</small></span></button></Dialog>
      <Dialog open={pending !== null} onClose={() => setPending(null)} icon="send" title="Подключить Telegram?" text="При первом запуске подтвердите подключение в Telegram."><Button kind="ghost" onClick={() => { const options = pending; setPending(null); if (options) void engine.connect(options, false); }}>Без Telegram</Button><Button kind="solid" data-autofocus onClick={() => { const options = pending; setPending(null); if (options) void engine.connect(options, true); }}>Подключить</Button></Dialog>
      <Dialog open={askReports && !closing && pending === null} onClose={() => setAskReports(false)} icon="shield" title="Отправлять отчёты о сбоях?" text="При сбое отправляются версия приложения, тип ошибки, журнал и результаты проверок. IP-адреса, ключи, ссылки и личные пути удаляются. Сервер сохраняет провайдера и примерный город, определённые по IP, но не сам IP. Telegram привязывается по желанию. Отправку можно отключить в «Настройках»."><Button kind="ghost" onClick={() => answerReports(false)}>Не отправлять</Button><Button kind="solid" data-autofocus onClick={() => answerReports(true)}>Отправлять</Button></Dialog>
      <Tips />
    </main>
  );
}

function Navigation({ page, onChange, phase }: { page: Page; onChange: (p: Page) => void; phase: EnginePhase }) {
  const update = useUpdateAvailable();
  const current = toolPages.includes(page) ? "tools" : page;
  const index = pages.findIndex(p => p.id === current);
  const marker = useRef<HTMLSpanElement>(null);
  const pet = useRef<HTMLSpanElement>(null);
  const previous = useRef(index);
  useLayoutEffect(() => {
    const target = marker.current, vi = pet.current;
    if (!target || !vi) return;
    const slide = index === 3 ? "calc(100% - 44px)" : index * 50 + "px";
    target.style.top = slide;
    if (previous.current !== index && canMove()) {
      // One mascot, one flight. Rapid navigation simply redirects it.
      vi.classList.remove("flying");
      vi.style.setProperty("--lift", index === 3 ? "124px" : (index * 50 - 426) + "px");
      void vi.offsetWidth;
      vi.classList.add("flying");
    }
    previous.current = index;
  }, [index]);
  return (
    <nav className="rail" aria-label="Разделы приложения">
      <span className="rail-marker" ref={marker} aria-hidden="true" />
      {pages.map(p => (
        <button key={p.id} type="button" className="rail-tab" aria-label={p.title}
          data-tip={p.id === "settings" && update ? "Доступно обновление" : undefined}
          aria-current={current === p.id ? "page" : undefined} onClick={() => onChange(p.id)}>
          <Icon name={p.icon} size={18} />{p.title}
          {p.id === "settings" && update && <span className="nav__alert" aria-label="Доступно обновление">!</span>}
        </button>
      ))}
      <div className="vi-dock">
        <span className="vi-flight" ref={pet} onAnimationEnd={e => {
          if (e.animationName === "vi-flight") e.currentTarget.classList.remove("flying");
        }}><Vee /></span>
        <span key={phase} className="copy-in">{phase === "running" ? "Всё работает" : phase === "starting" ? "Подключаемся…" : phase === "stopping" ? "Отключаемся…" : phase === "failed" ? "Проверьте связь" : "Готов к запуску"}</span>
      </div>
    </nav>
  );
}
