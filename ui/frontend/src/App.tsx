import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import appLogo from "../../assets/logo.svg";
import { EventsEmit, EventsOn, WindowMinimise } from "../wailsjs/runtime/runtime";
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
import { setTrayHidden, watchWindowFocus } from "./windowActivity";

const pages: { id: Page; title: string; icon: IconName }[] = [
  { id: "home", title: "Главная", icon: "home" }, { id: "services", title: "Сервисы", icon: "layers" },
  { id: "tools", title: "Инструменты", icon: "tools" }, { id: "settings", title: "Настройки", icon: "settings" },
];
const storedFlag = (key: string, fallback: boolean) => { const value = readPreference(key); return value === null ? fallback : value === "true"; };

export default function App() {
  const [startup, setStartup] = useState(() => storedFlag("evasion-ui-startup", true));
  const [motion, setMotion] = useState(() => storedFlag("evasion-ui-motion", true));
  const [booting, setBooting] = useState(startup);
  const [page, setPage] = useState<Page>("home");
  const [theme, setTheme] = useState<Theme>(() => readPreference("evasion-ui-theme") === "light" ? "light" : "black");
  const [closing, setClosing] = useState(false);
  const [pending, setPending] = useState<StartOptions | null>(null);
  // Разовый вопрос про отчёты об ошибках: показывается, пока пользователь не ответил.
  const [askReports, setAskReports] = useState(false);
  const engine = useEngine();
  const viewport = useRef<HTMLElement>(null);
  useLayoutEffect(() => {
    if (!navigator.userAgent.includes("Windows") || typeof ResizeObserverEntry === "undefined" || !("devicePixelContentBoxSize" in ResizeObserverEntry.prototype)) return;
    // Moving a fixed-size window between monitors can change its physical bounds.
    const observer = new ResizeObserver(() => EventsEmit("evasion:window-bounds"));
    observer.observe(document.documentElement, { box: "device-pixel-content-box" });
    return () => observer.disconnect();
  }, []);
  useLayoutEffect(() => {
    const off = EventsOn("evasion:window", (state: unknown) => {
      if (state === "hidden" || state === "shown") setTrayHidden(state === "hidden");
    });
    // Все CSS-анимации (живой фон, орбита, плитки) замирают, когда окно не в фокусе.
    const unwatch = watchWindowFocus((active) => {
      document.documentElement.toggleAttribute("data-window-hidden", !active);
    });
    return () => { off(); unwatch(); };
  }, []);
  useLayoutEffect(() => {
    document.documentElement.dataset.theme = theme;
    document.documentElement.dataset.motion = motion ? "full" : "reduced";
    delete document.documentElement.dataset.skin;
  }, [theme, motion]);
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
    const timer = window.setTimeout(() => setBooting(false), 1500);
    return () => window.clearTimeout(timer);
  }, []);
  useEffect(() => {
    let painted = 0;
    const beforePaint = window.requestAnimationFrame(() => {
      painted = window.requestAnimationFrame(() => void api.confirmUpdateWindowReady().catch(() => {}));
    });
    return () => {
      window.cancelAnimationFrame(beforePaint);
      window.cancelAnimationFrame(painted);
    };
  }, []);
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
      if (!event.ctrlKey || event.key !== "Enter" || event.repeat || event.altKey || event.shiftKey || closing || pending || booting || target?.closest("input, textarea, select, [contenteditable=true]")) return;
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
  const renderPage = () => {
    switch (page) {
      case "services": return <ServicesScreen state={engine.state} onOpen={setPage} />;
      case "tools": return <ToolsScreen state={engine.state} onOpen={setPage} />;
      case "games": return <ToolPage onBack={() => setPage("tools")}><GamesScreen onNavigate={setPage} /></ToolPage>;
      case "music": return <ToolPage onBack={() => setPage("tools")}><MusicScreen /></ToolPage>;
      case "telegram": return <ToolPage onBack={() => setPage("tools")}><TelegramScreen state={engine.state?.telegram} onRefresh={engine.refresh} /></ToolPage>;
      case "diagnostics": return <ToolPage onBack={() => setPage("tools")}><DiagnosticsScreen state={engine.state} /></ToolPage>;
      case "settings": return <SettingsScreen motion={motion} startup={startup} onMotion={setMotion} onStartup={setStartup} baseDir={engine.state?.baseDir} theme={theme} onTheme={setTheme} />;
      default: return <HomeScreen engine={engine} motion={motion} onConnect={requestConnect} />;
    }
  };
  return (
    <main className="shell" data-phase={phase} data-page={page}>
      <header className="bar">
        <div className="brand" aria-label="Evasion"><img className="brand__mark" src={appLogo} width="30" height="30" alt="" aria-hidden="true" /><span className="brand__name">evasion</span></div>
        <Navigation page={page} onChange={setPage} />
        <div className="bar__tools">
          <div className="window-actions">
            <button type="button" className="tool" data-tip="Свернуть" aria-label="Свернуть" onClick={WindowMinimise}><Icon name="minus" size={16} /></button>
            <button type="button" className="tool tool--close" data-tip="Закрыть" aria-label="Закрыть" onClick={() => setClosing(true)}><Icon name="x" size={16} /></button>
          </div>
        </div>
      </header>
      <UpdateBanner />
      <section className="stage" ref={viewport}>
        <div className="stage__page" key={page}><Boundary resetKey={page}>{renderPage()}</Boundary></div>
      </section>
      {booting && <div className="boot" aria-live="polite"><svg viewBox="0 0 120 120" aria-hidden="true"><circle className="boot__ring" cx="60" cy="60" r="44" pathLength="1" /><circle className="boot__dot" cx="60" cy="60" r="5" /></svg><span>evasion</span></div>}
      <Dialog open={closing} onClose={() => setClosing(false)} icon="power" title="Остаться на связи?" text="Сверните Evasion в трей, чтобы соединение продолжало работать."><button type="button" className="choice" onClick={() => { setClosing(false); void api.minimiseToTray(); }}><Icon name="tray" size={20} /><span><strong>Свернуть в трей</strong><small>Оставить обход работать в фоне</small></span></button><button type="button" className="choice choice--quit" onClick={() => void api.exitApplication()}><Icon name="power" size={20} /><span><strong>Завершить работу</strong><small>Остановить движок и выйти</small></span></button></Dialog>
      <Dialog open={pending !== null} onClose={() => setPending(null)} icon="send" title="Telegram — тоже?" text="Включить встроенный прокси вместе с обходом? При первом запуске подтвердите подключение в Telegram."><Button kind="ghost" onClick={() => { const options = pending; setPending(null); if (options) void engine.connect(options, false); }}>Только обход</Button><Button kind="solid" data-autofocus onClick={() => { const options = pending; setPending(null); if (options) void engine.connect(options, true); }}>Включить Telegram</Button></Dialog>
      <Dialog open={askReports && !closing && pending === null} onClose={() => setAskReports(false)} icon="shield" title="Помочь исправлять сбои?" text="При серьёзном сбое Evasion отправляет разработчику версию, тип сбоя, журнал и результаты проверок. IP-адреса, ключи, ссылки и личные пути вырезаются. По адресу отправителя сервер определяет провайдера и примерный город и сохраняет их вместе с отчётом, но сам IP не сохраняет. Привязка Telegram — по желанию. Выбор можно изменить в «Настройках»."><Button kind="ghost" onClick={() => answerReports(false)}>Не отправлять</Button><Button kind="solid" data-autofocus onClick={() => answerReports(true)}>Отправлять отчёты</Button></Dialog>
      <Tips />
    </main>
  );
}

// Pill navigation: the active marker glides between sections and the active label unfolds.
function Navigation({ page, onChange }: { page: Page; onChange: (p: Page) => void }) {
  const root = useRef<HTMLElement>(null);
  const [box, setBox] = useState<{ left: number; width: number } | null>(null);
  const update = useUpdateAvailable();
  useLayoutEffect(() => {
    const el = root.current;
    if (!el) return;
    const measure = () => {
      const active = el.querySelector<HTMLElement>("[aria-current=page]");
      if (active) setBox({ left: active.offsetLeft, width: active.offsetWidth });
    };
    measure();
    const ro = typeof ResizeObserver === "undefined" ? null : new ResizeObserver(measure);
    el.querySelectorAll("button").forEach((b) => ro?.observe(b));
    return () => ro?.disconnect();
  }, [page]);
  return (
    <nav className="nav" aria-label="Разделы приложения" ref={root}>
      {box && <span className="nav__marker" style={{ transform: `translateX(${box.left}px)`, width: box.width }} aria-hidden="true" />}
      {pages.map((p) => (
        <button key={p.id} type="button" className="nav__item" aria-label={p.title} data-tip={p.id === "settings" && update ? "Настройки · доступно обновление" : p.title} aria-current={page === p.id || (p.id === "tools" && toolPages.includes(page)) ? "page" : undefined} onClick={() => onChange(p.id)}>
          <Icon name={p.icon} size={18} fill={page === p.id} /><span className="nav__label">{p.title}</span>
          {p.id === "settings" && update && <span className="nav__alert" aria-label="Доступно обновление">!</span>}
        </button>
      ))}
    </nav>
  );
}
