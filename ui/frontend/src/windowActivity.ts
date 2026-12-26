let trayHidden = false;
let minimised = false;

export function setMinimised(hidden: boolean) {
  if (minimised === hidden) return;
  minimised = hidden;
  trayChanges.dispatchEvent(new Event("change"));
}

export function visible() {
  return !minimised && !trayHidden && !document.hidden;
}
const trayChanges = new EventTarget();

export function setTrayHidden(hidden: boolean) {
  if (trayHidden === hidden) return;
  trayHidden = hidden;
  trayChanges.dispatchEvent(new Event("change"));
}

export function watchWindowActivity(change: (active: boolean) => void) {
  let active: boolean | undefined;
  const sync = () => {
    const next = visible();
    if (next === active) return;
    active = next;
    change(next);
  };
  trayChanges.addEventListener("change", sync);
  document.addEventListener("visibilitychange", sync);
  sync();
  return () => {
    trayChanges.removeEventListener("change", sync);
    document.removeEventListener("visibilitychange", sync);
  };
}

// watchWindowFocus — для анимаций: окно видно И в фокусе. Когда человек
// переключился в игру или другое приложение, окно Evasion часто остаётся
// открытым за ней или на втором мониторе — и без этой проверки продолжало бы
// перерисовывать кольцо и живой фон каждый кадр, отнимая видеокарту у игры.
// Статус движка отслеживаем и без фокуса, второстепенные панели ждут возврата.
export function watchWindowFocus(change: (active: boolean) => void, reduceMotion?: MediaQueryList) {
  let active: boolean | undefined;
  // Окно, показанное из трея, может получить системный фокус без фокуса
  // страницы: мышь над окном тоже считается, иначе живой взгляд на кольцо
  // застал бы его на паузе. В полноэкранной игре мыши над Evasion нет.
  let hovered = false;
  const sync = () => {
    if (!visible()) hovered = false;
    const next = visible() && !reduceMotion?.matches && (document.hasFocus() || hovered);
    if (next === active) return;
    active = next;
    change(next);
  };
  const over = () => { if (visible() && !hovered) { hovered = true; sync(); } };
  const out = () => { hovered = false; sync(); };
  const root = document.documentElement;
  trayChanges.addEventListener("change", sync);
  document.addEventListener("visibilitychange", sync);
  window.addEventListener("focus", sync);
  window.addEventListener("blur", out);
  root.addEventListener("pointermove", over);
  root.addEventListener("pointerleave", out);
  reduceMotion?.addEventListener("change", sync);
  sync();
  return () => {
    trayChanges.removeEventListener("change", sync);
    document.removeEventListener("visibilitychange", sync);
    window.removeEventListener("focus", sync);
    window.removeEventListener("blur", out);
    root.removeEventListener("pointermove", over);
    root.removeEventListener("pointerleave", out);
    reduceMotion?.removeEventListener("change", sync);
  };
}

export function watchWindowMotion(change: (active: boolean) => void) {
  return watchWindowFocus(change, matchMedia("(prefers-reduced-motion: reduce)"));
}

export function startVisibleLoop(task: () => void | Promise<void>, delay: number | (() => number), watch = watchWindowActivity) {
  let active = false, pending = false, resumed = false;
  let timer: number | undefined;
  const run = async () => {
    if (!active || pending) return;
    window.clearTimeout(timer);
    pending = true;
    try {
      await task();
    } finally {
      pending = false;
      if (active) {
        if (resumed) {
          resumed = false;
          void run();
        } else {
          timer = window.setTimeout(run, typeof delay === "number" ? delay : delay());
        }
      }
    }
  };
  const unwatch = watch((visible) => {
    active = visible;
    window.clearTimeout(timer);
    resumed = visible && pending;
    if (visible) void run();
  });
  return {
    run,
    stop: () => {
      active = false;
      window.clearTimeout(timer);
      unwatch();
    },
  };
}

// The WebView can stay "visible" while its native window is minimised.
// Probe only on lifecycle events, never with an idle interval.
export function watchMinimise(isMinimised: () => Promise<boolean>) {
  let revision = 0;
  let timer: number | undefined;
  const cancel = () => { ++revision; window.clearTimeout(timer); };
  const restore = () => { cancel(); setMinimised(false); };
  const check = () => {
    cancel();
    const ticket = revision;
    timer = window.setTimeout(() => {
      void isMinimised().then((value) => {
        if (revision === ticket) setMinimised(value);
      }).catch(() => { if (revision === ticket && document.hasFocus()) restore(); });
    }, 160);
  };
  const visibility = () => { if (!document.hidden) restore(); };
  window.addEventListener("blur", check);
  window.addEventListener("focus", restore);
  document.addEventListener("visibilitychange", visibility);
  return { check, restore, stop() {
    cancel();
    window.removeEventListener("blur", check);
    window.removeEventListener("focus", restore);
    document.removeEventListener("visibilitychange", visibility);
  } };
}
