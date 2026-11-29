let trayHidden = false;
const trayChanges = new EventTarget();

export function setTrayHidden(hidden: boolean) {
  if (trayHidden === hidden) return;
  trayHidden = hidden;
  trayChanges.dispatchEvent(new Event("change"));
}

export function watchWindowActivity(change: (active: boolean) => void) {
  let active: boolean | undefined;
  const sync = () => {
    const next = !trayHidden && !document.hidden;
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
// Опросы данных идут по watchWindowActivity: они лёгкие и нужны свежими.
export function watchWindowFocus(change: (active: boolean) => void) {
  let active: boolean | undefined;
  // Окно, показанное из трея, может получить системный фокус без фокуса
  // страницы: мышь над окном тоже считается, иначе живой взгляд на кольцо
  // застал бы его на паузе. В полноэкранной игре мыши над Evasion нет.
  let hovered = false;
  const sync = () => {
    const next = !trayHidden && !document.hidden && (document.hasFocus() || hovered);
    if (next === active) return;
    active = next;
    change(next);
  };
  const over = () => { if (!hovered) { hovered = true; sync(); } };
  const out = () => { hovered = false; sync(); };
  const root = document.documentElement;
  trayChanges.addEventListener("change", sync);
  document.addEventListener("visibilitychange", sync);
  window.addEventListener("focus", sync);
  window.addEventListener("blur", sync);
  root.addEventListener("pointermove", over);
  root.addEventListener("pointerleave", out);
  sync();
  return () => {
    trayChanges.removeEventListener("change", sync);
    document.removeEventListener("visibilitychange", sync);
    window.removeEventListener("focus", sync);
    window.removeEventListener("blur", sync);
    root.removeEventListener("pointermove", over);
    root.removeEventListener("pointerleave", out);
  };
}

export function startVisibleLoop(task: () => void | Promise<void>, delay: number | (() => number)) {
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
  const unwatch = watchWindowActivity((visible) => {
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
