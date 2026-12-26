import { useState } from "react";
import { BrowserOpenURL } from "../wailsjs/runtime/runtime";
import { api, type UpdateState } from "./api";
import { usePoll } from "./hooks";
import { Button, Icon } from "./ui";

function useUpdate() {
  const poll = usePoll<UpdateState>(() => api.getUpdate(), 1500);
  const [error, setError] = useState("");
  const run = (fn: () => Promise<unknown>) => { setError(""); void fn().catch((e) => setError(String(e))).finally(() => void poll.refresh()); };
  return { state: poll.value, error: error || poll.value?.error || "", install: () => run(api.installUpdate), check: () => run(api.checkUpdate) };
}

// Для значка «!» в навигации: есть ли неустановленное обновление.
export function useUpdateAvailable() {
  return usePoll<UpdateState>(() => api.getUpdate(), 5000).value?.available ?? false;
}

function InstallButton({ state, onInstall }: { state: UpdateState; onInstall: () => void }) {
  return <Button kind="solid" icon="download" disabled={state.downloading} onClick={onInstall}>{state.downloading ? `Скачиваем… ${state.progress}%` : "Обновить"}</Button>;
}

// Плашка поверх любой страницы: ничего не ставится, пока пользователь не нажмёт «Обновить».
const isMacOS = typeof navigator !== "undefined" && /Mac/i.test(navigator.platform || navigator.userAgent);

export function UpdateBanner() {
  const { state, error, install } = useUpdate();
  const [hidden, setHidden] = useState("");
  if (!state?.available || (hidden === state.latest && !state.downloading)) return null;
  const note = isMacOS
    ? `Сейчас ${state.current}. Откроется загрузка архива для ручной установки.`
    : `Сейчас ${state.current}. После обновления Evasion перезапустится и восстановит обход.`;
  return (
    <aside className="update-banner" role="status">
      <div className="update-banner__text">
        <strong>Доступно обновление {state.latest}</strong>
        <small>{error || note}</small>
      </div>
      <Button kind="ghost" icon="external" onClick={() => BrowserOpenURL(state.url)}>Что нового</Button>
      {!state.downloading && <Button kind="ghost" onClick={() => setHidden(state.latest)}>Позже</Button>}
      <InstallButton state={state} onInstall={install} />
    </aside>
  );
}

// Плитка «Обновления» на экране настроек: крупный номер версии на живом фоне.
export function UpdateTile() {
  const { state, error, install, check } = useUpdate();
  const dev = state?.current === "dev" || state?.current?.includes("-test.");
  const note = !state ? "Проверяем…" : error || (dev ? "Тестовая сборка · без обновлений"
    : state.available ? `Доступна версия ${state.latest}`
    : state.checkedAt ? "Последняя версия"
    : "Ждём проверки");
  return (
    <section className="settile settile--lumen" aria-label="Обновления">
      <div className="lumen" aria-hidden="true"><i /><i /><i /></div>
      <span className="settile__kicker">Обновления</span>
      <div>
        <strong className="settile__version">{state?.current ?? "—"}</strong>
        <small className="settile__note">{note}</small>
      </div>
      {state?.available ? <button type="button" className="lumen-btn lumen-btn--solid" disabled={state.downloading} onClick={install}><Icon name="download" size={14} />{state.downloading ? `Скачиваем… ${state.progress}%` : "Обновить"}</button>
        : <button type="button" className="lumen-btn" disabled={!state || dev || state.checking} onClick={check}><Icon name="refresh" size={14} />{state?.checking ? "Проверяем…" : "Проверить"}</button>}
    </section>
  );
}
