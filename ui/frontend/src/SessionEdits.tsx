import { useEffect, useRef, useState } from "react";
import { api, errorText, type CustomIPs } from "./api";
import { loadOptions, savePreference, servicesOff, type ServiceId } from "./preferences";
import type { EngineController } from "./useEngine";
import { Button } from "./ui";

// Kept above the route switch so that changing pages does not lose a pending edit.
export function useSessionEdits(engine: EngineController) {
  const [off, setOff] = useState(() => servicesOff(loadOptions()));
  const [ip, setIP] = useState<{before: CustomIPs; after: CustomIPs} | null>(null);
  const [revision, bump] = useState(0);
  const [restoring, setRestoring] = useState(false);
  const [error, setError] = useState("");
  const active = engine.state?.engine;
  const running = active?.phase === "running";
  const applied = active?.options ? servicesOff({...active.options,servicesOff:active.options.servicesOff || ""}) : [];
  const changed = !!active?.options && [...applied].sort().join() !== [...off].sort().join();
  const session = active?.startedAt;
  const previous = useRef(session);
  useEffect(() => {
    if (previous.current !== session || !running) { setIP(null); setError(""); }
    previous.current = session;
  }, [session, running]);
  function save(next: ServiceId[]) {
    setOff(next);
    savePreference("evasion-connection-options", JSON.stringify({...loadOptions(), servicesOff:next.join(",")}));
  }
  function remember(before: CustomIPs | null, after: CustomIPs) {
    if (!before || !running) return;
    setIP(old => {
      const first = old?.before ?? before;
      return first.text === after.text ? null : {before:first, after};
    });
  }
  async function undo() {
    if (engine.busy || restoring) return;
    setRestoring(true); setError("");
    try {
      if (ip) {
        const current = await api.getCustomIPs();
        if (current.text !== ip.after.text) {
          setIP(null); bump(n => n+1);
          throw new Error("Список IP-адресов уже изменился. Проверьте его перед подключением.");
        }
        await api.setCustomIPs(ip.before.text);
        setIP(null); bump(n => n+1);
      }
      if (changed) save(applied);
    } catch (e) { setError(errorText(e)); }
    finally { setRestoring(false); }
  }
  return {off, save, remember, revision, undo, restoring, error, pending:running && (changed || !!ip)};
}

export type SessionEdits = ReturnType<typeof useSessionEdits>;

export function SessionNotice({ edits, busy, onApply }: {
  edits: SessionEdits; busy: boolean; onApply: () => void;
}) {
  const disabled = busy || edits.restoring;
  return <section className="pending-session" aria-hidden={!edits.pending} aria-label="Изменения подключения">
    <span>{edits.error || "Применить изменения в этой сессии?"}</span>
    <Button kind="solid" icon="refresh" disabled={disabled || !edits.pending} onClick={onApply}>Переподключить</Button>
    <Button kind="ghost" disabled={disabled || !edits.pending} onClick={()=>void edits.undo()}>Отменить</Button>
  </section>;
}
