import type { NetworkTuningView, TargetGroup, TelegramState } from "./api";

type Health = NetworkTuningView["health"];
const checks = ["media_transport", "image", "site"] as const;

export function youtubeChecks(health: Health, enabled: boolean) {
  // The engine may return a partial set in any order, or the previous session.
  const current = enabled && health?.fresh && health.phase !== "mobile_allowlist" ? health : undefined;
  return checks.map(target => {
    const check = current?.checks.find(item => item.target === target);
    const waiting = target === "media_transport" && !current?.mediaObserved;
    return { target, check: waiting ? undefined : check };
  });
}

export function domainInfo(groups: TargetGroup[]) {
  const domains = new Set(groups.flatMap(group => group.domains));
  const methods = new Set(groups.map(group => group.active).filter(Boolean));
  return {
    count: groups.length ? String(domains.size) : "—",
    domains: [...domains].join(", "),
    method: [...methods].join(", ") || "Автоматически",
  };
}

export function telegramActivity(state: TelegramState | undefined, now = Date.now()) {
  const stamp = Date.parse(state?.lastDataAt ?? "");
  const valid = Number.isFinite(stamp) && stamp > 0;
  const age = valid ? Math.max(0, now - stamp) : Infinity;
  const last = !valid ? "—" : age < 15000 ? "Только что" :
    new Date(stamp).toLocaleTimeString("ru", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  const exchange = !state ? "—" : !state.running ? "Остановлен" :
    state.phase === "degraded" ? "Связь нестабильна" : state.phase === "connecting" ? "Подключение" :
    state.phase === "online" && age < 15000 ? "Идёт" : "Ожидание";
  return { last, exchange };
}
