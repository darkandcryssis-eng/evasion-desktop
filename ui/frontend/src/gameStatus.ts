import type { GameFilterView } from "./api";
export function gameStatus(view: GameFilterView | undefined, busy: boolean, pollError = ""): string {
 if (busy) return "Применение…";
 if (pollError || view?.error) return "Нужна проверка";
 if (view?.armed && (!view.engineRunning || view.activeMode === "off")) return "Ждёт запуска игры";
 if (!view?.engineRunning || view.activeMode === "off") return "Выключен";
 if (!view.fresh) return "Ожидаем движок";
 const transportStatus: Record<string,string> = { tcp_unanswered: "Нет ответа на TCP-подключение", tls_unanswered: "Нет ответа на TLS-запрос", tls_closed: "TLS-соединение прервано", tcp_closed: "TCP-соединение прервано" };
 if (view.transport && transportStatus[view.transport.stage]) return transportStatus[view.transport.stage];
 if (view.stats?.tunnel) return view.transport?.responding ? "Есть обмен через игровой маршрут" : "Игровой маршрут готов";
 if (view.adaptive.helping) return "Помогаем подключиться";
 if (view.adaptive.responsive) return "Обнаружен сетевой обмен";
 return view.targets.length ? "Игра / лаунчер обнаружены" : "Ожидаем игру";
}

export function gameConnectionNote(view: GameFilterView | undefined): string {
 if (!view?.engineRunning || !view.fresh || view.activeMode === "off" || view.error) return "";
 if (view.stats?.tunnel && ["tcp_unanswered","tls_unanswered","tls_closed","tcp_closed"].includes(view.transport?.stage??"")) return "Сервер не ответил. Проверьте подписку и перезапустите лаунчер.";
 switch (view.transport?.stage) {
  case "tcp_unanswered": return "Сервер не отвечает. Возможно, заблокирован адрес или недоступен маршрут.";
  case "tls_unanswered": return "Соединение есть, но сервер не прислал данные. Попробуйте запасное подключение.";
  case "tls_closed": return "Подключение прервано. При следующей попытке Evasion сменит способ обхода.";
  case "tcp_closed": return "Соединение закрылось до ответа сервера. Проверьте вход в игре.";
  default: return "";
 }
}
