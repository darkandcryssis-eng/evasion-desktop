import type { YandexMusicView } from "./api";

// Состояние вкладки «Музыка» одной строкой: что показать и какую кнопку предложить.
export type MusicPhase =
  | "loading" | "unavailable" | "off" | "standalone" | "busy" | "noym"
  | "install" | "update" | "repair" | "paused" | "waiting" | "working";

export type MusicAction = "enable" | "closeStandalone" | "selectFolder" | "install" | "toggle" | "restartYM" | "";

export type MusicStatus = {
  phase: MusicPhase;
  tone: "neutral" | "accent" | "success" | "warning";
  badge: string;
  title: string;
  note: string;
  action: MusicAction;
  label: string;
  on: boolean;
};

export function musicStatus(view: YandexMusicView | undefined): MusicStatus {
  const s = (phase: MusicPhase, tone: MusicStatus["tone"], badge: string, title: string, note: string, action: MusicAction = "", label = "", on = false): MusicStatus =>
    ({ phase, tone, badge, title, note, action, label, on });
  if (!view) return s("loading", "neutral", "Проверка", "Проверяем Яндекс Музыку…", "");
  if (!view.available) return s("unavailable", "neutral", "Недоступно", "Только для Windows и macOS", "Десктопная Яндекс Музыка выходит только для Windows и macOS.");
  if (view.standalone) return s("standalone", "warning", "Мешает F_ckCensor", "Запущена отдельная программа F_ckCensor",
    "Evasion делает то же самое сам. Закроем F_ckCensor, уберём его из автозапуска и продолжим здесь — история и настройки сохранятся.", "closeStandalone", "Заменить F_ckCensor");
  const st = view.state;
  if (!view.enabled || !view.running || !st) return s("off", "neutral", "Выключено", "Музыка без цензуры выключена",
    view.ymDir ? "Яндекс Музыка найдена. Включите — Evasion поставит патч и перезапустит её."
      : "Включите — Evasion сам найдёт Яндекс Музыку, поставит патч и перезапустит её.", "enable", "Включить");
  if (st.busy) return s("busy", "accent", "Подождите", capitalize(st.busy), "Яндекс Музыка закроется и запустится снова.", "", "", true);
  switch (st.patch) {
    case "noym": return s("noym", "warning", "Не найдена", "Яндекс Музыка не найдена",
      "Установите десктопную Яндекс Музыку или укажите папку, где она лежит.", "selectFolder", "Указать папку", true);
    case "none": return s("install", "accent", "Нужен патч", "Патч не установлен",
      "Патч встраивает подмену треков в Яндекс Музыку. Она перезапустится.", "install", "Установить патч", true);
    case "outdated": return s("update", "warning", "Патч устарел", "Яндекс Музыка обновилась — патч устарел",
      "Обновите патч, чтобы треки снова играли без цензуры.", "install", "Обновить патч", true);
    case "broken": return s("repair", "warning", "Патч повреждён", "Патч повреждён — Яндекс Музыка может не запуститься",
      "Восстановите патч: Evasion вернёт файлы и поставит его заново.", "install", "Восстановить", true);
  }
  if (!st.enabled) return s("paused", "neutral", "На паузе", "Подмена на паузе",
    "Яндекс Музыка играет обычные версии треков. Патч остаётся на месте.", "toggle", "Продолжить", true);
  if (!st.connected) return s("waiting", "accent", "Ждёт Яндекс Музыку", "Готово — откройте Яндекс Музыку",
    "Подмена включится, как только Яндекс Музыка запустится.", "restartYM", "Запустить Яндекс Музыку", true);
  return s("working", "success", "Работает", "Музыка без цензуры работает",
    st.reachable ? "Треки играют без запикивания, удалённые альбомы снова на месте." : "Список замен сейчас недоступен: GitHub не отвечает. Пока он не загрузится, играют обычные версии.",
    "toggle", "Пауза", true);
}

function capitalize(text: string): string {
  return text ? text[0].toUpperCase() + text.slice(1) : text;
}

// Когда был трек из истории: «только что», «5 мин назад», «вчера, 21:40».
export function playedAgo(time: number, now = Date.now()): string {
  const diff = Math.max(0, now - time);
  const min = Math.floor(diff / 60000);
  if (min < 1) return "только что";
  if (min < 60) return `${min} мин назад`;
  const d = new Date(time);
  const hm = `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`;
  const today = new Date(now);
  const sameDay = d.toDateString() === today.toDateString();
  if (sameDay) return `сегодня, ${hm}`;
  const yesterday = new Date(now - 86400000);
  if (d.toDateString() === yesterday.toDateString()) return `вчера, ${hm}`;
  return `${String(d.getDate()).padStart(2, "0")}.${String(d.getMonth() + 1).padStart(2, "0")}, ${hm}`;
}
