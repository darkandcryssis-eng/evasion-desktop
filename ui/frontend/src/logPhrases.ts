// The session window shows the journal in plain words: known events get a short phrase, everything technical is left out.
export type Line = { msg: string; attrs: string };

export const HOSTS_UNAVAILABLE_WARNING = "Файл hosts закрыт для записи, обход работает без запасных адресов";

type Say = (attr: (key: string) => string, found: RegExpMatchArray, line: Line) => string | string[];

const YOUTUBE_STATE: Record<string, string> = {
  healthy: "YouTube: видео отвечает",
  recovered: "YouTube: связь восстановлена",
  degraded: "YouTube: связь просела",
  recovering: "YouTube: подбираем способ обхода",
  unavailable: "YouTube: способ пока не найден",
  dns_error: "YouTube: нет адресов от DNS",
  network_down: "YouTube: нет сети",
};

const PHRASES: [RegExp, Say][] = [
  [/^YouTube: состояние автоподбора/, (a) => YOUTUBE_STATE[a("состояние")] ?? ""],
  [/^YouTube: профиль работает через раз/, () => "YouTube: ищем способ надёжнее"],
  [/^ротация: смена стратегии после срыва/, (a) => { const name = serviceOf(a("группа")) || serviceOf(a("sni")); return name ? `${name}: меняем способ обхода` : ""; }],
  [/^резерв Instagram: соединения срываются/, () => "Instagram и Threads уходят в WARP"],
  [/^резерв Instagram: туннель WARP готов/, () => "Туннель для Instagram готов"],
  [/^резерв Instagram: Instagram и Threads идут через WARP/, () => "Instagram идёт через WARP"],
  [/^резерв Instagram: туннель WARP не/, () => "Туннель для Instagram не поднялся"],
  [/^голос Discord: туннель готов/, () => "Голос Discord идёт через WARP"],
  [/^голос Discord: запасной туннель готов/, () => "Запасной туннель голоса готов"],
  [/^поток звука Discord: звук от сервера идёт/, () => "Голос Discord: звук идёт"],
  [/^поток звука Discord: сводка/, (a) => Number(a("пакетов_сервера")) > 0 ? "Голос Discord: звук идёт" : "Голос Discord: сервер молчит"],
  [/^самопроверка Discord$/, (a, _, line) => {
    if (a("итог") !== "ok") return "Discord: проверка не прошла";
    const ms = line.attrs.match(/TLS (\d+) мс/)?.[1];
    return ms ? `Discord отвечает за ${ms} мс` : "Discord отвечает";
  }],
  [/^прокси Discord: соединения клиента/, (_a, _f, line) => traffic(line.attrs)],
  [/^подбор адреса Discord: клиент переведён/, () => "Discord: найден рабочий адрес"],
  [/^QUIC заблокирован/, (a) => `${serviceOf(a("sni")) || "Видео"}: идёт по TCP`],
  [/^маршрут по умолчанию: стороннего VPN нет/, () => "Сторонний VPN не найден"],
  [/^маршрут по умолчанию: VPN-туннеля нет, в Windows включён сторонний прокси/, () => "Включён сторонний прокси"],
  [/^маршрут по умолчанию: VPN-туннеля нет, запущен VPN-клиент/, (a) => `Запущен ${a("клиент").replace(/\.exe$/i, "")}: туннеля нет`],
  [/^обнаружен сторонний VPN/, () => "Включён сторонний VPN"],
  [/^восстановлен профиль обхода Telegram/, () => "Telegram: способ обхода восстановлен"],
  [/^Запуск: .*движок готов через (\d+) мс/, (_a, found) => `Обход запущен за ${(Number(found[1]) / 1000).toFixed(1).replace(".", ",")} с`],
  [/^стратегия по группе \(ротация\)/, () => ""],
  [/^стратегия по группе/, (a) => `Обход${service(a("группа"))} подобран`],
  [/^стратегия цели сменилась/, () => "Способ обхода обновлён"],
  [/^стратегия закреплена/, () => "Способ обхода закреплён"],
  [/^ступень стратегии изменилась/, () => "Сила обхода изменена"],
  [/^обвал портфеля снят/, () => "Рабочий способ обхода найден"],
  [/^полный обвал портфеля/, () => "Ищем новый способ обхода"],
  [/^переклейка RTC-портов включена/, () => "Голос Discord под защитой"],
  [/^десинк голоса применён \(звонок Telegram/, () => "Звонок Telegram идёт через обход"],
  [/^десинк голоса применён/, () => "Голос Discord идёт через обход"],
  [/^голос: сервер дёргается/, () => "Голосовой сервер сменён"],
  [/^QUIC переписан/, () => "Быстрый протокол под защитой"],
  [/^YouTube: прямой обход восстановлен/, () => "YouTube снова идёт через обход"],
  [/^YouTube: прямой обход нестабилен/, () => "YouTube идёт через VPN"],
  [/^tunnel: рукопожатие прошло/, () => "Запасной маршрут подключён"],
  [/^transport_fallback: применён блок/, () => "Запасные адреса подключены"],
  [/^свой список IP подключён/, () => "Свой список адресов подключён"],
  [/^blocklist: обновлён/, () => "Список сайтов обновлён"],
  [/^игровой фильтр включён/, () => "Игровой режим включён"],
  [/^конфигурация перечитана/, () => "Настройки применены"],
  [/^начало соединения обработано/, () => "Соединение прошло через обход"],
  [/^соединение с сервером не установлено/, () => "Сервер молчит, пробуем снова"],
  [/^базовый RTT измерен/, () => "Скорость сети измерена"],
  // Logged for every outcome, and a baseline probe reads the other way round: say only that a check ran.
  [/^проба выполнена/, () => "Проверяем связь"],
  [/^круг проб не удался/, () => "Повторяем проверку связи"],
  [/^связность восстановлена/, () => "Связь восстановлена"],
  [/^ТРЕВОГА: связность потеряна/, () => "Связь пропала, ждём сеть"],
  [/^точка наблюдения сменилась/, () => "Сеть сменилась, настраиваемся"],
  [/^(тёплый старт: наблюдения загружены|оценки прогреты из журнала)/, () => "Вспомнили настройки этой сети"],
  [/^Запуск: Discord перезапущен/, () => "Discord перезапущен"],
];

// Engine group names (discord_cdn, googlevideo) are internal: name the service, or nothing.
const SERVICES: [RegExp, string][] = [
  [/^discord|(^|\.)(discord(app)?\.(com|gg|net|media)|discord-attachments-uploads-prd\.storage\.googleapis\.com)$/, "Discord"],
  [/^(youtube|googlevideo|video|ytimg)|(^|\.)(youtube\.com|googlevideo\.com|ytimg\.com|ggpht\.com|youtu\.be)$/, "YouTube"],
  [/^telegram|(^|\.)(telegram\.org|t\.me)$/, "Telegram"],
  [/(^|\.)threads\.(com|net)$/, "Threads"],
  [/^(instagram|meta)|(^|\.)(instagram\.com|cdninstagram\.com|fbcdn\.net|facebook\.com|fbsbx\.com)$/, "Instagram"],
];
function serviceOf(name: string): string {
  return SERVICES.find(([pattern]) => pattern.test(name.toLowerCase()))?.[1] ?? "";
}
function service(group: string): string {
  const name = serviceOf(group);
  return name ? ` для ${name}` : "";
}

function size(bytes: number): string {
  if (bytes >= 1 << 20) return `${(bytes / (1 << 20)).toFixed(1).replace(".", ",")} МБ`;
  return `${Math.max(1, Math.round(bytes / 1024))} КБ`;
}

// The proxy summary lists every host; the feed says how each service is doing in total.
function traffic(summary: string): string[] {
  const totals = new Map<string, { conns: number; lost: number; down: number }>();
  Array.from(summary.matchAll(/(\S+): соединений (\d+), открыто \d+, без ответа (\d+), отправлено \d+ Б, получено (\d+) Б/g)).forEach((m) => {
    const name = serviceOf(m[1].replace(/^узлы=/, ""));
    if (!name) return;
    const t = totals.get(name) ?? { conns: 0, lost: 0, down: 0 };
    t.conns += Number(m[2]); t.lost += Number(m[3]); t.down += Number(m[4]);
    totals.set(name, t);
  });
  return Array.from(totals).map(([name, t]) => t.lost * 2 > t.conns
    ? `${name}: ${t.lost} из ${t.conns} без ответа`
    : `${name}: принято ${size(t.down)}`);
}

export function plain(line: Line): string {
  return said(line)[0] ?? "";
}

function said(line: Line): string[] {
  const text = sayOne(line);
  return (Array.isArray(text) ? text : [text]).filter(Boolean);
}

function sayOne(line: Line): string | string[] {
  if (line.msg === HOSTS_UNAVAILABLE_WARNING) return line.msg;
  const attr = (key: string) => line.attrs.match(new RegExp(`(?:^|\\s)${key}=(\\S+)`))?.[1] ?? "";
  for (const [pattern, say] of PHRASES) {
    const found = line.msg.match(pattern);
    if (found) return say(attr, found, line);
  }
  // The shell and the Telegram proxy already write whole sentences for people.
  return /^[А-ЯЁ][а-яё]+ [^:]{2,24}$/.test(line.msg) ? line.msg : "";
}

// The newest distinct phrases, oldest first.
export function phrases(lines: Line[], limit: number): string[] {
  const found: string[] = [];
  for (let i = lines.length - 1; i >= 0 && found.length < limit; i--) {
    for (const text of said(lines[i]).reverse()) if (!found.includes(text)) found.push(text);
  }
  return found.reverse();
}

// What the game filter is waiting for, from the games the user added and the programs running now.
export function gameEvents(executables: string[], running: string[], round: number): Said[] {
  const live = new Set(running.map((path) => path.toLowerCase()));
  return executables.map((path) => {
    const name = path.slice(Math.max(path.lastIndexOf("\\"), path.lastIndexOf("/")) + 1).replace(/\.exe$/i, "");
    const text = live.has(path.toLowerCase()) ? `Игра запущена: ${name}` : `Ждём запуск: ${name}`;
    return { key: `game|${round}|${text}`, text };
  });
}

// Every phrase of the journal in order, each tied to the event it came from: the feed shows an event once.
// keep: a state the user must see even when it was logged before the feed opened.
export type Said = { key: string; text: string; keep?: boolean };
const KEEP = /^(Сторонний VPN не найден|Включён сторонний|Запущен .*: туннеля нет)/;
export function events(lines: (Line & { at?: string })[]): Said[] {
  return lines.flatMap((line) => said(line).map((text) => ({ key: `${line.at ?? ""}|${text}`, text, ...(KEEP.test(text) ? { keep: true } : {}) })));
}
