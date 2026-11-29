// «Инструменты»: Telegram, игры и музыка в одной вкладке. Плитки оживают при наведении,
// клик открывает раздел целиком — с кнопкой «назад» к плиткам.
import { useState, type ReactNode } from "react";
import { api, type AppState, type GameFilterView, type YandexMusicView } from "../api";
import { gameStatus } from "../gameStatus";
import { usePoll } from "../hooks";
import { musicStatus } from "../musicStatus";
import { Badge, Icon, PageHead, type IconName, type Tone } from "../ui";
import type { Page } from "../types";

export const toolPages: Page[] = ["telegram", "games", "music", "diagnostics"];

const tgTop = ["Прокси", "Звонки", "Маскировка", "Медиа", "Резервные узлы", "Одна кнопка"];
const tgBottom = ["Cloudflare WARP", "DC 1–5", "Без VPN", "Подбор маршрута", "Локальный прокси", "Журнал звонков"];
const tracks = ["Полночь", "Бетон", "Двор", "Неон", "Ветер", "Сон"];
const checks = ["Discord", "YouTube", "Telegram", "Instagram"];

export function ToolsScreen({ state, onOpen }: { state: AppState | null; onOpen: (p: Page) => void }) {
  const music = usePoll<YandexMusicView>(() => api.getYandexMusic(), 3000);
  const games = usePoll<GameFilterView>(() => api.getGameFilter(), 3000);
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState("");

  const tg = state?.telegram;
  const phase = state?.engine?.phase ?? "stopped";
  const tgOn = Boolean(tg?.running);
  const ms = musicStatus(music.value);
  const gameOn = Boolean(games.value?.engineRunning && games.value.activeMode !== "off") || Boolean(games.value?.armed);

  const quick = async (id: string, fn: () => Promise<unknown>, ok: (r: unknown) => string) => {
    setBusy(id); setNotice("");
    try { setNotice(ok(await fn())); } catch (e) { setNotice(String(e).replace(/^Error:\s*/, "")); } finally { setBusy(""); }
  };

  return (
    <div className="page-body page-body--wide tools">
      <PageHead kicker="Инструменты" title="Всё под рукой" note="Telegram, игры, музыка и проверка связи. Наведите на плитку, чтобы оживить её, нажмите — чтобы открыть раздел." />

      <div className="bento">
        <Tool className="bento__hero" onOpen={() => onOpen("telegram")} label="Открыть Telegram"
          title="Telegram" sub="Прокси и звонки через обход" badge={tgOn ? "Прокси работает" : "Выключен"} tone={tgOn ? "success" : "neutral"} hero>
          <div className="marquee" aria-hidden="true">
            <div className="marquee__row"><div className="marquee__track">{[...tgTop, ...tgTop].map((t, i) => <span key={i} className="chip-xl">{t}</span>)}</div></div>
            <div className="marquee__ruler" />
            <div className="marquee__row marquee__row--back"><div className="marquee__track marquee__track--slow">{[...tgBottom, ...tgBottom].map((t, i) => <span key={i} className="chip-sm">{t}</span>)}</div></div>
          </div>
        </Tool>

        <Tool onOpen={() => onOpen("music")} label="Открыть музыку" icon="music" title="Музыка" sub="Яндекс Музыка без цензуры" badge={ms.badge} tone={ms.tone}>
          <div className="picker" aria-hidden="true">
            <span className="picker__mark"><Icon name="right" size={12} /></span>
            <div className="picker__list">{[...tracks, ...tracks.slice(0, 3)].map((t, i) => <span key={i} className="picker__item">{t}</span>)}</div>
            <span className="picker__swap"><s>clean</s><Icon name="right" size={11} /><b>explicit</b></span>
          </div>
        </Tool>

        <Tool onOpen={() => onOpen("games")} label="Открыть игры" icon="game" title="Игры" sub="Обход только для выбранной игры" badge={gameOn ? gameStatus(games.value, false) : "Выключен"} tone={gameOn ? "success" : "neutral"}>
          <div className="pulse-line" aria-hidden="true">
            <svg viewBox="0 0 800 120" preserveAspectRatio="none"><g className="pulse-line__track">
              {[0, 400].map((x) => <g key={x} transform={`translate(${x} 0)`}>
                <path d="M0 64 H40 L48 60 L56 70 L62 64 H96 L104 22 L112 98 L118 64 H170 L176 58 L182 70 L188 64 H232 L240 30 L248 92 L254 64 H300 L306 60 L312 68 L318 64 H346 L354 14 L362 104 L368 64 H400" />
                <circle cx="104" cy="22" r="4" /><circle cx="240" cy="30" r="4" /><circle cx="354" cy="14" r="4" />
              </g>)}
            </g></svg>
          </div>
        </Tool>
      </div>

      <div className="bento bento--row2">
        <Tool className="toolcard--wide" onOpen={() => onOpen("diagnostics")} label="Открыть диагностику" icon="pulse" title="Диагностика"
          sub="Проверка связи, журнал подключений и отчёт разработчику" badge={phase === "running" ? "Обход работает" : "Обход выключен"} tone={phase === "running" ? "success" : "neutral"}>
          <div className="scan" aria-hidden="true">
            <span className="scan__beam" />
            {checks.map((c, i) => <span key={c} className="scan__row" style={{ animationDelay: `${0.35 + i * 0.45}s` } as never}><i />{c}<b>ok</b></span>)}
          </div>
        </Tool>
        <Small icon="refresh" title="Перезапуск Discord" sub="Без DoH — обход цепляется надёжнее" busy={busy === "discord"}
          onClick={() => void quick("discord", () => api.restartDiscord(), (r) => (typeof r === "string" && r) || "Discord перезапущен")} />
        <Small icon="send" title="Прокси в Telegram" sub="Подключить одной ссылкой" busy={busy === "tg"}
          onClick={() => void quick("tg", () => api.openTelegramProxy(), () => "Подтвердите подключение прокси в Telegram")} />
      </div>
      {notice && <p className="tools__notice" role="status">{notice}</p>}
    </div>
  );
}

function Tool({ title, sub, badge, tone, icon, hero, className = "", label, onOpen, children }: {
  title: string; sub: string; badge: string; tone: Tone; icon?: IconName; hero?: boolean; className?: string; label: string; onOpen: () => void; children: ReactNode;
}) {
  return (
    <button type="button" className={`toolcard${hero ? " toolcard--hero" : ""} ${className}`} aria-label={`${label}: ${badge}`} onClick={onOpen}>
      <span className="toolcard__head">
        <span className="toolcard__title">{icon && <Icon name={icon} size={16} />}{title}</span>
        <span className="toolcard__sub">{sub}</span>
        <span className="toolcard__badge"><Badge tone={tone}>{badge}</Badge></span>
      </span>
      <span className="toolcard__art">{children}</span>
      <span className="toolcard__go" aria-hidden="true"><Icon name="right" size={14} /></span>
    </button>
  );
}

function Small({ icon, title, sub, busy, onClick }: { icon: IconName; title: string; sub: string; busy?: boolean; onClick: () => void }) {
  return (
    <button type="button" className="toolcard toolcard--small" disabled={busy} aria-busy={busy} onClick={onClick}>
      <span className="toolcard__title"><Icon name={icon} size={16} />{title}</span>
      <span className="toolcard__sub">{busy ? "Подождите…" : sub}</span>
    </button>
  );
}

// Раздел, открытый из «Инструментов»: сверху — возврат к плиткам.
export function ToolPage({ onBack, children }: { onBack: () => void; children: ReactNode }) {
  return (
    <>
      <div className="tool-back"><button type="button" className="tool-back__btn" onClick={onBack}><Icon name="right" size={14} />Инструменты</button></div>
      {children}
    </>
  );
}
