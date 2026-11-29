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
const checks = ["Discord", "YouTube", "Telegram", "Instagram"];

/* Музыка: звуковая волна с запиканным куском посередине. Курсор воспроизведения
   доходит до него — и кусок вырастает и окрашивается: трек без цензуры. */
const waveBars: [number, number][] = [[18, 0.29], [35, 0.93], [57, 1.02], [50, 0.6], [52, 0.88], [32, 0.1], [23, 0.1], [45, 0.33], [48, 1.09], [57, 0.68], [41, 0.5], [25, 0.94], [30, 0.73], [54, 0.48], [51, 1.27], [51, 1.12], [43, 0.39], [21, 0.92], [37, 0.84], [51, 1.4], [69, 1.17], [45, 0.46], [40, 1.57], [21, 0.19], [38, 0.67], [49, 1.21], [55, 0.24], [54, 0.78]];
const MUTED_FROM = 10, MUTED_TO = 17;
function MusicWave() {
  return (
    <span className="mwave" aria-hidden="true">
      {waveBars.map(([h, d], i) => {
        const muted = i >= MUTED_FROM && i <= MUTED_TO;
        return <i key={i} className={muted ? "mwave__bar mwave__bar--muted" : "mwave__bar"} style={{ height: h, animationDelay: muted ? `${(i - MUTED_FROM) * 0.04}s` : `-${d}s` }} />;
      })}
      <span className="mwave__mute" />
      <span className="mwave__head" />
    </span>
  );
}

/* Игры: геймпад покачивается в воздухе, стики крутятся, как маленькие
   пластинки, кнопки по очереди вспыхивают фирменным градиентом. */
function GamePad() {
  return (
    <span className="gpad-stage" aria-hidden="true">
      <span className="gpad-shade" />
      <span className="gpad">
        <span className="gpad__shoulder gpad__shoulder--l" />
        <span className="gpad__shoulder gpad__shoulder--r" />
        <svg className="gpad__body" width="220" height="124" viewBox="0 0 220 124">
          <defs>
            <linearGradient id="evasion-gpad-body" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stopColor="#26262d" /><stop offset=".55" stopColor="#17171c" /><stop offset="1" stopColor="#0f0f13" /></linearGradient>
            <linearGradient id="evasion-gpad-bar" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stopColor="#ff3a12" /><stop offset=".55" stopColor="#d1104a" /><stop offset="1" stopColor="#5a2bff" /></linearGradient>
          </defs>
          <path d="M62 16H158C186 16 204 36 210 66L215 94C218 112 198 122 185 110L165 92H55L35 110C22 122 2 112 5 94L10 66C16 36 34 16 62 16Z" fill="url(#evasion-gpad-body)" />
          <path d="M62 17H158C182 17 199 33 206 58" fill="none" stroke="rgba(255, 255, 255, .12)" strokeWidth="1.5" strokeLinecap="round" />
          <rect x="90" y="24" width="40" height="4" rx="2" fill="url(#evasion-gpad-bar)" />
        </svg>
        <span className="gpad__dpad gpad__dpad--v" />
        <span className="gpad__dpad gpad__dpad--h" />
        <span className="gpad__menu gpad__menu--l" />
        <span className="gpad__menu gpad__menu--r" />
        <span className="gpad__well gpad__well--l"><span className="gpad__orbit"><span className="gpad__cap" /></span></span>
        <span className="gpad__well gpad__well--r"><span className="gpad__cap gpad__cap--r" /></span>
        <span className="gpad__ring" />
        {[0, 1, 2, 3].map((n) => <span key={n} className={`gpad__btn gpad__btn--${n}`} />)}
      </span>
    </span>
  );
}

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

      <div className="toolgrid">
        <Tool className="toolgrid__hero" onOpen={() => onOpen("telegram")} label="Открыть Telegram"
          title="Telegram" sub="Прокси и звонки через обход" badge={tgOn ? "Прокси работает" : "Выключен"} tone={tgOn ? "success" : "neutral"} hero>
          <div className="marquee" aria-hidden="true">
            <div className="marquee__row"><div className="marquee__track">{[...tgTop, ...tgTop].map((t, i) => <span key={i} className="chip-xl">{t}</span>)}</div></div>
            <div className="marquee__ruler" />
            <div className="marquee__row marquee__row--back"><div className="marquee__track marquee__track--slow">{[...tgBottom, ...tgBottom].map((t, i) => <span key={i} className="chip-sm">{t}</span>)}</div></div>
          </div>
        </Tool>

        <Tool onOpen={() => onOpen("music")} label="Открыть музыку" icon="music" title="Музыка" sub="Яндекс Музыка без цензуры" badge={ms.badge} tone={ms.tone}>
          <MusicWave />
        </Tool>

        <Tool onOpen={() => onOpen("games")} label="Открыть игры" icon="game" title="Игры" sub="Обход только для выбранной игры" badge={gameOn ? gameStatus(games.value, false) : "Выключен"} tone={gameOn ? "success" : "neutral"}>
          <GamePad />
        </Tool>
      </div>

      <div className="toolgrid toolgrid--row2">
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
      {hero && <span className="lumen" aria-hidden="true"><i /><i /><i /></span>}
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
