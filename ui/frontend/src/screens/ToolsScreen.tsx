// «Инструменты»: Telegram, игры и музыка в одной вкладке. Плитки оживают при наведении,
// клик открывает раздел целиком — с кнопкой «назад» к плиткам.
import { plane, notes, keys, relay } from "../toolArt";
import { useState, type ReactNode } from "react";
import { api, type AppState, type GameFilterView, type YandexMusicView } from "../api";
import { gameStatus } from "../gameStatus";
import { usePoll } from "../hooks";
import { musicStatus } from "../musicStatus";
import { Badge, BrandLogo, Icon, PageHead, type Tone } from "../ui";
import type { Page } from "../types";

export const toolPages: Page[] = ["telegram", "games", "music", "diagnostics"];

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
      <PageHead title="Инструменты" />

      <div className="tiles">
        <Tool title="Telegram" sub="Сообщения и звонки" badge={tgOn ? "Включён" : "Выключен"} tone={tgOn ? "success" : "neutral"}
          onOpen={() => onOpen("telegram")} className="t0">{plane}</Tool>
        <Tool title="Музыка" sub="Яндекс Музыка" badge={ms.badge} tone={ms.tone}
          onOpen={() => onOpen("music")} className="t1">{notes}</Tool>
        <Tool title="Игры" sub="Только выбранные игры" badge={gameOn ? gameStatus(games.value, false) : "Выключен"} tone={gameOn ? "success" : "neutral"}
          onOpen={() => onOpen("games")} className="t2">{keys}</Tool>
        <Tool title="Проверка связи" sub="Журнал и отчёт" badge={phase === "running" ? "Обход включён" : "Диагностика"} tone={phase === "running" ? "success" : "neutral"}
          onOpen={() => onOpen("diagnostics")} className="t3">{relay}</Tool>
      </div>
      <h3 className="fast">Быстрые действия</h3>
      <div className="tiles">
        <button type="button" className="shortcut" disabled={!!busy}
          onClick={() => void quick("discord", () => api.restartDiscord(), r => typeof r === "string" && r || "Discord перезапущен")}>
          <span><BrandLogo name="discord" size={23} /></span>{busy === "discord" ? "Подождите…" : "Перезапустить Discord"}<Icon name="refresh" size={16} />
        </button>
        <button type="button" className="shortcut" disabled={!!busy}
          onClick={() => void quick("tg", () => api.openTelegramProxy(), () => "Подтвердите подключение в Telegram")}>
          <span><BrandLogo name="telegram" size={23} /></span>{busy === "tg" ? "Подождите…" : "Подключить Telegram"}<Icon name="external" size={16} />
        </button>
      </div>
      {notice && <p className="tools__notice" role="status">{notice}</p>}
    </div>
  );
}

function Tool({ title, sub, badge, tone, className, onOpen, children }: {
  title: string; sub: string; badge: string; tone: Tone; className: string; onOpen: () => void; children: ReactNode;
}) {
  return (
    <button type="button" className={"tile " + className} aria-label={`Открыть ${title}: ${badge}`} onClick={onOpen}>
      <span className="art" aria-hidden="true">{children}</span>
      <span className="name"><strong>{title}</strong><small>{sub}</small></span>
      <span className="enter"><Icon name="external" size={15} /></span>
      <Badge tone={tone}>{badge}</Badge>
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
