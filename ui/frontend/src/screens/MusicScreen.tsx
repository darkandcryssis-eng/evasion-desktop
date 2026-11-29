// Вкладка «Музыка»: обход цензуры в Яндекс Музыке (встроенное ядро F_ckCensor).
import { useEffect, useState } from "react";
import { BrowserOpenURL } from "../../wailsjs/runtime/runtime";
import { api, type YMAction, type YMHistoryItem, type YandexMusicView } from "../api";
import { usePoll } from "../hooks";
import { musicStatus, playedAgo } from "../musicStatus";
import { Badge, Button, Disclosure, Glass, Icon, Note, PageHead, Row, Ticker, Toggle } from "../ui";

const DATA_URL = "https://github.com/fcensor-data/FkCensorData";
const HOLDERS_URL = "https://fcensor-data.github.io/";

export function MusicScreen() {
  const poll = usePoll<YandexMusicView>(() => api.getYandexMusic(), 1500);
  const view = poll.value;
  const st = view?.state ?? null;
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const status = musicStatus(view);
  const working = Boolean(st?.busy) || busy;

  const act = async (fn: () => Promise<unknown>) => {
    setBusy(true); setError("");
    try { const next = await fn(); if (next && typeof next === "object" && "available" in next) poll.set(next as YandexMusicView); else await poll.refresh(); }
    catch (e) { setError(String(e).replace(/^Error:\s*/, "")); void poll.refresh(); }
    finally { setBusy(false); }
  };
  const run = (a: YMAction) => act(() => api.yandexMusicAction(a));
  const primary = () => {
    switch (status.action) {
      case "enable": return act(() => api.setYandexMusicEnabled(true));
      case "selectFolder": return act(() => api.yandexMusicSelectFolder());
      case "": return undefined;
      default: return run(status.action);
    }
  };
  const shown = error || view?.error || st?.error || "";
  const enabled = Boolean(view?.enabled && view.running);
  // папка видна и до включения модуля: её ищет Evasion, не дожидаясь ядра
  const ymDir = st?.ymDir || view?.ymDir || "";

  return (
    <div className="page-body">
      <PageHead kicker="Яндекс Музыка" title="Музыка без цензуры" note="Оригинальные версии зацензуренных треков и удалённые альбомы — прямо в приложении Яндекс Музыки."
        action={<Badge tone={status.tone} pulse={status.phase === "working" || status.phase === "busy"}>{status.badge}</Badge>} />

      <Glass className="launch" aria-busy={working}>
        <div className={`launch__pulse${status.phase === "working" ? " launch__pulse--on" : ""}`} aria-hidden="true"><i /><i /><i /><Icon name="music" size={20} /></div>
        <div className="launch__text"><strong>{status.title}</strong><small>{status.note}</small></div>
        <div className="launch__actions">
          {status.action && <Button kind={status.phase === "working" ? "soft" : "solid"} icon={status.phase === "working" ? undefined : status.action === "selectFolder" ? "folder" : "power"} disabled={!view || working} onClick={() => void primary()}>{working ? "Подождите…" : status.label}</Button>}
          {enabled && <Button kind="ghost" disabled={working} aria-label="Выключить музыку без цензуры" onClick={() => void act(() => api.setYandexMusicEnabled(false))}>Выключить</Button>}
        </div>
      </Glass>

      {shown && <Note tone="warn" icon="alert">{shown} {(st?.error || view?.error) && <button type="button" className="link" onClick={() => void run("dismissError")}>Скрыть</button>}</Note>}
      {st?.pulseSync && <Note tone="warn" icon="alert">Яндекс Музыка установлена с PulseSync-mod: он считает патч повреждением своего мода. Если клиент не запускается — переустановите Яндекс Музыку без мода.</Note>}
      {st?.pulseSyncAddon && <Note tone="warn" icon="alert">В PulseSync включён аддон FckCensor — он мешает патчу. Отключите аддон в PulseSync.</Note>}
      {st && !st.reachable && enabled && <Note icon="info">Список замен не загрузился: GitHub не отвечает. Включите обход в Evasion или повторите позже — пока списка нет, играют обычные версии.</Note>}
      {st?.listReloadError && <Note tone="warn" icon="alert">{st.listReloadError}</Note>}

      {st?.thanks?.visible && <ThanksCard view={view!} onAction={run} onError={setError} />}

      {st && enabled && (
        <Glass className="card">
          <header className="card-head"><span className="kicker">Сейчас играет</span>{st.nowPlaying?.replaced && <Badge tone="success">без цензуры</Badge>}</header>
          {st.nowPlaying ? (
            <div className="track track--big">
              <Cover src={st.nowPlaying.artwork} />
              <div className="track__text"><strong>{st.nowPlaying.title || "Без названия"}</strong><span>{st.nowPlaying.artist}</span></div>
              <small className="track__state">{st.nowPlaying.playing ? "играет" : "на паузе"}</small>
            </div>
          ) : <Note icon="info">{st.connected ? "Включите любой трек в Яндекс Музыке." : "Яндекс Музыка не запущена."}</Note>}
          <div className="hello">
            <div><strong><Ticker value={st.stats?.today ?? 0} /></strong><span>замен сегодня</span></div>
            <div><strong><Ticker value={st.stats?.total ?? 0} /></strong><span>замен всего</span></div>
            <div className={(st.stats?.failed ?? 0) > 0 ? "hello--warn" : ""}><strong><Ticker value={st.stats?.failed ?? 0} /></strong><span>не загрузилось</span></div>
            <div><strong><Ticker value={st.listCount ?? 0} /></strong><span>треков в базе</span></div>
          </div>
        </Glass>
      )}

      {st && st.history.length > 0 && <History items={st.history} onClear={() => void run("clearHistory")} disabled={working} />}

      <Glass className="card">
        <header className="card-head"><span className="kicker">Как это работает</span></header>
        <Note icon="info">Evasion встраивает в Яндекс Музыку скрипт, который подменяет звук и данные треков прямо в приложении. Подмена работает, пока Evasion запущен: закроете его — Яндекс Музыка будет играть обычные версии.</Note>
        <Row title="Подменить вручную" note="В меню «⋯» любого трека или альбома в Яндекс Музыке появится пункт «Подменить»: свой аудиофайл, название, обложка, трек-лист." />
        <Row title="Сообщить о цензуре" note="Нет нужного трека в базе? В том же окне нажмите «Сообщить о цензуре» — после проверки он будет подменяться у всех." />
        <Row title="Плейлист для телефона" note="Кнопка со звёздочкой в «Мне нравится» и в альбомах собирает плейлист с версиями без цензуры — он играет и на телефоне." />
      </Glass>

      <Disclosure icon="settings" title="Настройки музыки" note={ymDir || "Папка Яндекс Музыки, патч, список замен"}>
        <Row title="Папка Яндекс Музыки" note={<span className="path">{ymDir || (view ? "Не найдена — установите Яндекс Музыку или укажите папку" : "Ищем…")}{st?.ymVersion ? ` · версия ${st.ymVersion}` : ""}</span>}>
          <div className="inline inline--tight">
            <Button kind="ghost" icon="folder" disabled={working} onClick={() => void act(() => api.yandexMusicSelectFolder())}>Указать</Button>
            {st?.settings.ymDir && <Button kind="ghost" disabled={working} onClick={() => void run("findYM")}>Искать сама</Button>}
          </div>
        </Row>
        <Row title="Перезапускать Яндекс Музыку" note="После установки и удаления патча Яндекс Музыка откроется снова сама.">
          <Toggle label="Перезапускать Яндекс Музыку" checked={st?.settings.restartYM ?? true} disabled={!st || working} onChange={(v) => void act(() => api.yandexMusicSetting("restartYM", v))} />
        </Row>
        <Row title="Обновить список замен" note={st?.listReloading ? "Яндекс Музыка загружает свежий список…" : `Обычно обновляется сам раз в 10 минут${st?.listCount ? ` · сейчас треков: ${st.listCount}` : ""}`}>
          <Button kind="ghost" icon="refresh" disabled={!st?.connected || working || st?.listReloading} onClick={() => void run("reloadList")}>Обновить</Button>
        </Row>
        <Row title="Анонимная статистика F_ckCensor" note="Раз в день — номер установки, версии и какие файлы из базы замен не загрузились. Помогает авторам базы чинить сломанные треки. Аккаунт и история не отправляются.">
          <Toggle label="Анонимная статистика F_ckCensor" checked={st?.settings.metrics ?? false} disabled={!st || working} onChange={(v) => void act(() => api.yandexMusicSetting("metrics", v))} />
        </Row>
        <Row title="Удалить патч" note="Вернёт оригинальные файлы Яндекс Музыки.">
          <Button kind="danger" icon="trash" disabled={!st || st.patch === "none" || st.patch === "noym" || working} onClick={() => void run("remove")}>Удалить</Button>
        </Row>
      </Disclosure>

      <Disclosure icon="info" title="О модуле" note={`F_ckCensor ${st?.version?.replace("+evasion", "") ?? ""} · встроен в Evasion`}>
        <Note>Работает на ядре <button type="button" className="link" onClick={() => BrowserOpenURL(view?.repo || "https://github.com/S4YN3X/F_ckCensor")}>F_ckCensor</button> от S4YN3X (лицензия MIT). База замен — <button type="button" className="link" onClick={() => BrowserOpenURL(DATA_URL)}>FkCensorData</button>. Нужна подписка Яндекс Плюс: модуль не даёт слушать Яндекс Музыку без неё.</Note>
        <Note>Правообладателям: если в базе есть ваше произведение и вы против — <button type="button" className="link" onClick={() => BrowserOpenURL(HOLDERS_URL)}>оставьте заявку</button>, его удалят из базы.</Note>
        {st?.donateUrl && <div className="inline"><Button kind="ghost" icon="external" onClick={() => BrowserOpenURL(st.donateUrl)}>Поддержать автора F_ckCensor</Button></div>}
      </Disclosure>
    </div>
  );
}

function Cover({ src, small }: { src?: string; small?: boolean }) {
  const [broken, setBroken] = useState(false);
  return (
    <span className={`cover${small ? " cover--small" : ""}`} aria-hidden="true">
      {src && !broken ? <img src={src} alt="" loading="lazy" referrerPolicy="no-referrer" onError={() => setBroken(true)} /> : <Icon name="music" size={small ? 14 : 20} />}
    </span>
  );
}

function History({ items, onClear, disabled }: { items: YMHistoryItem[]; onClear: () => void; disabled: boolean }) {
  const [all, setAll] = useState(false);
  const shown = all ? items : items.slice(0, 8);
  return (
    <Glass className="card">
      <header className="card-head"><span className="kicker">История</span><Button kind="ghost" icon="trash" disabled={disabled} onClick={onClear}>Очистить</Button></header>
      <ul className="tracks">
        {shown.map((t, i) => (
          <li key={`${t.time}-${i}`} className="track">
            <Cover src={t.cover} small />
            <div className="track__text"><strong>{t.title}</strong><span>{t.artist}</span></div>
            <div className="track__meta">
              <Badge tone={t.failed ? "warning" : t.original ? "neutral" : "success"}>{t.failed ? "не загрузился" : t.original ? "без замены" : "без цензуры"}</Badge>
              <small>{playedAgo(t.time)}</small>
            </div>
          </li>
        ))}
      </ul>
      {items.length > 8 && <div className="card__foot"><button type="button" className="link" onClick={() => setAll(!all)}>{all ? "Свернуть" : `Показать все (${items.length})`}</button></div>}
    </Glass>
  );
}

function ThanksCard({ view, onAction, onError }: { view: YandexMusicView; onAction: (a: YMAction) => Promise<void>; onError: (e: string) => void }) {
  const thanks = view.state?.thanks;
  const fresh = thanks?.new ?? 0;
  // карточку увидели — новые исправления больше не «новые»
  useEffect(() => { if (fresh > 0) void onAction("thanksSeen"); }, [fresh]); // eslint-disable-line react-hooks/exhaustive-deps
  if (!thanks) return null;
  const open = (kind: string, id: string) => { api.yandexMusicOpenReport(kind, id).catch((e) => onError(String(e).replace(/^Error:\s*/, ""))); };
  return (
    <Glass className="card">
      <header className="card-head"><span className="kicker">Спасибо, вы помогли</span><Button kind="ghost" icon="x" aria-label="Скрыть" onClick={() => void onAction("thanksHide")} /></header>
      <Note icon="shield">Модераторы проверили ваши сообщения о цензуре: исправлено {thanks.total} — теперь это играет без цензуры у всех.</Note>
      <ul className="tracks">
        {thanks.items.slice(0, 6).map((t) => (
          <li key={`${t.kind}-${t.id}`} className="track">
            <Cover src={t.cover} small />
            <div className="track__text"><strong>{t.title}</strong><span>{t.artists}{t.wrong ? " · исправлена замена" : ""}</span></div>
            <Button kind="ghost" icon="external" aria-label={`Открыть ${t.title} в Яндекс Музыке`} onClick={() => open(t.kind, t.id)} />
          </li>
        ))}
      </ul>
    </Glass>
  );
}
