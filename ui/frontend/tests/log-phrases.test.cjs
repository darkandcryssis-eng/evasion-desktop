const assert=require("node:assert/strict");const {readFileSync}=require("node:fs");const path=require("node:path");const test=require("node:test");const vm=require("node:vm");const ts=require("typescript");
const exportsObject={};const source=readFileSync(path.join(__dirname,"../src/logPhrases.ts"),"utf8");const code=ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.CommonJS}}).outputText;vm.runInNewContext(code,{exports:exportsObject});const {plain,phrases}=exportsObject;
const line=(msg,attrs="")=>({msg,attrs});
test("a strategy pick names the service, not the engine group",()=>assert.equal(plain(line("стратегия по группе","группа=discord_cdn стратегия=a1b2")),"Обход для Discord подобран"));
test("an unknown group is left out",()=>assert.equal(plain(line("стратегия по группе","группа=cloudflare стратегия=a1b2")),"Обход подобран"));
test("the hosts warning appears in the session feed without technical details",()=>{const warning="Файл hosts закрыт для записи, обход работает без запасных адресов";assert.deepEqual([...phrases([line(warning,"ошибка=Access is denied.")],1)],[warning]);});
test("technical lines stay out of the showcase",()=>{for(const msg of ["суммы IPv6-пакета неверны","wg","QUIC: сводка","десинк голоса: не удалось отправить пакет","побочный вред изменён","evasion run: exit status 1"])assert.equal(plain(line(msg,"ошибка=x")),"");});
test("sentences written for people pass through",()=>{assert.equal(plain(line("Есть обмен с Telegram")),"Есть обмен с Telegram");assert.equal(plain(line("Запуск: распаковка 12 мс, движок 340 мс")),"");});
test("the stream keeps the newest distinct phrases in order",()=>assert.deepEqual([...phrases([line("связность восстановлена"),line("журнал событий поднят"),line("wg"),line("связность восстановлена"),line("проба выполнена")],2)],["Связь восстановлена","Проверяем связь"]));
test("a probe never claims success: the event is logged for failures too",()=>assert.equal(plain(line("проба выполнена","исход=fail цель=youtube.com")),"Проверяем связь"));
test("the groups of one service collapse into one line",()=>assert.equal(phrases(["discord_cdn","discord_voice","googlevideo"].map((g)=>line("стратегия по группе","группа="+g)),24).join("|"),"Обход для Discord подобран|Обход для YouTube подобран"));
test("voice desync distinguishes Telegram calls from Discord voice",()=>{assert.equal(plain(line("десинк голоса применён (звонок Telegram)")),"Звонок Telegram идёт через обход");assert.equal(plain(line("десинк голоса применён (Discord IP discovery / STUN)")),"Голос Discord идёт через обход");});
const {events}=exportsObject;
test("the feed says what the journal recorded, with its numbers",()=>{
  assert.equal(plain(line("YouTube: состояние автоподбора","маршрут= не_прошли= профиль=split-sld состояние=healthy срывов=0")),"YouTube: видео отвечает");
  assert.equal(plain(line("YouTube: состояние автоподбора","не_прошли=media_transport:tls:0 профиль=split-sld состояние=degraded срывов=1")),"YouTube: связь просела");
  assert.equal(plain(line("YouTube: состояние автоподбора","состояние=checking")),"");
  assert.equal(plain(line("ротация: смена стратегии после срыва","sni=facebook.com было=f6 группа=instagram стало=3b")),"Instagram: меняем способ обхода");
  assert.equal(plain(line("ротация: смена стратегии после срыва","sni=example.org группа=other")),"");
  assert.equal(plain(line("самопроверка Discord","итог=ok (8.6.112.0:443, TCP 28 мс, TLS 126 мс) маршрут=по умолчанию узел=updates.discord.com")),"Discord отвечает за 126 мс");
  assert.equal(plain(line("поток звука Discord: сводка","адрес=104.29.136.211:19333 пакетов_клиента=0 пакетов_сервера=12 способ=cover")),"Голос Discord: звук идёт");
  assert.equal(plain(line("поток звука Discord: сводка","пакетов_клиента=40 пакетов_сервера=0")),"Голос Discord: сервер молчит");
  assert.equal(plain(line("резерв Instagram: Instagram и Threads идут через WARP","доменов=12")),"Instagram идёт через WARP");
  assert.equal(plain(line("QUIC заблокирован — приложение откатится на TCP","sni=rr2---sn-5go7yner.googlevideo.com сброшено=1")),"YouTube: идёт по TCP");
  assert.equal(plain(line("Запуск: очистка 3 мс, распаковка 12 мс, подготовка 5 мс, движок готов через 2140 мс")),"Обход запущен за 2,1 с");
});
test("engine start-up noise is not shown",()=>{for(const msg of ["журнал событий поднят","перехват: разбор ClientHello","стратегия по группе (ротация)","соединение принято"])assert.equal(plain(line(msg,"группа=discord")),"");});
test("the proxy summary is totalled per service",()=>{
  const attrs="узлы=discord.com: соединений 3, открыто 1, без ответа 0, отправлено 900 Б, получено 1048576 Б, тишина 2 с\ncdn.discordapp.com: соединений 2, открыто 0, без ответа 0, отправлено 10 Б, получено 1048576 Б\nwww.threads.com: соединений 4, открыто 0, без ответа 3, отправлено 1741 Б, получено 0 Б\ndealer.spotify.com: соединений 1, открыто 1, без ответа 0, отправлено 1 Б, получено 1 Б";
  assert.deepEqual([...events([{at:"t1",...line("прокси Discord: соединения клиента",attrs)}])].map((e)=>e.text),["Discord: принято 2,0 МБ","Threads: 3 из 4 без ответа"]);
});
test("each phrase is tied to the event it came from",()=>assert.deepEqual([...events([{at:"t1",...line("связность восстановлена")},{at:"t2",...line("wg")},{at:"t3",...line("связность восстановлена")}])].map((e)=>e.key),["t1|Связь восстановлена","t3|Связь восстановлена"]));
test("the feed names the games the user added, and says nothing with an empty list",()=>{
  const {gameEvents}=exportsObject;
  assert.equal(gameEvents([],["C:\\x.exe"],1).length,0);
  assert.deepEqual([...gameEvents(["C:\\Games\\Albion-Online.exe","D:\\G\\Other.exe"],["c:\\games\\albion-online.exe"],2)].map((e)=>e.text),["Игра запущена: Albion-Online","Ждём запуск: Other"]);
  assert.equal(plain(line("маршрут Albion включён: жду запуск клиента")),"");
});
test("a proxy-mode VPN is reported as a foreign proxy, not as no VPN",()=>{
  assert.equal(plain(line("маршрут по умолчанию: VPN-туннеля нет, в Windows включён сторонний прокси","прокси=127.0.0.1:10809 по_умолчанию=Ethernet")),"Включён сторонний прокси");
  assert.equal(plain(line("маршрут по умолчанию: стороннего VPN нет","по_умолчанию=Ethernet физический=Ethernet")),"Сторонний VPN не найден");
});
test("a running VPN client without a tunnel is named",()=>{
  assert.equal(plain(line("маршрут по умолчанию: VPN-туннеля нет, запущен VPN-клиент","клиент=Happ.exe по_умолчанию=Ethernet")),"Запущен Happ: туннеля нет");
});
test("the VPN state is marked to be kept in the feed",()=>{
  const out=[...events([{at:"t1",...line("маршрут по умолчанию: VPN-туннеля нет, в Windows включён сторонний прокси","прокси=127.0.0.1:10809")},{at:"t2",...line("YouTube: состояние автоподбора","состояние=healthy")}])];
  assert.equal(out[0].keep,true);assert.equal(out[1].keep,undefined);
});
