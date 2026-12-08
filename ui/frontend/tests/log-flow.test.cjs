const assert=require("node:assert/strict");const {readFileSync}=require("node:fs");const path=require("node:path");const test=require("node:test");const vm=require("node:vm");const ts=require("typescript");
const exportsObject={};const source=readFileSync(path.join(__dirname,"../src/logFlow.ts"),"utf8");const code=ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.CommonJS}}).outputText;vm.runInNewContext(code,{exports:exportsObject});const {emptyFlow,resume,ROWS,STEP}=exportsObject;
const ev=(n,from=0)=>Array.from({length:n},(_,i)=>({key:"k"+(from+i),text:"t"+(from+i)}));const texts=(flow)=>Array.from(flow.rows,(row)=>row.text);
test("a new session opens with its latest events",()=>{const flow=resume(emptyFlow(),"s1",ev(10),1000);assert.deepEqual(texts(flow),["t4","t5","t6","t7","t8","t9"]);assert.equal(flow.session,"s1");});
test("with nothing new the feed stands still instead of repeating",()=>{const flow=resume(emptyFlow(),"s1",ev(3),1000);assert.deepEqual(texts(flow),["t0","t1","t2"]);assert.equal(resume(flow,"s1",ev(3),1000+STEP*50),flow);});
test("new events enter one per step, in order",()=>{let flow=resume(emptyFlow(),"s1",ev(3),1000);flow=resume(flow,"s1",ev(6),1000+STEP);assert.deepEqual(texts(flow),["t0","t1","t2","t3"]);flow=resume(flow,"s1",ev(6),1000+STEP*2);assert.equal(texts(flow).at(-1),"t4");});
test("coming back later shows what arrived meanwhile",()=>{const flow=resume(resume(emptyFlow(),"s1",ev(3),1000),"s1",ev(6),1000+STEP*10);assert.deepEqual(texts(flow),["t0","t1","t2","t3","t4","t5"]);});
test("a phrase still on screen is not said again by another event",()=>{const first=resume(emptyFlow(),"s1",[{key:"a",text:"x"},{key:"b",text:"y"}],1000);const flow=resume(first,"s1",[{key:"a",text:"x"},{key:"b",text:"y"},{key:"c",text:"x"},{key:"d",text:"z"}],1000+STEP);assert.deepEqual(texts(flow),["x","y","z"]);});
test("a long absence drops the oldest rows",()=>{const flow=resume(resume(emptyFlow(),"s1",ev(3),1000),"s1",ev(60),1000+STEP*500);assert.equal(flow.rows.length,ROWS+1);});
test("another session starts the journal over",()=>assert.deepEqual(texts(resume(resume(emptyFlow(),"s1",ev(3),1000),"s2",ev(2,50),3000)),["t50","t51"]));
test("nothing is shown until there is something to say",()=>assert.equal(resume(emptyFlow(),"s1",[],1000).rows.length,0));

test("Home and Diagnostics share the latest 400 engine and Telegram events in time order", () => {
  const { connectionLogs } = exportsObject;
  const entry = (i) => ({ at: new Date(i * 1000).toISOString(), msg: String(i) });
  const engine = Array.from({ length: 402 }, (_, i) => entry(401 - i));
  const telegram = [entry(403), entry(402)];
  const logs = connectionLogs({ engine: { logs: engine }, telegram: { logs: telegram } });
  assert.deepEqual(Array.from(logs, (log) => log.msg), Array.from({ length: 400 }, (_, i) => String(i + 4)));
  assert.equal(engine[0].msg, "401");
  assert.equal(telegram[0].msg, "403");
  assert.equal(connectionLogs(null).length, 0);
  assert.equal(connectionLogs({ engine: { logs: [entry(1)] } })[0].msg, "1");
});
test("a kept event from before the opening window is still shown",()=>{const list=ev(10);list[1].keep=true;const flow=resume(emptyFlow(),"s1",list,1000);assert.ok(texts(flow).includes("t1"));assert.equal(texts(resume(flow,"s1",list,1000+STEP*20)).filter((t)=>t==="t1").length,1);});
test("a changed state is said again, an unchanged one is not",()=>{const k=(key,text)=>({key,text,keep:true});let flow=resume(emptyFlow(),"s1",[k("a","on")],1000);const all=[k("a","on"),k("b","on"),k("c","off"),k("d","on")];for(let i=1;i<6;i++)flow=resume(flow,"s1",all,1000+STEP*i);assert.deepEqual(texts(flow),["on","off","on"]);});
