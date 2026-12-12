import { useLayoutEffect, useRef, useState } from "react";
import type { EnginePhase } from "./api";
import type { Page } from "./types";
import { canMove, Phrase, previousPet } from "./Prism";
import { watchWindowFocus } from "./windowActivity";

const clamp = (v: number) => Math.max(0, Math.min(1, v));
const ease = (v: number) => v * v * (3 - 2 * v);
const mix = (a: number, b: number, t: number) => a + (b - a) * t;
const tau = (dt: number, delay: number) => 1 - Math.exp(-dt / delay);

// Vi's wings, antenna and expression share one phase. Update the existing SVG
// nodes directly, without allocating a React tree or parsing SVG every frame.
function pose(svg: SVGSVGElement, t: number, mode: number, gaze: number, gazeY: number, cheer: number, flightPower: number) {
  const awake=Math.min(mode,1);
  let phase=t*2*Math.PI*(mode===2?3:1), amp=mode===2?1.95:.21+awake*.43;
  amp+=flightPower*.83;phase+=flightPower*.52;
  const rise=Math.sin(phase), bounce=cheer*6, yaw=1.6*Math.cos(phase)+gaze*2+cheer*4;
  const y1=57+amp*14*Math.sin(phase+.85)+cheer*10,y2=47+amp*16*Math.sin(phase+.42)-cheer*20;
  const x1=10+Math.abs(y1-70)*.1,x2=231-Math.abs(y2-60)*.08;
  const wing=`M120 45 C90 45 81 67 61 69 C38 71 ${x1+8} ${y1-21} ${x1} ${y1} C${x1-6} ${y1+21} 44 108 73 113 C95 118 92 131 120 131 C148 131 145 118 167 113 C196 108 ${x2+5} ${y2+26} ${x2} ${y2} C${x2-4} ${y2-19} 202 68 180 68 C159 68 150 45 120 45Z`;
  const under=`M120 47 C90 47 81 68 61 70 C38 72 ${x1+8} ${y1-21} ${x1} ${y1} C${x1-6} ${y1+20} 52 102 73 105 C95 108 94 118 120 118 C146 118 145 108 167 105 C188 102 ${x2+5} ${y2+26} ${x2} ${y2} C${x2-4} ${y2-19} 202 68 180 68 C159 68 150 47 120 47Z`;
  const tx=165+9*Math.sin(phase-.9)+cheer*9,ty=25-5*Math.cos(phase-.9)-cheer*2;
  const blink=awake*Math.min(1,Math.abs((t%2)-.76)*22,Math.abs((t%2)-1.72)*20);
  const happy=cheer>.55;
  const faceY=gazeY*4+Math.sin(phase+.55)*1.5+(1-awake)*4;
  ;
  const [body] = Array.from(svg.children);
  const [stem, light, skirt, wings, face] = Array.from(body.children);
  body.setAttribute("transform", `translate(0 ${-5*rise-bounce}) rotate(${yaw} 120 88)`);
  stem.setAttribute("d", `M123 71 Q133 37 ${tx} ${ty}`);
  light.setAttribute("cx", String(tx));
  light.setAttribute("cy", String(ty));
  light.setAttribute("r", String(10+cheer*1.6));
  light.setAttribute("fill", `rgb(${Math.round(170+85*awake)} ${Math.round(164-43*awake)} ${Math.round(203-142*awake)})`);
  skirt.setAttribute("d",wing);
  wings.setAttribute("d",under);
  face.setAttribute("transform", `translate(${gaze*6+Math.sin(phase)*1.3} ${faceY})`);
  const [left,right,expression,mouth] = Array.from(face.children);
  const closed = happy || blink < .2;
  for (const eye of [left,right]) eye.setAttribute("ry", String(closed ? 0 : 7.5*blink));
  expression.setAttribute("d", happy ? "M91 86q6 -11 12 0M137 86q6 -11 12 0" : closed ? "M92 87q5 3 10 0M138 87q5 3 10 0" : "");
  mouth.setAttribute("d", `M114 91q6 ${1+awake*6+cheer*3} 12 0`);
}

const hints: Record<Page, string> = {
  home: "Можно свернуть окно", services: "Выберите нужные сервисы", tools: "Выберите инструмент",
  settings: "Настройте под себя", telegram: "Telegram работает отдельно", music: "Музыка без цензуры",
  games: "Выберите игру", diagnostics: "Здесь можно проверить связь",
};
const home: Record<EnginePhase,string> = {
  stopped:"Готов к запуску", running:hints.home, starting:"Подключаемся…",
  stopping:"Отключаемся…", failed:"Проверим связь?",
};
type Flight = { x:number; y:number; fromX:number; fromY:number; fromAngle:number; fromScale:number; rate:number; start:number };

export function Companion({ phase, page, motion, booting, hint }: { hint?:string; phase: EnginePhase; page: Page; motion: boolean; booting: boolean }) {
  const ref = useRef<HTMLSpanElement>(null);
  const ops = useRef<{ fly: () => void; cheer: () => void; sync: () => void } | null>(null);
  const prev = useRef({page,phase,booting});
  const state = useRef(phase);
  const [hello,setHello] = useState(false);
  useLayoutEffect(() => {
    const pet = ref.current!, face = pet.querySelector("svg")!;
    let flight: Flight | null = null;
    let x = 0, y = 0, tilt = 0, scale = 1, mood = 0, awake = state.current === "stopped" ? 0 : 1;
    let tx = 0, ty = 0, gx = 0, gy = 0, time = .06, stamp = 0, cheerAt = -10000, frame = 0, timer = 0;
    let active = false;
    const reduce = matchMedia("(prefers-reduced-motion: reduce)");
    const moving = () => active && motion && !reduce.matches;
    const draw = (t: number) => {
      if (!moving()) return;
      frame = requestAnimationFrame(draw);
      const dt = Math.min(64,t-stamp);
      if (dt < (flight || t-cheerAt < 710 ? 6 : 31)) return;
      stamp = t;
      let cheer = Math.sin(Math.PI * clamp((t-cheerAt)/710));
      let outbound = false;
      if (flight) {
        const f=t-flight.start, a=clamp(f/flight.rate), b=clamp((f-flight.rate-715)/790);
        const out=ease(a), back=ease(b), rise=Math.sin(Math.PI*out), fall=Math.sin(Math.PI*back);
        const sideways=ease(clamp(a*1.63));
        x=mix(mix(flight.fromX,flight.x,sideways),0,ease(clamp((b-.50)*2)))+9*rise+7*fall;
        y=mix(mix(flight.fromY,flight.y,out),0,back)-6*rise-6*fall;
        tilt=flight.fromAngle*(1-out)+10*rise-11*fall;
        scale=mix(mix(flight.fromScale,.378,sideways),1,ease(clamp((b-.39)/.61)));
        cheer=Math.max(cheer,Math.sin(Math.PI*clamp((f-flight.rate+110)/765)));
        outbound = a < 1;
        if (b===1) { flight=null; x=y=tilt=0; scale=1; }
      }
      gx+=(tx-gx)*tau(dt,215); gy+=(ty-gy)*tau(dt,215);
      pet.style.transform=`translate3d(${x}px,${y-3*cheer*scale}px,0) rotate(${tilt+cheer*4}deg) scale(${scale+cheer*.027})`;
      const busy=state.current==="starting" || state.current==="stopping";
      mood+=((busy||outbound?1:0)-mood)*tau(dt,230);
      const rest=state.current==="stopped" && cheer<.001 && !flight;
      awake+=((rest?0:1)-awake)*tau(dt,rest?196:158);
      time+=dt*(.34+.66*awake)/3300;
      pose(face,time,awake,gx,gy,cheer,mood);
      const echo=previousPet();
      if (echo?.wing && echo.face) {
        echo.wing.style.transform=pet.style.transform;
        pose(echo.face,time,awake,gx,gy,cheer,mood);
      }
    };
    const sync = () => {
      cancelAnimationFrame(frame);
      if (moving()) { stamp=performance.now(); frame=requestAnimationFrame(draw); }
      else {
        flight=null; x=y=tilt=0; scale=1; cheerAt=-10000; pet.style.transform="";
        pose(face,.06,state.current==="stopped"?0:1,-.28,0,0,0);
      }
    };
    const point = (e: PointerEvent) => {
      if (!moving()) return;
      // The mascot centre before flight is (105, height - 169).
      tx=clamp(.5+(e.clientX-105-x)/360)*2-1;
      ty=clamp(.5+(e.clientY-innerHeight+169-y)/320)*2-1;
    };
    pose(face,time,awake,-.28,0,0,0);
    const off = watchWindowFocus(on => { active=on; sync(); });
    ops.current={
      sync,
      fly() {
        const tab=pet.parentElement?.querySelector<HTMLElement>(".rail-tab[aria-current]");
        if (!tab || !moving()) return;
        flight={x:tab.offsetLeft+tab.offsetWidth-19-pet.offsetLeft-52, y:tab.offsetTop+24-pet.offsetTop-36,
          fromX:x,fromY:y,fromScale:scale,fromAngle:tilt,rate:flight?440:620,start:performance.now()};
      },
      cheer() {
        if (moving()) cheerAt=performance.now();
        else {
          setHello(true); window.clearTimeout(timer);
          timer=window.setTimeout(()=>setHello(false),1700);
        }
      },
    };
    document.addEventListener("pointermove", point, {passive:true});
    reduce.addEventListener("change",sync);
    return () => {
      off(); cancelAnimationFrame(frame); window.clearTimeout(timer);
      document.removeEventListener("pointermove",point);
      reduce.removeEventListener("change",sync); ops.current=null;
    };
  },[motion]);
  useLayoutEffect(()=>{
    const last=prev.current;
    state.current=phase;
    if (page!==last.page && !booting) ops.current?.fly();
    if (canMove() && ((phase==="running" && last.phase==="starting") || (last.booting && !booting))) ops.current?.cheer();
    if (!canMove()) ops.current?.sync();
    prev.current={page,phase,booting};
  },[page,phase,booting]);
  return <>
    <button type="button" className="vi-dock" onClick={()=>ops.current?.cheer()} aria-label="Поздороваться с Ви" data-tip="Поздороваться с Ви">
      <Phrase value={hello ? "Привет! Я Ви" : hint || (page==="home"?home[phase]:hints[page])} />
    </button>
    <span ref={ref} className="vi-flight" aria-hidden="true">
      <svg className="vi" viewBox="0 0 240 160">
        <g><path fill="none" stroke="#fefbff" strokeWidth="5.3" strokeLinecap="round" /><circle />
          <path fill="#b9acff"/><path fill="#fffdf8"/>
          <g fill="#1b1933"><ellipse cx="97" cy="84" rx="5.6"/><ellipse cx="143" cy="84" rx="5.6"/>
            <path fill="none" stroke="#1b1933" strokeWidth="4.3" strokeLinecap="round"/>
            <path fill="none" stroke="#1b1933" strokeWidth="3.7" strokeLinecap="round"/>
            <ellipse cx="83" cy="94" rx="6.5" ry="3.3" fill="#ffb098"/><ellipse cx="157" cy="94" rx="6.5" ry="3.3" fill="#ffb098"/>
          </g>
        </g>
      </svg>
    </span>
  </>;
}
