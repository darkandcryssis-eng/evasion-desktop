import { useLayoutEffect, useEffect, useId, useRef, useState } from "react";
import { visible } from "./windowActivity";
import { Sig } from "./Sig";
import { Icon } from "./ui";

export function canMove() {
  const root = document.documentElement;
  return visible() && !root.hasAttribute("data-window-hidden") && root.dataset.motion !== "reduced"
    && !matchMedia("(prefers-reduced-motion: reduce)").matches;
}

type Sweep = {
  layer: HTMLElement; wing: HTMLElement | null; face: SVGSVGElement | null;
  x: number; y: number; progress: number; forward: boolean; frame: number;
};
let sweep: Sweep | null = null;

export function previousPet() { return sweep; }

function dismissSweep(event: Event) {
  if (event.type === "pointerdown" && (event.target as Element).closest(".theme")) return;
  endReveal();
}

export function endReveal() {
  if (!sweep) return;
  cancelAnimationFrame(sweep.frame);
  sweep.layer.remove();
  sweep = null;
  document.removeEventListener("pointerdown", dismissSweep, true);
  document.removeEventListener("scroll", dismissSweep, true);
  window.removeEventListener("resize", dismissSweep);
  document.documentElement.classList.remove("painting");
}

// Only the former palette is inert. Reverse at the current radius on a second tap.
export function revealTheme(control: HTMLElement) {
  const shell = control.closest<HTMLElement>(".shell");
  if (!shell || !canMove() || !CSS.supports("mask-image", "radial-gradient(black,transparent)")) {
    endReveal();
    return;
  }
  const box = control.getBoundingClientRect(), bounds = shell.getBoundingClientRect();
  const x = sweep?.x ?? box.left + box.width / 2 - bounds.left;
  const y = sweep?.y ?? box.top + box.height / 2 - bounds.top;
  const end = Math.hypot(Math.max(x, bounds.width - x), Math.max(y, bounds.height - y));
  const feather = Math.max(54, Math.min(102, end * .095));
  const forward = !sweep?.forward, progress = sweep?.progress ?? 0;
  endReveal();
  const layer = document.createElement("div");
  layer.className = "palette-sweep";
  layer.inert = true;
  layer.setAttribute("aria-hidden", "true");
  Object.assign(layer.style, { left: bounds.left+"px", top: bounds.top+"px", width: bounds.width+"px", height: bounds.height+"px" });
  const copy = shell.cloneNode(true) as HTMLElement;
  copy.classList.add("old-palette");
  copy.querySelectorAll("[id]").forEach(node => node.removeAttribute("id"));
  copy.querySelectorAll(".phrase>[aria-hidden]").forEach(node => node.remove());
  const rim = document.createElement("div");
  rim.className = "palette-rim";
  const dark = !shell.classList.contains("dark");
  const edge = forward === dark
    ? "transparent -74px,#ff510808 -38px,#ff7b2244 -9px,#ffd9a86b -1px,#ffaa4b35 4px,transparent 24px"
    : "transparent -24px,#ffae4330 -4px,#fff1c372 1px,#ff8b3344 9px,#ff5a1009 38px,transparent 74px";
  const circle = "radial-gradient(circle at "+x+"px "+y+"px,";
  copy.style.maskImage = circle + (forward ? "transparent" : "black") + " calc(var(--front) - 11px)," +
    (forward ? "black" : "transparent") + " calc(var(--front) + 11px))";
  rim.style.background = circle + edge.replace(/ (-?\d+)px/g, " calc(var(--front) + $1px)") + ")";
  layer.append(copy, rim);
  document.body.append(layer);
  const stage = copy.querySelector(".stage");
  if (stage) stage.scrollTop = shell.querySelector(".stage")?.scrollTop ?? 0;
  const wing = copy.querySelector<HTMLElement>(".vi-flight");
  const state: Sweep = { layer, wing, face: wing?.querySelector("svg") ?? null, x, y, progress, forward, frame: 0 };
  sweep = state;
  document.documentElement.classList.add("painting");
  const start = performance.now();
  function paint(now: number) {
    const delta = Math.max(0, now - start) / 730;
    const p = state.progress = Math.max(0, Math.min(1, progress + (forward ? delta : -delta)));
    const radius = (end + 2 * feather) * (1 - (1 - p) ** 2 * (1 + .74 * p)) - feather;
    layer.style.setProperty("--front", radius.toFixed(2) + "px");
    if (forward ? p >= 1 : p <= 0) { endReveal(); return; }
    state.frame = requestAnimationFrame(paint);
  }
  document.addEventListener("pointerdown", dismissSweep, true);
  document.addEventListener("scroll", dismissSweep, true);
  window.addEventListener("resize", dismissSweep);
  paint(start);
  const icon = control.querySelector("svg");
  icon?.getAnimations().forEach(a => a.cancel());
  icon?.animate([
    {transform:"rotate("+(dark ? 32 : -60)+"deg) scale(.74)"},
    {transform:"rotate(-3deg) scale(1.09)", offset:.63}, {transform:"none"}
  ], {delay:60,duration:505,easing:"cubic-bezier(.27,.1,.26,1)",fill:"backwards"});
}

// Keep the more visible layer when state changes again mid-transition.
export function Phrase({ value }: { value: string }) {
  const box=useRef<HTMLSpanElement>(null);
  const old=useRef(value);
  useLayoutEffect(()=>{
    const el=box.current!, label=el.firstElementChild as HTMLElement;
    const before=old.current;
    old.current=value;
    if (value===before) return;
    const earlier=label.nextElementSibling;
    const outgoing=earlier && +getComputedStyle(earlier).opacity>+getComputedStyle(label).opacity ? earlier : label;
    const text=outgoing===label ? before : outgoing.textContent;
    const {opacity, transform}=getComputedStyle(outgoing);
    for (const node of [label, earlier]) node?.getAnimations().forEach(a=>{ a.onfinish=null; a.cancel(); });
    earlier?.remove();
    if (!canMove() || !el.animate) return;
    if (value===text) {
      label.animate([{opacity,transform},{opacity:1,transform:"none"}],{duration:225,easing:"ease-out"});
      return;
    }
    const large=!!el.closest("h1"), button=!!el.closest(".pr-power");
    const row=el.closest(".service-item");
    const delay=row ? 46+Array.prototype.indexOf.call(row.parentElement!.children,row)*32 : el.closest(".vi-dock") ? 60 : 0;
    const last=document.createElement("span");
    last.setAttribute("aria-hidden","true"); last.textContent=text; el.appendChild(last);
    const dy=large ? 6 : 3;
    const exit=last.animate([{opacity,transform},{opacity:0,transform:"translateY("+(-dy*.65)+"px)"}],
      {duration:button?172:210,delay,fill:"both",easing:"cubic-bezier(.36,0,.68,1)"});
    exit.onfinish=()=>last.remove();
    label.animate([{opacity:0,transform:"translateY("+dy+"px)"},{opacity:1,transform:"none"}],
      {duration:large?382:316,delay:delay+(button?112:145),fill:"backwards",easing:"cubic-bezier(.21,.6,.25,1)"});
  },[value]);
  return <span className="phrase" ref={box}><span>{value}</span></span>;
}

type Option = { id: string; label: string; hint?: string };

export function Picker({ value, options, onChange, label }: {
  value: string; options: Option[]; onChange: (id: string) => void; label: string;
}) {
  const id = useId();
  const root = useRef<HTMLDivElement>(null);
  const selected = Math.max(0, options.findIndex(item => item.id === value));
  const [cursor, setCursor] = useState(-1);
  const search = useRef({ text:"", at:0 });
  const open = cursor >= 0;
  useLayoutEffect(() => {
    const menu = root.current?.querySelector<HTMLElement>(".pr-menu");
    if (!open || !menu) { search.current.text=""; return; }
    const bounds = root.current!.closest(".dialog, .stage")?.getBoundingClientRect();
    const box = root.current!.getBoundingClientRect();
    const above = box.top - (bounds?.top ?? 0) - 12;
    const below = (bounds?.bottom ?? innerHeight) - box.bottom - 12;
    const flip = below < menu.scrollHeight + 2 && above > below;
    menu.classList.toggle("above", flip);
    menu.style.maxHeight = Math.max(42, flip ? above : below)+"px";
    const option = menu.children[cursor] as HTMLElement;
    if (option.offsetTop < menu.scrollTop) menu.scrollTop=option.offsetTop-5;
    if (option.offsetTop+option.offsetHeight > menu.scrollTop+menu.clientHeight)
      menu.scrollTop=option.offsetTop+option.offsetHeight-menu.clientHeight+5;
  }, [open,cursor]);
  useEffect(() => {
    if (!open) return;
    const dismiss = (e: PointerEvent) => { if (!root.current?.contains(e.target as Node)) setCursor(-1); };
    document.addEventListener("pointerdown", dismiss);
    return () => document.removeEventListener("pointerdown", dismiss);
  }, [open]);
  function pick(index: number) {
    onChange(options[index].id);
    setCursor(-1);
  }
  return <div ref={root} className="pr-picker" onBlur={() => setCursor(-1)}>
    <button type="button" className="picker-btn" role="combobox" aria-controls={open ? id : undefined}
      aria-expanded={open} aria-label={label} aria-haspopup="listbox" aria-activedescendant={open ? id + cursor : undefined}
      onClick={() => setCursor(open ? -1 : selected)} onKeyDown={e => {
        if (e.key === "Escape" && open) { e.stopPropagation(); setCursor(-1); }
        else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
          setCursor(open ? (cursor + (e.key === "ArrowDown" ? 1 : -1) + options.length) % options.length : selected);
        } else if (open && (e.key === "Enter" || e.key === " ")) pick(cursor);
        else if (open && e.key === "Home") setCursor(0);
        else if (open && e.key === "End") setCursor(options.length - 1);
        else if (e.key.length===1 && !e.ctrlKey && !e.altKey && !e.metaKey && e.key!==" ") {
          const now=performance.now();
          const text=(now-search.current.at>700 ? "" : search.current.text)+e.key.toLowerCase();
          search.current={ text, at:now };
          const match=options.findIndex(option=>option.label.toLowerCase().startsWith(text));
          if (match>=0) setCursor(match);
        } else return;
        e.preventDefault();
      }}>{options[selected].label}<Icon name="chevron" size={14} /></button>
    {open && <div role="listbox" id={id} aria-label={label} className="pr-menu" onMouseDown={e => e.preventDefault()}>
      {options.map((item, i) => <div key={item.id} id={id + i} role="option" aria-selected={value === item.id}
        data-tip={item.hint} data-hover={cursor === i} onMouseMove={() => setCursor(i)} onClick={() => pick(i)}>
        {item.label}{item.id === value && <Sig kind="done" />}</div>)}
    </div>}
  </div>;
}
