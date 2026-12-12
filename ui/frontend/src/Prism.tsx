import { useLayoutEffect, useEffect, useId, useRef, useState } from "react";
import { visible } from "./windowActivity";
import { Sig } from "./Sig";
import { Icon } from "./ui";

export function canMove() {
  const root = document.documentElement;
  return visible() && !root.hasAttribute("data-window-hidden") && root.dataset.motion !== "reduced"
    && !matchMedia("(prefers-reduced-motion: reduce)").matches;
}

let curtain: HTMLElement | null = null;

export function endReveal() {
  curtain?.remove();
  curtain = null;
  document.documentElement.classList.remove("painting");
}

// Only the old palette is inert. Real controls immediately receive the new state.
export function revealTheme(control: HTMLElement) {
  endReveal();
  const shell = control.closest<HTMLElement>(".shell");
  if (!shell || !shell.animate || !CSS.supports("clip-path", 'path("M0 0H2V2Z")')) return;
  const box = control.getBoundingClientRect();
  const x = Math.round(box.x + box.width / 2), y = Math.round(box.y + box.height / 2);
  const w = innerWidth, h = innerHeight;
  const radius = Math.ceil(Math.hypot(Math.max(x, w - x), Math.max(y, h - y))) + 24;
  const copy = shell.cloneNode(true) as HTMLElement;
  copy.setAttribute("inert", "");
  copy.setAttribute("aria-hidden", "true");
  copy.classList.add("old-palette");
  copy.querySelectorAll("[id]").forEach(node => node.removeAttribute("id"));
  const rim = document.createElement("div");
  rim.className = "palette-rim";
  rim.style.cssText = "width:" + 2 * radius + "px;height:" + 2 * radius + "px;left:" + (x - radius) + "px;top:" + (y - radius) + "px";
  copy.append(rim);
  document.body.append(copy);
  curtain = copy;
  const stage = copy.querySelector(".stage");
  if (stage) stage.scrollTop = shell.querySelector(".stage")?.scrollTop ?? 0;
  document.documentElement.classList.add("painting");
  const clip = (r: number) => `path("M0 0H${w}V${h}H0Z M${x-r} ${y}A${r} ${r} 0 1 0 ${x+r} ${y}A${r} ${r} 0 1 0 ${x-r} ${y}Z")`;
  const timing = { duration: 730, easing: "cubic-bezier(.36,0,.2,1)", fill: "both" as const };
  try {
    rim.animate([{ transform: "scale(.001)" }, { transform: "scale(1)" }], timing);
    const sweep = copy.animate([{ clipPath: clip(0.1) }, { clipPath: clip(radius) }], timing);
    const clear = () => { if (curtain === copy) endReveal(); };
    sweep.onfinish = sweep.oncancel = clear;
  } catch { endReveal(); }
}

// Keep the outgoing text in the same slot while the next phrase settles in.
export function Phrase({ value }: { value: string }) {
  const box=useRef<HTMLSpanElement>(null);
  const old=useRef(value);
  useLayoutEffect(()=>{
    const el=box.current!, label=el.firstElementChild as HTMLElement;
    const before=old.current;
    old.current=value;
    if (value===before || !canMove() || !el.animate) return;
    const large=!!el.closest("h1"), button=!!el.closest(".pr-power");
    const row=el.closest(".service-item");
    const delay=row ? 46+Array.prototype.indexOf.call(row.parentElement!.children,row)*32 : el.closest(".vi-dock") ? 60 : 0;
    const last=document.createElement("span");
    last.setAttribute("aria-hidden","true"); last.textContent=before; el.appendChild(last);
    const dy=large ? 6 : 3;
    const exit=last.animate([{opacity:1,transform:"none"},{opacity:0,transform:"translateY("+(-dy*.65)+"px)"}],
      {duration:button?172:210,delay,fill:"both",easing:"cubic-bezier(.36,0,.68,1)"});
    exit.onfinish=()=>last.remove();
    const enter=label.animate([{opacity:0,transform:"translateY("+dy+"px)"},{opacity:1,transform:"none"}],
      {duration:large?382:316,delay:delay+(button?112:145),fill:"backwards",easing:"cubic-bezier(.21,.6,.25,1)"});
    return ()=>{ exit.cancel(); enter.cancel(); last.remove(); };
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
  const open = cursor >= 0;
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
        else return;
        e.preventDefault();
      }}>{options[selected].label}<Icon name="chevron" size={14} /></button>
    {open && <div role="listbox" id={id} aria-label={label} className="pr-menu" onMouseDown={e => e.preventDefault()}>
      {options.map((item, i) => <div key={item.id} id={id + i} role="option" aria-selected={value === item.id}
        data-tip={item.hint} data-hover={cursor === i} onMouseMove={() => setCursor(i)} onClick={() => pick(i)}>
        {item.label}{item.id === value && <Sig kind="done" />}</div>)}
    </div>}
  </div>;
}
