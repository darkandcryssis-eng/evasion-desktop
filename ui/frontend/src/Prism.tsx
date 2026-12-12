import { memo, useEffect, useId, useRef, useState } from "react";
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

export const Vee = memo(function Vee() {
  return <svg className="vi" role="img" aria-label="Ви" viewBox="0 0 240 160">
    <g transform="translate(0 -2.01) rotate(0.9 120 88)">
<path d="M123 71 Q133 37 160.8 20.58" fill="none" stroke="#fefbff" strokeWidth="5.3" strokeLinecap="round"/>
<circle cx="160.8" cy="20.58" r="10" fill="rgb(255 121 61)"/>
<path d="M120 45 C90 45 81 67 61 69 C38 71 18.45 44.54 10.45 65.54 C4.45 86.54 44 108 73 113 C95 118 92 131 120 131 C148 131 145 118 167 113 C196 108 235.57 80.59 230.57 54.59 C226.57 35.59 202 68 180 68 C159 68 150 45 120 45Z" fill="#b9acff"/><path d="M120 47 C90 47 81 68 61 70 C38 72 18.45 44.54 10.45 65.54 C4.45 85.54 52 102 73 105 C95 108 94 118 120 118 C146 118 145 108 167 105 C188 102 235.57 80.59 230.57 54.59 C226.57 35.59 202 68 180 68 C159 68 150 47 120 47Z" fill="#fffdf8"/>
<g transform="translate(-1.16 1.23)" fill="#1b1933">
<ellipse className="vi-eye" cx="97" cy="84" rx="5.6" ry="7.5"/><ellipse className="vi-eye" cx="143" cy="84" rx="5.6" ry="7.5"/>
<path d="M114 91q6 7 12 0" stroke="#1b1933" strokeWidth="3.7" fill="none" strokeLinecap="round"/>
<ellipse cx="83" cy="94" rx="6.5" ry="3.3" fill="#ffb098"/><ellipse cx="157" cy="94" rx="6.5" ry="3.3" fill="#ffb098"/>
</g></g>
  </svg>;
});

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
