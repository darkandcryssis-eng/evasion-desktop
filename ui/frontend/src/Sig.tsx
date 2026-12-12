const marks = {
 live:'M2 8v2 M5.5 5.5v7 M9 2.5v13 M12.5 5.5v7 M16 8v2',
 wait:'M4.25 2.75h9.5M4.25 15.25h9.5M5 3c0 3 1.15 4.1 3.1 5.43l1.8 1.14C11.85 10.9 13 12 13 15M13 3c0 3-1.15 4.1-3.1 5.43L8.1 9.57C6.15 10.9 5 12 5 15',
 direct:'M2 12.5h2.1c4.55 0 3.7-7 8.15-7H16M12.7 2.25 16 5.5l-3.3 3.25',
 off:'M4.3 9h9.4',
 ready:'M5 3.45Q5 2.15 6.2 2.88L15 8.24Q16.2 9 15 9.76l-8.8 5.36Q5 15.85 5 14.55Z',
 sync:'M2.5 7a6.7 6.7 0 0 1 11.6-2l1.2 1.5m-4.1.1h4.2V2.3M15.5 11a6.7 6.7 0 0 1-11.6 2l-1.2-1.5m4.1-.1H2.6v4.3',
 pause:'M6 4v10M12 4v10',
 done:'M2.75 9.4 7 13.5l8.5-9',
 danger:'M9 6v3.5M9 12.4v.05M7.85 2.9a1.3 1.3 0 0 1 2.3 0l6.3 11a1.15 1.15 0 0 1-1 1.75H2.55a1.15 1.15 0 0 1-1-1.75Z',
 list:'M2 5h3m3 0h8M2 9h3m3 0h8M2 13h3m3 0h8'
};

export function Sig({ kind }: { kind: keyof typeof marks }) {
  return <svg className={"sig sig-" + kind} width="16" height="16" viewBox="0 0 18 18" aria-hidden="true"
    fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
    {kind === "live" ? marks.live.split(" M").map((part,i) =>
      <path key={i} style={{animationDelay:i*55+"ms"}} d={i ? "M"+part : part} />) : <path d={marks[kind]} />}
  </svg>;
}
