import type { CSSProperties } from "react";

// Fixed vector geometry. Only CSS transforms change on hover.
export const plane = <svg className="paperplane" aria-hidden="true" viewBox="0 0 212 164" fill="none" xmlns="http://www.w3.org/2000/svg">
<defs>
 <radialGradient id="skyMilk" cx="28%" cy="19%" r="86%">
<stop offset="0" stopColor="#fff"/>
<stop offset="0.25" stopColor="#fffffe"/>
<stop offset="0.5" stopColor="#fdf8f3"/>
<stop offset="0.75" stopColor="#9fd3ff"/>
<stop offset="1" stopColor="#fff"/>
</radialGradient>
<radialGradient id="skyGum" cx="28%" cy="19%" r="86%">
<stop offset="0" stopColor="#fff"/>
<stop offset="0.25" stopColor="#a2f6ff"/>
<stop offset="0.5" stopColor="#40bcff"/>
<stop offset="0.75" stopColor="#1885eb"/>
<stop offset="1" stopColor="#b1f3fc"/>
</radialGradient>
 <linearGradient id="skyThread">
<stop stopColor="#9fd3ff" stopOpacity="0"/>
<stop offset=".23" stopColor="#fff" stopOpacity=".85"/>
<stop offset=".82" stopColor="#fff"/>
<stop offset="1" stopColor="#fff" stopOpacity="0"/>
</linearGradient>
 <linearGradient id="skySpark">
<stop stopColor="#fff" stopOpacity="0"/>
<stop offset=".42" stopColor="#fff" stopOpacity=".19"/>
<stop offset=".48" stopColor="#fff" stopOpacity=".9"/>
<stop offset=".58" stopColor="#fff" stopOpacity=".35"/>
<stop offset="1" stopColor="#fff" stopOpacity="0"/>
</linearGradient>
 <linearGradient id="topWing" x1="1" y1="0" x2="0" y2="1">
<stop offset="0" stopColor="#fff"/>
<stop offset="0.333" stopColor="#fbffff"/>
<stop offset="0.667" stopColor="#c8f2ff"/>
<stop offset="1" stopColor="#55bcff"/>
</linearGradient>
 <linearGradient id="tailFold" x1="0" y1="0" x2="1" y2="1">
<stop offset="0" stopColor="#f8ffff"/>
<stop offset="0.333" stopColor="#4abbff"/>
<stop offset="0.667" stopColor="#2068d4"/>
<stop offset="1" stopColor="#a5d9ff"/>
</linearGradient>
 <linearGradient id="lowerWing" x1="0" y1="0" x2="1" y2="1">
<stop offset="0" stopColor="#ffffff"/>
<stop offset="0.25" stopColor="#9fe8ff"/>
<stop offset="0.5" stopColor="#63b9ff"/>
<stop offset="0.75" stopColor="#a5dcff"/>
<stop offset="1" stopColor="#ffffff"/>
</linearGradient>
 <linearGradient id="flank" x1="0" y1="0" x2="1" y2="1">
<stop offset="0" stopColor="#9ae6ff"/>
<stop offset="0.333" stopColor="#86beff"/>
<stop offset="0.667" stopColor="#4f9cf5"/>
<stop offset="1" stopColor="#fff"/>
</linearGradient>
 <clipPath id="flyClip">
<path d="M67 52 Q61 49 69 46 L178 13 Q185 11 183 19 L151 120 Q149 126 143 122 L109 92 L91 109 Q88 111 88 107 L89 69 Z"/>
</clipPath>
 </defs>
 <g className="wind">
<path d="M-12 97.5 C43 171.05 74.8 90 41.5 83.5 C21.35 82.5 22 131.85 93 98.815 Q111 86.5 135 66" stroke="url(#skyThread)" strokeWidth=".93" opacity="0.43"/>
<path d="M-12 100.5 C43 172.15 76.4 88 42.5 82.5 C21.05 81.5 22 134.55 93 99.745 Q111 87.5 135 66" stroke="url(#skyThread)" strokeWidth=".93" opacity="0.46"/>
<path d="M-12 103.5 C43 173.25 78 86 43.5 81.5 C20.75 80.5 22 137.25 93 100.675 Q111 88.5 135 66" stroke="url(#skyThread)" strokeWidth=".93" opacity="0.49"/>
<path d="M-12 106.5 C43 174.35 79.6 84 44.5 80.5 C20.45 79.5 22 139.95 93 101.605 Q111 89.5 135 66" stroke="url(#skyThread)" strokeWidth=".93" opacity="0.52"/>
<path d="M-12 109.5 C43 175.45 81.2 82 45.5 79.5 C20.15 78.5 22 142.65 93 102.535 Q111 90.5 135 66" stroke="url(#skyThread)" strokeWidth=".93" opacity="0.55"/>
<path d="M-12 112.5 C43 176.55 82.8 80 46.5 78.5 C19.85 77.5 22 145.35 93 103.465 Q111 91.5 135 66" stroke="url(#skyThread)" strokeWidth=".93" opacity="0.58"/>
<path d="M-12 115.5 C43 177.65 84.4 78 47.5 77.5 C19.55 76.5 22 148.05 93 104.395 Q111 92.5 135 66" stroke="url(#skyThread)" strokeWidth=".93" opacity="0.61"/>
<path d="M-12 118.5 C43 178.75 86 76 48.5 76.5 C19.25 75.5 22 150.75 93 105.325 Q111 93.5 135 66" stroke="url(#skyThread)" strokeWidth=".93" opacity="0.64"/>
<path d="M-12 121.5 C43 179.85 87.6 74 49.5 75.5 C18.95 74.5 22 153.45 93 106.255 Q111 94.5 135 66" stroke="url(#skyThread)" strokeWidth=".93" opacity="0.67"/>
<path d="M-12 124.5 C43 180.95 89.2 72 50.5 74.5 C18.65 73.5 22 156.15 93 107.185 Q111 95.5 135 66" stroke="url(#skyThread)" strokeWidth=".93" opacity="0.7"/>
<path className="tracer" d="M-12 111 C43 176 82 81 46 79 C20 78 22 144 93 103 Q111 91 135 66" pathLength="1" stroke="#fff" strokeWidth="2.1" strokeLinecap="round"/>
</g>
 <g transform="translate(38 128)">
<g className="seed blueDrop">
 <circle cy="1.44" r="5.82" fill="#432a7033" style={{ "filter": "blur(1.74px)" } as CSSProperties}/>
 <circle r="6" fill="url(#skyGum)" stroke="#fff" strokeOpacity=".8" strokeWidth=".92"/>
 <path d="M-4.5 -1.38Q-3.66 -4.44 -0.72 -4.86" stroke="white" opacity=".92" strokeLinecap="round" strokeWidth="0.594"/>
 <path d="M4.62 1.2Q3.66 4.5 1.02 4.8" stroke="white" opacity=".46" strokeLinecap="round" strokeWidth="0.54"/>
</g>
</g>
<g transform="translate(40 80)">
<g className="seed planeDrop">
 <circle cy="0.96" r="3.88" fill="#432a7033" style={{ "filter": "blur(1.16px)" } as CSSProperties}/>
 <circle r="4" fill="url(#skyMilk)" stroke="#fff" strokeOpacity=".8" strokeWidth=".92"/>
 <path d="M-3 -0.92Q-2.44 -2.96 -0.48 -3.24" stroke="white" opacity=".92" strokeLinecap="round" strokeWidth="0.396"/>
 <path d="M3.08 0.8Q2.44 3 0.68 3.2" stroke="white" opacity=".46" strokeLinecap="round" strokeWidth="0.36"/>
</g>
</g>
 <g className="aero" strokeLinejoin="round" strokeLinecap="round">
 <path d="M67 52 Q61 49 69 46 L178 13 Q185 11 183 19 L151 120 Q149 126 143 122 L109 92 L91 109 Q88 111 88 107 L89 69 Z" transform="translate(-2 9)" fill="#0b5dbb" opacity=".24" style={{ "filter": "blur(8px)" } as CSSProperties}/>
 <path d="M67 52 Q61 49 69 46 L178 13 Q185 11 183 19 L151 120 Q149 126 143 122 L109 92 L91 109 Q88 111 88 107 L89 69 Z" transform="translate(0 3)" fill="url(#flank)" stroke="#daffff" strokeWidth="1.1"/>
 <path d="M67 52 Q61 49 69 46 L178 13 Q185 11 183 19 L151 120 Q149 126 143 122 L109 92 L91 109 Q88 111 88 107 L89 69 Z" fill="#a2dcff" fillOpacity=".72" stroke="#fff" strokeWidth="2.1"/>
 <path d="M67 51 Q63 49 70 47L178 14 92 70Z" fill="url(#topWing)" stroke="#fff"/>
 <path d="M90 69 178 15 90 107Z" fill="url(#tailFold)" stroke="#d4f7ff" strokeWidth="1.4"/>
 <path d="M90 108 105 85 120 83Z" fill="#2575d6" stroke="#91d3ff"/>
 <path d="M101 83Q99 81 102 78L179 16 151 119Q149 124 144 121Z" fill="url(#lowerWing)" stroke="#fff" strokeWidth="1.7"/>
 <path d="M104 79 174 23 146 117Z" fill="#ecffff" fillOpacity=".33" stroke="#fff" strokeOpacity=".6"/>
 <path d="M111 85 171 30 147 115" stroke="#fff" strokeOpacity=".83" strokeWidth=".85"/>
 <path d="M73 49L161 22 96 62Z" stroke="#fff" fill="#fff" fillOpacity=".25"/>
 <path d="M91 70 176 16M102 80 149 122M150 119 182 18" stroke="#fff" strokeOpacity=".94" strokeWidth="1.35"/>
 <g clipPath="url(#flyClip)">
<path className="facet" d="M-20 1H43L-4 143H-67Z" fill="url(#skySpark)"/>
</g>
 <g transform="translate(91 69) scale(0.9)">
<path className="glint" style={{ "--d": "470ms" } as CSSProperties} d="M0 -8Q.9 -1 6 0Q.9 .7 0 8Q-.8 .7 -6 0Q-.8 -1 0 -8" fill="#fff"/>
</g>
<g transform="translate(176 16) scale(0.91)">
<path className="glint" style={{ "--d": "715ms" } as CSSProperties} d="M0 -8Q.9 -1 6 0Q.9 .7 0 8Q-.8 .7 -6 0Q-.8 -1 0 -8" fill="#fff"/>
</g>
</g>
</svg>;

export const notes = <svg className="notes" aria-hidden="true" viewBox="0 0 212 164" fill="none" xmlns="http://www.w3.org/2000/svg">
<defs>
 <radialGradient id="honeyMilk" cx="28%" cy="19%" r="86%">
<stop offset="0" stopColor="#fff"/>
<stop offset="0.25" stopColor="#fffffe"/>
<stop offset="0.5" stopColor="#fdf8f3"/>
<stop offset="0.75" stopColor="#ffba7d"/>
<stop offset="1" stopColor="#fff"/>
</radialGradient>
<radialGradient id="honeyGum" cx="28%" cy="19%" r="86%">
<stop offset="0" stopColor="#fff5cd"/>
<stop offset="0.25" stopColor="#ffdf81"/>
<stop offset="0.5" stopColor="#ffaa30"/>
<stop offset="0.75" stopColor="#ff641b"/>
<stop offset="1" stopColor="#ffca72"/>
</radialGradient>
 <linearGradient id="honeyThread">
<stop stopColor="#ffba7d" stopOpacity="0"/>
<stop offset=".23" stopColor="#fff" stopOpacity=".85"/>
<stop offset=".82" stopColor="#fff"/>
<stop offset="1" stopColor="#fff" stopOpacity="0"/>
</linearGradient>
 <linearGradient id="honeySpark">
<stop stopColor="#fff" stopOpacity="0"/>
<stop offset=".42" stopColor="#fff" stopOpacity=".19"/>
<stop offset=".48" stopColor="#fff" stopOpacity=".9"/>
<stop offset=".58" stopColor="#fff" stopOpacity=".35"/>
<stop offset="1" stopColor="#fff" stopOpacity="0"/>
</linearGradient>
 <linearGradient id="honeyCore" x1="0" y1="0" x2="1" y2="1">
<stop offset="0" stopColor="#fffbd9"/>
<stop offset="0.25" stopColor="#ffffed"/>
<stop offset="0.5" stopColor="#ffae31"/>
<stop offset="0.75" stopColor="#ff7621"/>
<stop offset="1" stopColor="#ffc363"/>
</linearGradient>
 <linearGradient id="honeyLight" x1="1" y1="0" x2="0" y2="1">
<stop offset="0" stopColor="#fff"/>
<stop offset="0.333" stopColor="#ffefb6"/>
<stop offset="0.667" stopColor="#ffad31"/>
<stop offset="1" stopColor="#fff9de"/>
</linearGradient>
 <linearGradient id="stem">
<stop stopColor="#f2731d"/>
<stop offset=".23" stopColor="#ffc465"/>
<stop offset=".54" stopColor="#fff5c3"/>
<stop offset="1" stopColor="#ffad3e"/>
</linearGradient>
 <clipPath id="noteClip">
<path d="M84 114V52Q84 47 89 45L153 21Q160 18 160 26V93H149V45L95 65V114Z"/>
</clipPath>
 </defs>
 <g className="stave">
<path d="M-17 84 C41 49 70 118.15 126 78.6 S201 58.8 236 46" stroke="url(#honeyThread)" strokeWidth="0.92" className="string" style={{ "--j": "0" } as CSSProperties} opacity="0.63"/>
<path d="M-17 86 C41 47 70 123.05 126 80.2 S201 55.6 236 50" stroke="url(#honeyThread)" strokeWidth="0.92" className="string" style={{ "--j": "1" } as CSSProperties} opacity="0.63"/>
<path d="M-17 88 C41 45 70 127.95 126 81.8 S201 52.4 236 54" stroke="url(#honeyThread)" strokeWidth="0.92" className="string" style={{ "--j": "2" } as CSSProperties} opacity="0.63"/>
<path d="M-17 90 C41 43 70 132.85 126 83.4 S201 49.2 236 58" stroke="url(#honeyThread)" strokeWidth="0.92" className="string" style={{ "--j": "3" } as CSSProperties} opacity="0.63"/>
<path d="M-17 92 C41 41 70 137.75 126 85 S201 46 236 62" stroke="url(#honeyThread)" strokeWidth="0.92" className="string" style={{ "--j": "4" } as CSSProperties} opacity="0.63"/>
<path d="M-17 94 C41 39 70 142.65 126 86.6 S201 42.8 236 66" stroke="url(#honeyThread)" strokeWidth="1.6" className="string" style={{ "--j": "5" } as CSSProperties} opacity="0.96"/>
<path d="M-17 96 C41 37 70 147.55 126 88.2 S201 39.6 236 70" stroke="url(#honeyThread)" strokeWidth="0.92" className="string" style={{ "--j": "6" } as CSSProperties} opacity="0.63"/>
<path d="M-17 98 C41 35 70 152.45 126 89.8 S201 36.4 236 74" stroke="url(#honeyThread)" strokeWidth="0.92" className="string" style={{ "--j": "7" } as CSSProperties} opacity="0.63"/>
<path d="M-17 100 C41 33 70 157.35 126 91.4 S201 33.2 236 78" stroke="url(#honeyThread)" strokeWidth="0.92" className="string" style={{ "--j": "8" } as CSSProperties} opacity="0.63"/>
<path d="M-17 102 C41 31 70 162.25 126 93 S201 30 236 82" stroke="url(#honeyThread)" strokeWidth="0.92" className="string" style={{ "--j": "9" } as CSSProperties} opacity="0.63"/>
<path d="M-17 104 C41 29 70 167.15 126 94.6 S201 26.8 236 86" stroke="url(#honeyThread)" strokeWidth="0.92" className="string" style={{ "--j": "10" } as CSSProperties} opacity="0.63"/>
<path d="M-17 106 C41 27 70 172.05 126 96.2 S201 23.6 236 90" stroke="url(#honeyThread)" strokeWidth="0.92" className="string" style={{ "--j": "11" } as CSSProperties} opacity="0.63"/>
<path d="M-17 108 C41 25 70 176.95 126 97.8 S201 20.4 236 94" stroke="url(#honeyThread)" strokeWidth="0.92" className="string" style={{ "--j": "12" } as CSSProperties} opacity="0.63"/>
<path d="M-17 110 C41 23 70 181.85 126 99.4 S201 17.2 236 98" stroke="url(#honeyThread)" strokeWidth="0.92" className="string" style={{ "--j": "13" } as CSSProperties} opacity="0.63"/>
 <path d="M-17 97 C41 36 70 150 126 89 S201 38 236 72" className="tracer" stroke="#fff" pathLength="1" strokeWidth="2.25"/>
</g>
 <g transform="translate(30 79)">
<g className="seed lo">
 <circle cy="1.44" r="5.82" fill="#432a7033" style={{ "filter": "blur(1.74px)" } as CSSProperties}/>
 <circle r="6" fill="url(#honeyGum)" stroke="#fff" strokeOpacity=".8" strokeWidth=".92"/>
 <path d="M-4.5 -1.38Q-3.66 -4.44 -0.72 -4.86" stroke="white" opacity=".92" strokeLinecap="round" strokeWidth="0.594"/>
 <path d="M4.62 1.2Q3.66 4.5 1.02 4.8" stroke="white" opacity=".46" strokeLinecap="round" strokeWidth="0.54"/>
</g>
</g>
<g transform="translate(183 49)">
<g className="seed hi">
 <circle cy="1.584" r="6.402" fill="#432a7033" style={{ "filter": "blur(1.914px)" } as CSSProperties}/>
 <circle r="6.6" fill="url(#honeyMilk)" stroke="#fff" strokeOpacity=".8" strokeWidth=".92"/>
 <path d="M-4.95 -1.518Q-4.026 -4.884 -0.792 -5.346" stroke="white" opacity=".92" strokeLinecap="round" strokeWidth="0.653"/>
 <path d="M5.082 1.32Q4.026 4.95 1.122 5.28" stroke="white" opacity=".46" strokeLinecap="round" strokeWidth="0.594"/>
</g>
</g>
 <g className="melody" strokeLinejoin="round" strokeLinecap="round">
 <path d="M84 114V52Q84 47 89 45L153 21Q160 18 160 26V93H149V45L95 65V114Z" fill="#b53f14" transform="translate(-1 8)" opacity=".32" style={{ "filter": "blur(6px)" } as CSSProperties}/>
 <path d="M84 114V52Q84 47 89 45L153 21Q160 18 160 26V93H149V45L95 65V114Z" fill="url(#honeyCore)" stroke="#ffdc8c" strokeWidth="2" transform="translate(0 3)"/>
 <path d="M84 114V52Q84 47 89 45L153 21Q160 18 160 26V93H149V45L95 65V114Z" fill="url(#honeyLight)" stroke="#fff8d5" strokeWidth="1.7"/>
 <path d="M85 56L94 55V112H85ZM150 38L159 32V93H150Z" fill="url(#stem)" stroke="#fff5d5" strokeWidth="1.3"/>
 <path d="M84 65V52Q84 47 89 45L153 21Q160 18 160 26V41L84 69Z" fill="url(#honeyCore)" stroke="#fff6d8" strokeWidth="1.5"/>
 <path d="M88 51 156 25 156 36 88 61Z" fill="#ffffff49" stroke="#fff5c894" strokeWidth=".92"/>
 <path d="M86 66 158 39M87 73V95 M152 49V71" stroke="#fff" strokeOpacity=".95" strokeWidth="1.45"/>
 <g clipPath="url(#noteClip)">
<path d="M-32 6H21L-10 130H-70Z" fill="url(#honeySpark)" className="facet"/>
</g>
 <g transform="translate(77 111)">
<g className="seed leftBeat">
 <circle cy="4.392" r="17.751" fill="#432a7033" style={{ "filter": "blur(5.307px)" } as CSSProperties}/>
 <circle r="18.3" fill="url(#honeyGum)" stroke="#fff" strokeOpacity=".8" strokeWidth=".92"/>
 <path d="M-13.725 -4.209Q-11.163 -13.542 -2.196 -14.823" stroke="white" opacity=".92" strokeLinecap="round" strokeWidth="1.812"/>
 <path d="M14.091 3.66Q11.163 13.725 3.111 14.64" stroke="white" opacity=".46" strokeLinecap="round" strokeWidth="1.647"/>
</g>
</g>
 <g transform="translate(142 88)">
<g className="seed rightBeat">
 <circle cy="4.392" r="17.751" fill="#432a7033" style={{ "filter": "blur(5.307px)" } as CSSProperties}/>
 <circle r="18.3" fill="url(#honeyMilk)" stroke="#fff" strokeOpacity=".8" strokeWidth=".92"/>
 <path d="M-13.725 -4.209Q-11.163 -13.542 -2.196 -14.823" stroke="white" opacity=".92" strokeLinecap="round" strokeWidth="1.812"/>
 <path d="M14.091 3.66Q11.163 13.725 3.111 14.64" stroke="white" opacity=".46" strokeLinecap="round" strokeWidth="1.647"/>
</g>
</g>
 <g transform="translate(87 48) scale(1.08)">
<path className="glint" style={{ "--d": "380ms" } as CSSProperties} d="M0 -8Q.9 -1 6 0Q.9 .7 0 8Q-.8 .7 -6 0Q-.8 -1 0 -8" fill="#fff"/>
</g>
<g transform="translate(156 21) scale(0.92)">
<path className="glint" style={{ "--d": "650ms" } as CSSProperties} d="M0 -8Q.9 -1 6 0Q.9 .7 0 8Q-.8 .7 -6 0Q-.8 -1 0 -8" fill="#fff"/>
</g>
 </g>
 <g transform="translate(107 128) scale(0.7)">
<path className="glint" style={{ "--d": "540ms" } as CSSProperties} d="M0 -8Q.9 -1 6 0Q.9 .7 0 8Q-.8 .7 -6 0Q-.8 -1 0 -8" fill="#fff"/>
</g>
<g transform="translate(188 82) scale(0.86)">
<path className="glint" style={{ "--d": "820ms" } as CSSProperties} d="M0 -8Q.9 -1 6 0Q.9 .7 0 8Q-.8 .7 -6 0Q-.8 -1 0 -8" fill="#fff"/>
</g>
</svg>;

export const keys = <svg className="keyset" aria-hidden="true" viewBox="0 0 224 174" fill="none" xmlns="http://www.w3.org/2000/svg">
<defs>
 <radialGradient id="plumMilk" cx="28%" cy="19%" r="86%">
<stop offset="0" stopColor="#fff"/>
<stop offset="0.25" stopColor="#fffffe"/>
<stop offset="0.5" stopColor="#fdf8f3"/>
<stop offset="0.75" stopColor="#c7b8ff"/>
<stop offset="1" stopColor="#fff"/>
</radialGradient>
<radialGradient id="plumGum" cx="28%" cy="19%" r="86%">
<stop offset="0" stopColor="#fff"/>
<stop offset="0.25" stopColor="#cfbaff"/>
<stop offset="0.5" stopColor="#a47fff"/>
<stop offset="0.75" stopColor="#8552fc"/>
<stop offset="1" stopColor="#e4ccff"/>
</radialGradient>
 <linearGradient id="plumThread">
<stop stopColor="#c7b8ff" stopOpacity="0"/>
<stop offset=".23" stopColor="#fff" stopOpacity=".85"/>
<stop offset=".82" stopColor="#fff"/>
<stop offset="1" stopColor="#fff" stopOpacity="0"/>
</linearGradient>
 <linearGradient id="plumSpark">
<stop stopColor="#fff" stopOpacity="0"/>
<stop offset=".42" stopColor="#fff" stopOpacity=".19"/>
<stop offset=".48" stopColor="#fff" stopOpacity=".9"/>
<stop offset=".58" stopColor="#fff" stopOpacity=".35"/>
<stop offset="1" stopColor="#fff" stopOpacity="0"/>
</linearGradient>
 <linearGradient id="plumLedge" x1="1" y1="0" x2="0" y2="1">
<stop offset="0" stopColor="#7e59eb"/>
<stop offset="0.5" stopColor="#ded4ff"/>
<stop offset="1" stopColor="#9570fa"/>
</linearGradient>
 <linearGradient id="plumSide" x1="0" y1="0" x2="1" y2="1">
<stop offset="0" stopColor="#fff2ff"/>
<stop offset="0.25" stopColor="#9578e9"/>
<stop offset="0.5" stopColor="#b7a3ff"/>
<stop offset="0.75" stopColor="#f4eaff"/>
<stop offset="1" stopColor="#7969da"/>
</linearGradient>
 <linearGradient id="plumWall" x1="0" y1="0" x2="1" y2="1">
<stop offset="0" stopColor="#f2edff"/>
<stop offset="0.5" stopColor="#b29dff"/>
<stop offset="1" stopColor="#795ad4"/>
</linearGradient>
 <linearGradient id="plumTop" x1="0" y1="0" x2="1" y2="1">
<stop offset="0" stopColor="#fff"/>
<stop offset="0.333" stopColor="#f5efff"/>
<stop offset="0.667" stopColor="#d2c8ff"/>
<stop offset="1" stopColor="#fef7ff"/>
</linearGradient>
 <linearGradient id="plumDeep" x1="0" y1="0" x2="1" y2="1">
<stop offset="0" stopColor="#e8d9ff"/>
<stop offset="0.333" stopColor="#a88eff"/>
<stop offset="0.667" stopColor="#835bea"/>
<stop offset="1" stopColor="#b893ff"/>
</linearGradient>
 <linearGradient id="capGlass" x1="1" y1="0" x2="0" y2="1">
<stop offset="0" stopColor="#ffffff9a"/>
<stop offset="0.333" stopColor="#ffffff16"/>
<stop offset="0.667" stopColor="#ffffff06"/>
<stop offset="1" stopColor="#ffffff62"/>
</linearGradient>
 </defs>
<ellipse cx="113" cy="85" rx="99" ry="39" transform="rotate(-16 113 85)" stroke="url(#plumThread)" opacity="0.78" strokeWidth=".9"/>
<ellipse cx="113" cy="85" rx="103" ry="41.8" transform="rotate(-16 113 85)" stroke="url(#plumThread)" opacity="0.705" strokeWidth=".9"/>
<ellipse cx="113" cy="85" rx="107" ry="44.6" transform="rotate(-16 113 85)" stroke="url(#plumThread)" opacity="0.63" strokeWidth=".9"/>
<ellipse cx="113" cy="85" rx="111" ry="47.4" transform="rotate(-16 113 85)" stroke="url(#plumThread)" opacity="0.555" strokeWidth=".9"/>
<ellipse cx="113" cy="85" rx="115" ry="50.2" transform="rotate(-16 113 85)" stroke="url(#plumThread)" opacity="0.48" strokeWidth=".9"/>
<ellipse cx="113" cy="85" rx="119" ry="53" transform="rotate(-16 113 85)" stroke="url(#plumThread)" opacity="0.405" strokeWidth=".9"/>
 <g transform="translate(39 65)">
<g className="seed firstOrb">
 <circle cy="1.488" r="6.014" fill="#432a7033" style={{ "filter": "blur(1.798px)" } as CSSProperties}/>
 <circle r="6.2" fill="url(#plumGum)" stroke="#fff" strokeOpacity=".8" strokeWidth=".92"/>
 <path d="M-4.65 -1.426Q-3.782 -4.588 -0.744 -5.022" stroke="white" opacity=".92" strokeLinecap="round" strokeWidth="0.614"/>
 <path d="M4.774 1.24Q3.782 4.65 1.054 4.96" stroke="white" opacity=".46" strokeLinecap="round" strokeWidth="0.558"/>
</g>
</g>
 <g className="deck">
<g transform="translate(95 42)">
 <path d="M-26 -10 Q-32 -17 -22 -20 L1 -26Q8 -28 13 -22L30 0Q35 7 26 10L0 17Q-7 19 -12 13Z" transform="translate(1 28)" fill="#5231ab" opacity=".23" style={{ "filter": "blur(5px)" } as CSSProperties}/>
 <g className="cap" style={{ "--delay": "265ms" } as CSSProperties} strokeLinejoin="round">
 <path d="M-26 -10 Q-32 -17 -22 -20 L1 -26Q8 -28 13 -22L30 0Q35 7 26 10L0 17Q-7 19 -12 13Z" transform="translate(0 18)" fill="url(#plumLedge)" stroke="#f6efff" strokeOpacity=".65"/>
 <path d="M-28 -15L-28 4Q-28 7 -25 11L-12 30Q-7 36 0 34L26 27Q33 25 32 19L32 4 0 15 -8 15Z" fill="url(#plumSide)" stroke="#f8efff" strokeOpacity=".8"/>
 <path d="M-28 -12V3Q-28 7 -25 11L-11 30Q-8 33 -5 34V15Z" fill="url(#plumWall)" opacity=".75"/>
 <path d="M-10 16V28Q-7 33 0 31L26 24Q30 23 30 19V9M-4 19V31M25 14V22" stroke="#fff" opacity=".56" strokeLinecap="round"/>
 <path d="M-26 -10 Q-32 -17 -22 -20 L1 -26Q8 -28 13 -22L30 0Q35 7 26 10L0 17Q-7 19 -12 13Z" transform="translate(0 2)" stroke="#fff9" strokeWidth="1.3" fill="#dad0ff"/>
 <path d="M-26 -10 Q-32 -17 -22 -20 L1 -26Q8 -28 13 -22L30 0Q35 7 26 10L0 17Q-7 19 -12 13Z" fill="url(#plumDeep)" stroke="#fff" strokeWidth="1.4"/>
 <path d="M-26 -10 Q-32 -17 -22 -20 L1 -26Q8 -28 13 -22L30 0Q35 7 26 10L0 17Q-7 19 -12 13Z" fill="url(#capGlass)" transform="scale(.856)" stroke="#ffffffa3" strokeWidth="1.2"/>
 <g transform="matrix(1 -.27 .51 .77 1 -4.7)">
<path d="M-11 -7 -6.5 8 -1.5 -4 3.5 8 9 -7" stroke="#fff" strokeLinecap="round" strokeWidth="3.5"/>
</g>
 <path d="M-24 -17L1 -24Q8 -26 11 -22" stroke="#fff" strokeWidth="1.3" strokeLinecap="round"/>
 <path className="litEdge" d="M-11 29Q-7 35 0 33L26 26Q31 25 31 19" stroke="#fff" opacity="0" strokeWidth="2.6" strokeLinecap="round"/>
 </g>
</g>
<g transform="translate(172 68)">
 <path d="M-26 -10 Q-32 -17 -22 -20 L1 -26Q8 -28 13 -22L30 0Q35 7 26 10L0 17Q-7 19 -12 13Z" transform="translate(1 28)" fill="#5231ab" opacity=".23" style={{ "filter": "blur(5px)" } as CSSProperties}/>
 <g className="cap" style={{ "--delay": "775ms" } as CSSProperties} strokeLinejoin="round">
 <path d="M-26 -10 Q-32 -17 -22 -20 L1 -26Q8 -28 13 -22L30 0Q35 7 26 10L0 17Q-7 19 -12 13Z" transform="translate(0 18)" fill="url(#plumLedge)" stroke="#f6efff" strokeOpacity=".65"/>
 <path d="M-28 -15L-28 4Q-28 7 -25 11L-12 30Q-7 36 0 34L26 27Q33 25 32 19L32 4 0 15 -8 15Z" fill="url(#plumSide)" stroke="#f8efff" strokeOpacity=".8"/>
 <path d="M-28 -12V3Q-28 7 -25 11L-11 30Q-8 33 -5 34V15Z" fill="url(#plumWall)" opacity=".75"/>
 <path d="M-10 16V28Q-7 33 0 31L26 24Q30 23 30 19V9M-4 19V31M25 14V22" stroke="#fff" opacity=".56" strokeLinecap="round"/>
 <path d="M-26 -10 Q-32 -17 -22 -20 L1 -26Q8 -28 13 -22L30 0Q35 7 26 10L0 17Q-7 19 -12 13Z" transform="translate(0 2)" stroke="#fff9" strokeWidth="1.3" fill="#dad0ff"/>
 <path d="M-26 -10 Q-32 -17 -22 -20 L1 -26Q8 -28 13 -22L30 0Q35 7 26 10L0 17Q-7 19 -12 13Z" fill="url(#plumTop)" stroke="#fff" strokeWidth="1.4"/>
 <path d="M-26 -10 Q-32 -17 -22 -20 L1 -26Q8 -28 13 -22L30 0Q35 7 26 10L0 17Q-7 19 -12 13Z" fill="url(#capGlass)" transform="scale(.856)" stroke="#ffffffa3" strokeWidth="1.2"/>
 <g transform="matrix(1 -.27 .51 .77 1 -4.7)">
<path d="M-6 -7V7H0C10 7 10 -7 0 -7Z" stroke="#6747b9" strokeLinecap="round" strokeWidth="3.5"/>
</g>
 <path d="M-24 -17L1 -24Q8 -26 11 -22" stroke="#fff" strokeWidth="1.3" strokeLinecap="round"/>
 <path className="litEdge" d="M-11 29Q-7 35 0 33L26 26Q31 25 31 19" stroke="#fff" opacity="0" strokeWidth="2.6" strokeLinecap="round"/>
 </g>
</g>
<g transform="translate(119 82)">
 <path d="M-26 -10 Q-32 -17 -22 -20 L1 -26Q8 -28 13 -22L30 0Q35 7 26 10L0 17Q-7 19 -12 13Z" transform="translate(1 28)" fill="#5231ab" opacity=".23" style={{ "filter": "blur(5px)" } as CSSProperties}/>
 <g className="cap" style={{ "--delay": "525ms" } as CSSProperties} strokeLinejoin="round">
 <path d="M-26 -10 Q-32 -17 -22 -20 L1 -26Q8 -28 13 -22L30 0Q35 7 26 10L0 17Q-7 19 -12 13Z" transform="translate(0 18)" fill="url(#plumLedge)" stroke="#f6efff" strokeOpacity=".65"/>
 <path d="M-28 -15L-28 4Q-28 7 -25 11L-12 30Q-7 36 0 34L26 27Q33 25 32 19L32 4 0 15 -8 15Z" fill="url(#plumSide)" stroke="#f8efff" strokeOpacity=".8"/>
 <path d="M-28 -12V3Q-28 7 -25 11L-11 30Q-8 33 -5 34V15Z" fill="url(#plumWall)" opacity=".75"/>
 <path d="M-10 16V28Q-7 33 0 31L26 24Q30 23 30 19V9M-4 19V31M25 14V22" stroke="#fff" opacity=".56" strokeLinecap="round"/>
 <path d="M-26 -10 Q-32 -17 -22 -20 L1 -26Q8 -28 13 -22L30 0Q35 7 26 10L0 17Q-7 19 -12 13Z" transform="translate(0 2)" stroke="#fff9" strokeWidth="1.3" fill="#dad0ff"/>
 <path d="M-26 -10 Q-32 -17 -22 -20 L1 -26Q8 -28 13 -22L30 0Q35 7 26 10L0 17Q-7 19 -12 13Z" fill="url(#plumDeep)" stroke="#fff" strokeWidth="1.4"/>
 <path d="M-26 -10 Q-32 -17 -22 -20 L1 -26Q8 -28 13 -22L30 0Q35 7 26 10L0 17Q-7 19 -12 13Z" fill="url(#capGlass)" transform="scale(.856)" stroke="#ffffffa3" strokeWidth="1.2"/>
 <g transform="matrix(1 -.27 .51 .77 1 -4.7)">
<path d="M6 -5C4 -9-6 -8-6 -4S6 -1 6 4 -4 9-7 5" stroke="#fff" strokeLinecap="round" strokeWidth="3.5"/>
</g>
 <path d="M-24 -17L1 -24Q8 -26 11 -22" stroke="#fff" strokeWidth="1.3" strokeLinecap="round"/>
 <path className="litEdge" d="M-11 29Q-7 35 0 33L26 26Q31 25 31 19" stroke="#fff" opacity="0" strokeWidth="2.6" strokeLinecap="round"/>
 </g>
</g>
<g transform="translate(66 96)">
 <path d="M-26 -10 Q-32 -17 -22 -20 L1 -26Q8 -28 13 -22L30 0Q35 7 26 10L0 17Q-7 19 -12 13Z" transform="translate(1 28)" fill="#5231ab" opacity=".23" style={{ "filter": "blur(5px)" } as CSSProperties}/>
 <g className="cap" style={{ "--delay": "0ms" } as CSSProperties} strokeLinejoin="round">
 <path d="M-26 -10 Q-32 -17 -22 -20 L1 -26Q8 -28 13 -22L30 0Q35 7 26 10L0 17Q-7 19 -12 13Z" transform="translate(0 18)" fill="url(#plumLedge)" stroke="#f6efff" strokeOpacity=".65"/>
 <path d="M-28 -15L-28 4Q-28 7 -25 11L-12 30Q-7 36 0 34L26 27Q33 25 32 19L32 4 0 15 -8 15Z" fill="url(#plumSide)" stroke="#f8efff" strokeOpacity=".8"/>
 <path d="M-28 -12V3Q-28 7 -25 11L-11 30Q-8 33 -5 34V15Z" fill="url(#plumWall)" opacity=".75"/>
 <path d="M-10 16V28Q-7 33 0 31L26 24Q30 23 30 19V9M-4 19V31M25 14V22" stroke="#fff" opacity=".56" strokeLinecap="round"/>
 <path d="M-26 -10 Q-32 -17 -22 -20 L1 -26Q8 -28 13 -22L30 0Q35 7 26 10L0 17Q-7 19 -12 13Z" transform="translate(0 2)" stroke="#fff9" strokeWidth="1.3" fill="#dad0ff"/>
 <path d="M-26 -10 Q-32 -17 -22 -20 L1 -26Q8 -28 13 -22L30 0Q35 7 26 10L0 17Q-7 19 -12 13Z" fill="url(#plumTop)" stroke="#fff" strokeWidth="1.4"/>
 <path d="M-26 -10 Q-32 -17 -22 -20 L1 -26Q8 -28 13 -22L30 0Q35 7 26 10L0 17Q-7 19 -12 13Z" fill="url(#capGlass)" transform="scale(.856)" stroke="#ffffffa3" strokeWidth="1.2"/>
 <g transform="matrix(1 -.27 .51 .77 1 -4.7)">
<path d="M-8 7 0 -7 8 7 M-5 2H5" stroke="#6747b9" strokeLinecap="round" strokeWidth="3.5"/>
</g>
 <path d="M-24 -17L1 -24Q8 -26 11 -22" stroke="#fff" strokeWidth="1.3" strokeLinecap="round"/>
 <path className="litEdge" d="M-11 29Q-7 35 0 33L26 26Q31 25 31 19" stroke="#fff" opacity="0" strokeWidth="2.6" strokeLinecap="round"/>
 </g>
</g>
</g>
 <g transform="translate(182 108)">
<g className="seed lastOrb">
 <circle cy="1.92" r="7.76" fill="#432a7033" style={{ "filter": "blur(2.32px)" } as CSSProperties}/>
 <circle r="8" fill="url(#plumMilk)" stroke="#fff" strokeOpacity=".8" strokeWidth=".92"/>
 <path d="M-6 -1.84Q-4.88 -5.92 -0.96 -6.48" stroke="white" opacity=".92" strokeLinecap="round" strokeWidth="0.792"/>
 <path d="M6.16 1.6Q4.88 6 1.36 6.4" stroke="white" opacity=".46" strokeLinecap="round" strokeWidth="0.72"/>
</g>
</g>
<g transform="translate(99 16) scale(1)">
<path className="glint" style={{ "--d": "230ms" } as CSSProperties} d="M0 -8Q.9 -1 6 0Q.9 .7 0 8Q-.8 .7 -6 0Q-.8 -1 0 -8" fill="#fff"/>
</g>
<g transform="translate(78 124) scale(0.8)">
<path className="glint" style={{ "--d": "730ms" } as CSSProperties} d="M0 -8Q.9 -1 6 0Q.9 .7 0 8Q-.8 .7 -6 0Q-.8 -1 0 -8" fill="#fff"/>
</g>
<g transform="translate(184 47) scale(0.88)">
<path className="glint" style={{ "--d": "945ms" } as CSSProperties} d="M0 -8Q.9 -1 6 0Q.9 .7 0 8Q-.8 .7 -6 0Q-.8 -1 0 -8" fill="#fff"/>
</g>
</svg>;

export const relay = <svg className="relay" aria-hidden="true" viewBox="0 0 202 154" fill="none" xmlns="http://www.w3.org/2000/svg">
<defs>
 <linearGradient id="wire">
<stop stopColor="#f78c6f" stopOpacity="0"/>
<stop offset=".25" stopColor="#fff" stopOpacity=".85"/>
<stop offset=".7" stopColor="#fff"/>
<stop offset="1" stopColor="#fff" stopOpacity=".2"/>
</linearGradient>
 <radialGradient id="pearl" cx="30%" cy="23%" r="80%">
<stop stopColor="#fff"/>
<stop offset=".48" stopColor="#fff9ea"/>
<stop offset=".86" stopColor="#fac5bd"/>
<stop offset="1" stopColor="#ffefe3"/>
</radialGradient>
 <radialGradient id="peach" cx="38%" cy="29%" r="80%">
<stop stopColor="#ffe2c3"/>
<stop offset=".6" stopColor="#ff754d"/>
<stop offset=".88" stopColor="#ee3a49"/>
<stop offset="1" stopColor="#ffb28e"/>
</radialGradient>
 <radialGradient id="gleam" cx="38%" cy="12%" r="82%">
<stop stopColor="#fff" stopOpacity=".82"/>
<stop offset=".49" stopColor="#fff" stopOpacity="0"/>
<stop offset="1" stopColor="#fff" stopOpacity=".18"/>
</radialGradient>
 <filter id="diffuse" x="-60%" y="-60%" width="220%" height="220%">
<feGaussianBlur stdDeviation="5"/>
</filter>
</defs>
 <path d="M-11 89.7 C34 110 39 71 96 65.5 S153 42.5 189 38" stroke="url(#wire)" strokeWidth="1.05" opacity="0.7"/>
<path d="M-11 92.6 C34 113 39 66 96 66 S153 47 189 36" stroke="url(#wire)" strokeWidth="1.05" opacity="0.7"/>
<path d="M-11 95.5 C34 116 39 61 96 66.5 S153 51.5 189 34" stroke="url(#wire)" strokeWidth="1.05" opacity="0.7"/>
<path d="M-11 98.4 C34 119 39 56 96 67 S153 56 189 32" stroke="url(#wire)" strokeWidth="1.05" opacity="0.7"/>
<path d="M-11 101.3 C34 122 39 51 96 67.5 S153 60.5 189 30" stroke="url(#wire)" strokeWidth="1.05" opacity="0.7"/>
<path d="M-11 104.2 C34 125 39 46 96 68 S153 65 189 28" stroke="url(#wire)" strokeWidth="1.05" opacity="0.7"/>
<path d="M-11 107.1 C34 128 39 41 96 68.5 S153 69.5 189 26" stroke="url(#wire)" strokeWidth="1.05" opacity="0.7"/>
<path d="M-11 110 C34 131 39 36 96 69 S153 74 189 24" stroke="url(#wire)" strokeWidth="2.5" opacity="1"/>
<path d="M-11 112.9 C34 134 39 31 96 69.5 S153 78.5 189 22" stroke="url(#wire)" strokeWidth="1.05" opacity="0.7"/>
<path d="M-11 115.8 C34 137 39 26 96 70 S153 83 189 20" stroke="url(#wire)" strokeWidth="1.05" opacity="0.7"/>
<path d="M-11 118.7 C34 140 39 21 96 70.5 S153 87.5 189 18" stroke="url(#wire)" strokeWidth="1.05" opacity="0.7"/>
<path d="M-11 121.6 C34 143 39 16 96 71 S153 92 189 16" stroke="url(#wire)" strokeWidth="1.05" opacity="0.7"/>
<path d="M-11 124.5 C34 146 39 11 96 71.5 S153 96.5 189 14" stroke="url(#wire)" strokeWidth="1.05" opacity="0.7"/>
<path d="M-11 127.4 C34 149 39 6 96 72 S153 101 189 12" stroke="url(#wire)" strokeWidth="1.05" opacity="0.7"/>
<path d="M-11 130.3 C34 152 39 1 96 72.5 S153 105.5 189 10" stroke="url(#wire)" strokeWidth="1.05" opacity="0.7"/>
<path d="M-11 110 C34 131 39 36 96 69 S153 74 189 24" pathLength="1" className="transit" stroke="#fff" strokeWidth="3" strokeLinecap="round"/>
 <g transform="translate(29 100)">
<g className="bead bead0">
 <circle cy="3.99" r="9.765" fill="#9d3151" opacity=".35" filter="url(#diffuse)"/>
 <circle r="10.5" fill="url(#pearl)" stroke="#fff9" strokeWidth="1.25"/>
 <circle r="9.66" fill="url(#gleam)"/>
 <path d="M-7.77 -3.36Q-5.88 -7.875 -1.785 -8.19" strokeLinecap="round" stroke="#fff" opacity=".88" strokeWidth="1.05"/>
</g>
</g>
<g transform="translate(83 63.5)">
<g className="bead bead1">
 <circle cy="7.03" r="17.205" fill="#9d3151" opacity=".35" filter="url(#diffuse)"/>
 <circle r="18.5" fill="url(#peach)" stroke="#fff9" strokeWidth="1.25"/>
 <circle r="17.02" fill="url(#gleam)"/>
 <path d="M-13.69 -5.92Q-10.36 -13.875 -3.145 -14.43" strokeLinecap="round" stroke="#fff" opacity=".88" strokeWidth="1.85"/>
</g>
</g>
<g transform="translate(139 83)">
<g className="bead bead2">
 <circle cy="4.75" r="11.625" fill="#9d3151" opacity=".35" filter="url(#diffuse)"/>
 <circle r="12.5" fill="url(#pearl)" stroke="#fff9" strokeWidth="1.25"/>
 <circle r="11.5" fill="url(#gleam)"/>
 <path d="M-9.25 -4Q-7 -9.375 -2.125 -9.75" strokeLinecap="round" stroke="#fff" opacity=".88" strokeWidth="1.25"/>
</g>
</g>
<g transform="translate(181 35)">
<g className="bead bead3">
 <circle cy="2.66" r="6.51" fill="#9d3151" opacity=".35" filter="url(#diffuse)"/>
 <circle r="7" fill="url(#peach)" stroke="#fff9" strokeWidth="1.25"/>
 <circle r="6.44" fill="url(#gleam)"/>
 <path d="M-5.18 -2.24Q-3.92 -5.25 -1.19 -5.46" strokeLinecap="round" stroke="#fff" opacity=".88" strokeWidth="0.7"/>
</g>
</g>
</svg>;
