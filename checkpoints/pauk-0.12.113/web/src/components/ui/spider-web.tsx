// Single decorative illustration on each page. All points belong to the artwork,
// independent of the number and location of servers.
const spokes = [
  [-400,-126], [-320,-223], [-211,-280], [-119,-310], [-40,-342],
  [55,-330], [140,-275], [266,-268], [380,-172], [440,-80],
  [432,24], [380,112], [310,221], [208,291], [117,312], [26,294],
  [-80,345], [-160,302], [-258,273], [-338,175], [-425,101], [-441,-6],
];

function loop(scale: number) {
  const pos = (v: number) => +(v * scale).toFixed(1);
  return spokes.map(([x, y], i) => {
    const [u,v] = spokes[(i+1) % spokes.length];
    const start = i ? "" : "M" + pos(x) + " " + pos(y);
    return start + "Q" + pos((x + u)*.475) + " " + pos((y + v)*.475) + " " + pos(u) + " " + pos(v);
  }).join("") + "Z";
}

const threads = spokes.map(([x,y]) => "M0 0L" + x + " " + y).join("");
const rings = [.12,.18,.26,.35,.46,.59,.74,.91,1.1].map(loop).join("");
const lights = [[0,.74],[1,.59],[2,.35],[4,.46],[4,.59],[5,.26],[6,.46],[8,.59],[9,.35],
  [9,.91],[10,.46],[12,.59],[13,.35],[15,.46],[17,.59],[19,.35],[19,.59],[20,.91],[21,.46]];

export function SpiderWeb() {
  return <svg className="pauk-web" viewBox="0 0 720 420" fill="none" aria-hidden="true" focusable="false">
    <defs>
      <radialGradient id="pw-silk">
        <stop stopColor="#62f9da" stopOpacity=".09" />
        <stop offset=".37" stopColor="#72ffdf" stopOpacity=".46" />
        <stop offset="1" stopColor="#299dbb" stopOpacity=".05" />
      </radialGradient>
      <radialGradient id="pw-halo">
        <stop stopColor="#29fede" stopOpacity=".74" />
        <stop offset=".35" stopColor="#13caae" stopOpacity=".22" />
        <stop offset="1" stopColor="#0d96b0" stopOpacity="0" />
      </radialGradient>
      <linearGradient id="pw-metal" x2="1" y2=".3">
        <stop stopColor="#062b3d" /><stop offset=".18" stopColor="#4dd5cb" />
        <stop offset=".42" stopColor="#14687a" /><stop offset=".72" stopColor="#103348" />
        <stop offset=".94" stopColor="#207978" /><stop offset="1" stopColor="#46f7d0" />
      </linearGradient>
      <linearGradient id="pw-edge" x2=".3" y2="1">
        <stop stopColor="#e0fff8" /><stop offset=".26" stopColor="#48e7da" />
        <stop offset=".53" stopColor="#18657c" /><stop offset="1" stopColor="#89ffdb" />
      </linearGradient>
      <linearGradient id="pw-body" x1="0" y1="0" x2=".85" y2=".9">
        <stop stopColor="#9bffe6" /><stop offset=".34" stopColor="#168c89" />
        <stop offset=".71" stopColor="#0a1f32" /><stop offset="1" stopColor="#217887" />
      </linearGradient>
      <g id="pw-legs" fill="#061823" strokeLinejoin="round">
        <g fill="url(#pw-metal)" stroke="url(#pw-edge)" strokeWidth="1.3">
          <path d="M9 10 54 -38 67 -121 59 -165 72 -124 66 -32 23 25Z" />
          <path d="M19 11 96 -20 137 -84 142 -125 144 -81 106 -7 24 31Z" />
          <path d="M15 22 107 27 154 71 163 118 145 78 102 39 15 36Z" />
          <path d="M15 32 76 72 92 134 77 176 85 134 67 83 11 45Z" />
        </g>
        <g stroke="#c1fff2" strokeWidth="1.2">
          <path d="M29 -8 57 -36 66 -104M50 0 98 -17 130 -66M53 26 106 29 148 67M35 47 74 73 87 121"/>
        </g>
        <path d="m27 6 36-39 6-84-12 81ZM27 20 103-10 139-81 99-16ZM25 31 103 36 139 70 105 30ZM24 41 70 81 86 122 73 76Z" fill="#0b2637" />
        <g fill="#8bffe0">
          <path d="m54-36 11-2-2 8-7 1Zm40 18 11-2-1 9-9 2Zm9 47 9 2-1 6-10-2ZM73 73l7 6-5 5-7-6Z"/>
        </g>
        <path d="M7 39 26 52 21 70 18 55 5 51Z" stroke="#52cab8" />
      </g>
    </defs>
    <g transform="translate(372 207)">
      <ellipse rx="354" ry="234" fill="url(#pw-halo)" opacity=".65" />
      <g stroke="url(#pw-silk)">
        <path d={threads} strokeWidth="1.75" />
        <path d={rings} strokeWidth="1.3" />
      </g>
      <g stroke="#6bffe7" strokeWidth=".85" opacity=".58">
        <path d="M-400-126-104-33M-314 163-118 61M-139-184-55-73M152-69 380-172M154 45 338 100M86 120 208 291" />
      </g>
      {lights.map(([i, scale], k) => <g key={k} transform={"translate(" + (spokes[i][0]*scale).toFixed(1) + " " + (spokes[i][1]*scale).toFixed(1) + ")"}>
        <circle r={k%3 ? 9:19} fill="url(#pw-halo)" />
        <circle r={k%3 ? 1.8:3.1} fill="#b7ffea" />
      </g>)}
      <g transform="rotate(18) scale(.93)">
        <use href="#pw-legs" />
        <use href="#pw-legs" transform="scale(-1 1)" />
        <path d="M0-102 32-76 42-38 18 2 0 10-18 2-42-38-32-76Z" fill="url(#pw-body)" stroke="url(#pw-edge)" strokeWidth="2" />
        <path d="M0-101-19-64-41-38-31-76Z" fill="#baffee" opacity=".7"/>
        <path d="M0-101-19-64 0-73 26-61Z" fill="#3ec7bb"/>
        <path d="M0-101 26-61 41-38 31-76Z" fill="#114960" />
        <path d="M-39-37-19-64 0-73 25-61 39-38 17-2 0 6-18-1Z" fill="#092738" />
        <path d="M-34-36-17-59 0-68 0-44-13-25ZM0-15 28-42 14-4Z" fill="#196675" />
        <path d="M0-67 17-59 30-42 0-44Z" fill="#298e94" />
        <path d="M-29-47 0-23 29-47 13-21 0-8-13-21Z" fill="#65ffcf" />
        <path d="M0-64 11-51 0-29-11-51Z" fill="#54f2c5" />
        <path d="M0-64 0-29-11-51Z" fill="#ccfff0" />
        <path d="M0-2 24 5 32 29 18 49 0 57-18 49-32 29-24 5Z" fill="url(#pw-body)" stroke="#77ddc6" strokeWidth="1.5"/>
        <path d="M0 2 21 10 0 26-22 10Z" fill="#091e30"/>
        <path d="M0 26 21 10 26 30 16 43 0 49-16 43-26 30-21 10Z" fill="#051c28" />
        <path d="M-24 15-12 38 0 46 12 38 24 15 17 42 0 52-17 42Z" fill="#155164" />
        <path d="m-17 26 14 6-4 5-8-5Zm34 0-14 6 4 5 8-5Z" fill="#a5ffde" />
      </g>
    </g>
  </svg>;
}
