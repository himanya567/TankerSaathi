'use strict';

// =========================================================================
// 1. PURE-JS SYNCHRONOUS SHA-256 (FIPS 180-4, zero backend / zero CDN)
// =========================================================================
function sha256(ascii) {
  function rr(v, amt) { return (v >>> amt) | (v << (32 - amt)); }
  const maxWord = 4294967296;
  const words = [];
  const utf8 = unescape(encodeURIComponent(ascii));
  const bitLen = utf8.length * 8;
  const hash = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
  ];
  const k = [
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
  ];
  for (let i = 0; i < utf8.length; i++) {
    words[i >> 2] |= utf8.charCodeAt(i) << ((3 - (i % 4)) * 8);
  }
  words[utf8.length >> 2] |= 0x80 << ((3 - (utf8.length % 4)) * 8);
  words[(((utf8.length + 8) >> 6) << 4) + 14] = Math.floor(bitLen / maxWord);
  words[(((utf8.length + 8) >> 6) << 4) + 15] = bitLen >>> 0;

  const w = new Array(64);
  for (let j = 0; j < words.length; j += 16) {
    let [a, b, c, d, e, f, g, h] = hash;
    for (let i = 0; i < 64; i++) {
      if (i < 16) {
        w[i] = words[j + i] | 0;
      } else {
        const g0 = rr(w[i - 15], 7) ^ rr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        const g1 = rr(w[i - 2], 17) ^ rr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + g0 + w[i - 7] + g1) | 0;
      }
      const ch = (e & f) ^ (~e & g);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const s0 = rr(a, 2) ^ rr(a, 13) ^ rr(a, 22);
      const s1 = rr(e, 6) ^ rr(e, 11) ^ rr(e, 25);
      const t1 = (h + s1 + ch + k[i] + w[i]) | 0;
      const t2 = (s0 + maj) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0;
      d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    hash[0] = (hash[0] + a) | 0; hash[1] = (hash[1] + b) | 0;
    hash[2] = (hash[2] + c) | 0; hash[3] = (hash[3] + d) | 0;
    hash[4] = (hash[4] + e) | 0; hash[5] = (hash[5] + f) | 0;
    hash[6] = (hash[6] + g) | 0; hash[7] = (hash[7] + h) | 0;
  }
  return hash.map(x => (x >>> 0).toString(16).padStart(8, '0')).join('');
}

const GENESIS_HASH = '0'.repeat(64);
function entryHash(entry) {
  return sha256(`${entry.idx}|${entry.t}|${entry.actor}|${entry.text}|${entry.prevHash}`);
}
function verifyAuditChain(log) {
  let prev = GENESIS_HASH;
  for (let i = 0; i < log.length; i++) {
    const e = log[i];
    if (e.prevHash !== prev) return { valid: false, brokenIdx: e.idx, reason: 'prevHash mismatch' };
    if (e.hash !== entryHash(e)) return { valid: false, brokenIdx: e.idx, reason: 'payload altered (SHA-256 mismatch)' };
    prev = e.hash;
  }
  return { valid: true, brokenIdx: null, count: log.length };
}

// =========================================================================
// 2. DATA STRUCTURES: Binary Max-Heap & Constrained Dijkstra
// =========================================================================
class MaxHeap {
  constructor(scoreFn = x => x.score) { this.data = []; this.scoreFn = scoreFn; }
  size() { return this.data.length; }
  push(item) { this.data.push(item); this._up(this.data.length - 1); }
  pop() {
    if (!this.data.length) return null;
    const top = this.data[0];
    const end = this.data.pop();
    if (this.data.length) { this.data[0] = end; this._down(0); }
    return top;
  }
  _up(i) {
    while (i > 0) {
      const p = (i - 1) >> 1;
      if (this.scoreFn(this.data[i]) <= this.scoreFn(this.data[p])) break;
      [this.data[i], this.data[p]] = [this.data[p], this.data[i]];
      i = p;
    }
  }
  _down(i) {
    const n = this.data.length;
    while (true) {
      let lg = i, l = i * 2 + 1, r = i * 2 + 2;
      if (l < n && this.scoreFn(this.data[l]) > this.scoreFn(this.data[lg])) lg = l;
      if (r < n && this.scoreFn(this.data[r]) > this.scoreFn(this.data[lg])) lg = r;
      if (lg === i) break;
      [this.data[i], this.data[lg]] = [this.data[lg], this.data[i]];
      i = lg;
    }
  }
  toSortedArray() {
    const c = new MaxHeap(this.scoreFn);
    c.data = [...this.data];
    const out = [];
    while (c.size()) out.push(c.pop());
    return out;
  }
}

function edgeKey(a, b) { return a < b ? `${a}|${b}` : `${b}|${a}`; }

function dijkstra(adj, startId, endId, roadStates, tankerCapacityL = 0, ignoreConstraints = false) {
  const timeDist = new Map();
  const kmDist = new Map();
  const prev = new Map();
  const visited = new Set();
  for (const k of Object.keys(adj)) { timeDist.set(k, Infinity); kmDist.set(k, Infinity); }
  timeDist.set(startId, 0);
  kmDist.set(startId, 0);

  while (true) {
    let u = null, best = Infinity;
    for (const [node, d] of timeDist.entries()) {
      if (!visited.has(node) && d < best) { best = d; u = node; }
    }
    if (u === null || u === endId) break;
    visited.add(u);

    for (const edge of adj[u] || []) {
      const k = edgeKey(u, edge.to);
      const st = roadStates.get(k) || 'open';
      if (st === 'blocked') continue;
      if (!ignoreConstraints && edge.maxL && tankerCapacityL > edge.maxL) continue;
      const speedMult = (!ignoreConstraints && st === 'slow') ? 2.0 : 1.0;
      const altMin = best + edge.w * 2 * speedMult;
      if (altMin < timeDist.get(edge.to)) {
        timeDist.set(edge.to, altMin);
        kmDist.set(edge.to, kmDist.get(u) + edge.w);
        prev.set(edge.to, u);
      }
    }
  }

  if (!Number.isFinite(timeDist.get(endId))) {
    return { path: [], distanceKm: Infinity, etaMin: Infinity, reachable: false };
  }
  const path = [];
  let cur = endId;
  while (cur !== undefined) { path.unshift(cur); cur = prev.get(cur); }
  return { path, distanceKm: kmDist.get(endId), etaMin: Math.round(timeDist.get(endId)), reachable: true };
}

// =========================================================================
// 3. TOPOLOGY, CONSTANTS & STATE INITIALIZATION
// =========================================================================
const STORAGE_KEY = 'tankersaathi_v1';
const UNREGISTERED_PHONE = '+91 90000-0099';
const OTP_TTL_MIN = 45;
const SLA_ESCALATE_MIN = 120;
const UNDO_WINDOW_MIN = 10;

const NODES = {
  D1: { id: 'D1', x: 86,  y: 132, type: 'depot',    civic: 'North Depot',    dune: 'Cistern North' },
  D2: { id: 'D2', x: 710, y: 342, type: 'depot',    civic: 'South Depot',    dune: 'Cistern Prime' },
  J1: { id: 'J1', x: 248, y: 222, type: 'junction', civic: 'Ring Jct',       dune: 'Basin Pass' },
  J2: { id: 'J2', x: 525, y: 246, type: 'junction', civic: 'Canal Xing',     dune: 'Ridge Gate' },
  Z1: { id: 'Z1', x: 226, y: 68,  type: 'zone',     civic: 'Seelampur A',    dune: 'Sietch Tabr' },
  Z2: { id: 'Z2', x: 432, y: 74,  type: 'zone',     civic: 'Hospital Ward',  dune: 'Imperial Med-Bay' },
  Z3: { id: 'Z3', x: 642, y: 92,  type: 'zone',     civic: 'School Cluster', dune: 'Schola District' },
  Z4: { id: 'Z4', x: 112, y: 312, type: 'zone',     civic: 'Loni East',      dune: 'Red Wall Sietch' },
  Z5: { id: 'Z5', x: 306, y: 374, type: 'zone',     civic: 'Shastri Nagar',  dune: 'Sietch Jacurutu' },
  Z6: { id: 'Z6', x: 522, y: 382, type: 'zone',     civic: 'Canal Colony',   dune: 'Deep Basin' },
  Z7: { id: 'Z7', x: 714, y: 212, type: 'zone',     civic: 'Nand Nagri C',   dune: 'Erg Outpost' },
  Z8: { id: 'Z8', x: 386, y: 244, type: 'zone',     civic: 'Central Market', dune: 'Arrakeen Hub' }
};

const ROAD_EDGES = [
  { a: 'D1', b: 'Z1', w: 5 },
  { a: 'D1', b: 'J1', w: 6 },
  { a: 'D1', b: 'Z4', w: 8 },
  { a: 'Z1', b: 'Z2', w: 6 },
  { a: 'Z1', b: 'J1', w: 4, maxL: 10000 },
  { a: 'Z2', b: 'Z8', w: 5 },
  { a: 'Z2', b: 'Z3', w: 6 },
  { a: 'Z3', b: 'J2', w: 6 },
  { a: 'Z3', b: 'Z7', w: 5 },
  { a: 'J1', b: 'Z8', w: 4 },
  { a: 'J1', b: 'Z4', w: 5 },
  { a: 'J1', b: 'Z5', w: 6 },
  { a: 'Z8', b: 'J2', w: 4 },
  { a: 'Z8', b: 'Z5', w: 6 },
  { a: 'Z4', b: 'Z5', w: 7, maxL: 10000 },
  { a: 'Z5', b: 'Z6', w: 6 },
  { a: 'Z6', b: 'J2', w: 4 },
  { a: 'Z6', b: 'D2', w: 6 },
  { a: 'J2', b: 'Z7', w: 5 },
  { a: 'J2', b: 'D2', w: 7 },
  { a: 'Z7', b: 'D2', w: 5 }
];

const ADJ = (() => {
  const adj = {};
  Object.keys(NODES).forEach(k => adj[k] = []);
  ROAD_EDGES.forEach(e => {
    adj[e.a].push({ to: e.b, w: e.w, maxL: e.maxL || null });
    adj[e.b].push({ to: e.a, w: e.w, maxL: e.maxL || null });
  });
  return adj;
})();

const PIPE_NODES = {
  SRC: { id: 'SRC', x: 70,  y: 195, kind: 'source',   label: 'Intake Plant' },
  M1:  { id: 'M1',  x: 180, y: 195, kind: 'junction', label: 'Main Tank' },
  V1:  { id: 'V1',  x: 300, y: 100, kind: 'valve',    label: 'Valve V1' },
  V2:  { id: 'V2',  x: 300, y: 205, kind: 'valve',    label: 'Valve V2' },
  V3:  { id: 'V3',  x: 300, y: 305, kind: 'valve',    label: 'Valve V3' },
  B1:  { id: 'B1',  x: 425, y: 100, kind: 'junction', label: 'North Pipe' },
  B2:  { id: 'B2',  x: 425, y: 205, kind: 'junction', label: 'Mid Pipe' },
  B3:  { id: 'B3',  x: 425, y: 305, kind: 'junction', label: 'South Pipe' },
  H1:  { id: 'H1',  x: 545, y: 52,  kind: 'home',     label: 'Home 1' },
  H2:  { id: 'H2',  x: 545, y: 112, kind: 'home',     label: 'Home 2' },
  H3:  { id: 'H3',  x: 545, y: 170, kind: 'home',     label: 'Home 3' },
  H4:  { id: 'H4',  x: 685, y: 74,  kind: 'home',     label: 'Home 4 (End)' },
  H5:  { id: 'H5',  x: 685, y: 146, kind: 'home',     label: 'Home 5 (End)' },
  H6:  { id: 'H6',  x: 585, y: 224, kind: 'home',     label: 'Home 6' },
  H7:  { id: 'H7',  x: 585, y: 295, kind: 'home',     label: 'Home 7' },
  H8:  { id: 'H8',  x: 585, y: 350, kind: 'home',     label: 'Home 8' }
};
const PIPE_EDGES = [
  { id: 'P0',  from: 'SRC', to: 'M1' }, { id: 'P1',  from: 'M1', to: 'V1' },
  { id: 'P2',  from: 'M1',  to: 'V2' }, { id: 'P3',  from: 'M1', to: 'V3' },
  { id: 'P4',  from: 'V1',  to: 'B1' }, { id: 'P5',  from: 'V2', to: 'B2' },
  { id: 'P6',  from: 'V3',  to: 'B3' }, { id: 'P7',  from: 'B1', to: 'H1' },
  { id: 'P8',  from: 'B1',  to: 'H2' }, { id: 'P9',  from: 'B1', to: 'H3' },
  { id: 'P10', from: 'H1',  to: 'H4' }, { id: 'P11', from: 'H2', to: 'H4' },
  { id: 'P12', from: 'H3',  to: 'H5' }, { id: 'P13', from: 'B2', to: 'H6' },
  { id: 'P14', from: 'B3',  to: 'H7' }, { id: 'P15', from: 'B3', to: 'H8' }
];

function getDemandMultiplier(z, simMinOffset, heatwave) {
  const total = 9 * 60 + simMinOffset;
  const hour = Math.floor((((total % 1440) + 1440) % 1440) / 60);
  let m = 1.0, reason = 'Normal';
  if (hour >= 6 && hour < 10) { m = 1.25; reason = 'Morning Peak'; }
  else if (hour >= 17 && hour < 21) { m = 1.20; reason = 'Evening Peak'; }
  else if (hour >= 22 || hour < 5) { m = 0.65; reason = 'Night'; }
  if (z && z.school && hour >= 8 && hour < 14) { m += 0.25; reason += ' + School'; }
  if (heatwave) { m *= 1.35; reason += ' + Heatwave'; }
  return { mult: +m.toFixed(2), reason };
}

function createInitialState() {
  const zones = [
    { id: 'Z1', households: 180, hospital: false, school: false, status: 'critical', reservePct: 8,  capacityL: 18000, burnLph: 1450, lastDeliveryMin: -640, lastDeliveredL: 10000, reportTimeMin: -52,  pendingVerify: false, leakSuspect: false, lastReportByPhone: null },
    { id: 'Z2', households: 120, hospital: true,  school: false, status: 'low',      reservePct: 26, capacityL: 24000, burnLph: 2600, lastDeliveryMin: -410, lastDeliveredL: 12000, reportTimeMin: -28,  pendingVerify: false, leakSuspect: false, lastReportByPhone: null },
    { id: 'Z3', households: 150, hospital: false, school: true,  status: 'ok',       reservePct: 78, capacityL: 16000, burnLph: 1100, lastDeliveryMin: -95,  lastDeliveredL: 10000, reportTimeMin: null, pendingVerify: false, leakSuspect: false, lastReportByPhone: null },
    { id: 'Z4', households: 210, hospital: false, school: false, status: 'low',      reservePct: 31, capacityL: 20000, burnLph: 1500, lastDeliveryMin: -390, lastDeliveredL: 10000, reportTimeMin: -135, pendingVerify: false, leakSuspect: false, lastReportByPhone: null },
    { id: 'Z5', households: 160, hospital: false, school: false, status: 'critical', reservePct: 12, capacityL: 16000, burnLph: 1300, lastDeliveryMin: -560, lastDeliveredL: 10000, reportTimeMin: -19,  pendingVerify: false, leakSuspect: false, lastReportByPhone: null },
    { id: 'Z6', households: 95,  hospital: false, school: false, status: 'ok',       reservePct: 84, capacityL: 12000, burnLph: 750,  lastDeliveryMin: -60,  lastDeliveredL: 8000,  reportTimeMin: null, pendingVerify: false, leakSuspect: false, lastReportByPhone: null },
    { id: 'Z7', households: 140, hospital: false, school: true,  status: 'low',      reservePct: 36, capacityL: 15000, burnLph: 1250, lastDeliveryMin: -320, lastDeliveredL: 10000, reportTimeMin: -14,  pendingVerify: false, leakSuspect: false, lastReportByPhone: null },
    { id: 'Z8', households: 110, hospital: false, school: false, status: 'ok',       reservePct: 91, capacityL: 14000, burnLph: 900,  lastDeliveryMin: -5,   lastDeliveredL: 10000, reportTimeMin: null, pendingVerify: false, leakSuspect: false, lastReportByPhone: null }
  ];

  const households = [
    { id: 'HH-101', zoneId: 'Z1', label: 'Block A, House 12', phones: ['+91 98101-1101', '+91 98101-1102'] },
    { id: 'HH-204', zoneId: 'Z2', label: 'Ward Duty Desk',    phones: ['+91 98204-2201'] },
    { id: 'HH-308', zoneId: 'Z3', label: 'School Gate Office',phones: ['+91 98308-3301'] },
    { id: 'HH-412', zoneId: 'Z4', label: 'East Lane #44',     phones: ['+91 98412-4401', '+91 98412-4402'] },
    { id: 'HH-509', zoneId: 'Z5', label: 'Shastri Row #9',    phones: ['+91 98509-5501'] },
    { id: 'HH-602', zoneId: 'Z6', label: 'Canal House #7',    phones: ['+91 98602-6601'] },
    { id: 'HH-703', zoneId: 'Z7', label: 'Sector C, #19',     phones: ['+91 98703-7701'] },
    { id: 'HH-801', zoneId: 'Z8', label: 'Market Shop #3 (5m post-drop)', phones: ['+91 98801-8801'] }
  ];

  const tankers = [
    { id: 'T-01', duneName: 'WC-01', nodeId: 'D1', capacityL: 10000, loadL: 10000, status: 'idle', targetZoneId: null, route: [], routeStep: 0, etaMin: 0, distanceKm: 0, refilling: false },
    { id: 'T-02', duneName: 'WC-02', nodeId: 'D2', capacityL: 12000, loadL: 12000, status: 'idle', targetZoneId: null, route: [], routeStep: 0, etaMin: 0, distanceKm: 0, refilling: false },
    { id: 'T-03', duneName: 'WC-03', nodeId: 'J1', capacityL: 8000,  loadL: 8000,  status: 'idle', targetZoneId: null, route: [], routeStep: 0, etaMin: 0, distanceKm: 0, refilling: false }
  ];

  const zoneActiveHouseholds = new Map();
  zones.forEach(z => zoneActiveHouseholds.set(z.id, new Set()));
  ['Z1:HH-101','Z2:HH-204','Z4:HH-412','Z5:HH-509','Z7:HH-703'].forEach(pair => {
    const [zid, hh] = pair.split(':');
    zoneActiveHouseholds.get(zid).add(hh);
  });

  const roadStates = new Map();
  roadStates.set(edgeKey('J1', 'Z8'), 'blocked');
  roadStates.set(edgeKey('Z2', 'Z8'), 'slow');

  const st = {
    simMin: 0,
    heatwave: false,
    theme: 'light',
    skin: 'civic',
    lang: 'en',
    voiceOn: false,
    mode: 'tanker',
    sideTab: 'keypad',
    benchScenario: 'heatwave',
    selectedZoneId: 'Z1',
    selectedPhone: '+91 98101-1102',
    deliverySeq: 100,
    zones,
    households,
    deliveries: [], // supports MULTI-TANKER split dispatch per zone!
    zoneActiveHouseholds,
    phoneCallHistory: new Map(),
    tankers,
    roadStates,
    ghostAlerts: [],
    misuseFlags: [],
    provisionalReports: [],
    usedOtpCodes: new Set(),
    auditLog: [],
    auditBackupSnapshot: null,
    stats: { duplicatesBlocked: 0, misuseCaught: 0, leaksFlagged: 0, replaysBlocked: 0 },
    lastDijkstraDebug: null,
    jal: { dirtyHomes: new Set(), closedValves: new Set(), linkedZoneId: 'Z1' }
  };

  const seeds = [
    { t: -52, actor: 'IVR',          text: 'Seelampur Block A (HH-101) pressed 1 (Finished).' },
    { t: -28, actor: 'IVR',          text: 'City Hospital Ward (HH-204) pressed 2 (Low).' },
    { t: -19, actor: 'IVR',          text: 'Shastri Nagar B (HH-509) pressed 1 (Finished).' },
    { t: -5,  actor: 'OTP Verified', text: 'Central Market verified 10,000 L drop (OTP #4129).' }
  ];
  let prev = GENESIS_HASH;
  seeds.forEach((s, i) => {
    const entry = { idx: i + 1, t: s.t, actor: s.actor, text: s.text, prevHash: prev, hash: '' };
    entry.hash = entryHash(entry);
    prev = entry.hash;
    st.auditLog.push(entry);
  });

  return st;
}

// Lookup maps rebuilt dynamically from state.households
function buildHouseholdLookups(st) {
  const phoneToHousehold = new Map();
  const householdById = new Map();
  st.households.forEach(h => {
    householdById.set(h.id, h);
    h.phones.forEach(p => phoneToHousehold.set(p, h.id));
  });
  return { phoneToHousehold, householdById };
}

// Persistence via localStorage
function saveState() {
  try {
    if (typeof localStorage === 'undefined') return;
    const payload = {
      ...state,
      zoneActiveHouseholds: Array.from(state.zoneActiveHouseholds.entries()).map(([k, s]) => [k, Array.from(s)]),
      phoneCallHistory: Array.from(state.phoneCallHistory.entries()),
      roadStates: Array.from(state.roadStates.entries()),
      usedOtpCodes: Array.from(state.usedOtpCodes),
      jal: {
        dirtyHomes: Array.from(state.jal.dirtyHomes),
        closedValves: Array.from(state.jal.closedValves),
        linkedZoneId: state.jal.linkedZoneId
      }
    };
    localStorage.setItem(STORAGE_KEY, JSON.stringify(payload));
  } catch (_) {}
}

function loadState() {
  try {
    if (typeof localStorage === 'undefined') return createInitialState();
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return createInitialState();
    const p = JSON.parse(raw);
    if (!p || !Array.isArray(p.zones) || !Array.isArray(p.auditLog)) return createInitialState();
    p.zoneActiveHouseholds = new Map((p.zoneActiveHouseholds || []).map(([k, arr]) => [k, new Set(arr)]));
    p.phoneCallHistory = new Map(p.phoneCallHistory || []);
    p.roadStates = new Map(p.roadStates || []);
    p.usedOtpCodes = new Set(p.usedOtpCodes || []);
    p.deliveries = Array.isArray(p.deliveries) ? p.deliveries : [];
    p.jal = {
      dirtyHomes: new Set((p.jal && p.jal.dirtyHomes) || []),
      closedValves: new Set((p.jal && p.jal.closedValves) || []),
      linkedZoneId: (p.jal && p.jal.linkedZoneId) || 'Z1'
    };
    return p;
  } catch (_) {
    return createInitialState();
  }
}

let state = loadState();
let { phoneToHousehold, householdById } = buildHouseholdLookups(state);
let autoPlayTimer = null;

// =========================================================================
// 4. HELPERS, SPEECH, PRIORITY HEAP & FORECAST
// =========================================================================
function nodeName(id) {
  const n = NODES[id];
  return n ? (state.skin === 'dune' ? n.dune : n.civic) : id;
}
function tankerName(t) { return state.skin === 'dune' ? t.duneName : t.id; }
function getZone(id) { return state.zones.find(z => z.id === id); }
function activeDeliveriesForZone(zoneId) {
  return state.deliveries.filter(d => d.zoneId === zoneId && d.status === 'active');
}
function committedLitersForZone(zoneId) {
  return activeDeliveriesForZone(zoneId).reduce((sum, d) => {
    const t = state.tankers.find(x => x.id === d.tankerId);
    return sum + (t ? t.loadL : 0);
  }, 0);
}
function fmtClock(offsetMin) {
  const total = 9 * 60 + offsetMin;
  const day = Math.floor(total / 1440) + 1;
  const m = ((total % 1440) + 1440) % 1440;
  const hh = String(Math.floor(m / 60)).padStart(2, '0');
  const mm = String(m % 60).padStart(2, '0');
  return day === 1 ? `${hh}:${mm}` : `D${day} ${hh}:${mm}`;
}
function fmtHours(h) {
  if (h <= 0.05) return 'Empty';
  if (h < 1) return `${Math.round(h * 60)}m`;
  const hrs = Math.floor(h), mins = Math.round((h - hrs) * 60);
  return mins > 0 ? `${hrs}h ${mins}m` : `${hrs}h`;
}

function speakIvr(text) {
  if (!state.voiceOn || typeof window === 'undefined' || !('speechSynthesis' in window)) return;
  try {
    window.speechSynthesis.cancel();
    const u = new SpeechSynthesisUtterance(text.replace(/[✓✗ℹ⚠]/g, ''));
    u.lang = state.lang === 'hi' ? 'hi-IN' : 'en-IN';
    window.speechSynthesis.speak(u);
  } catch (_) {}
}

function hoursToEmpty(z, simMinNow = state.simMin, heatwave = state.heatwave) {
  let remL = z.capacityL * (z.reservePct / 100);
  if (remL <= 0) return 0;
  const stepH = 0.25;
  for (let t = 0; t < 48; t += stepH) {
    const mult = getDemandMultiplier(z, simMinNow + t * 60, heatwave).mult;
    const drain = z.burnLph * mult * stepH;
    if (remL <= drain) return +(t + (remL / drain) * stepH).toFixed(2);
    remL -= drain;
  }
  return 48;
}

function calcPriorityScore(z) {
  const hrsLeft = hoursToEmpty(z);
  if (z.status === 'ok' && hrsLeft > 4 && !z.pendingVerify) {
    return { total: 0, slaEscalated: false, waitMin: 0, breakdown: 'Sufficient reserve' };
  }
  const statusBase = z.status === 'critical' ? 50 : z.status === 'low' ? 28 : 10;
  const facilityPts = (z.hospital ? 24 : 0) + (z.school ? 12 : 0);
  const hhPts = Math.min(18, Math.round(z.households / 14));
  const waitMin = z.reportTimeMin !== null ? Math.max(0, state.simMin - z.reportTimeMin) : 0;
  const waitPts = Math.round(waitMin * 0.45);
  const slaEscalated = waitMin >= SLA_ESCALATE_MIN;
  const slaBonus = slaEscalated ? 35 : 0;
  const shortagePts = hrsLeft < 1 ? 15 : hrsLeft < 2.5 ? 9 : hrsLeft < 5 ? 4 : 0;
  const total = statusBase + facilityPts + hhPts + waitPts + slaBonus + shortagePts;
  return {
    total, slaEscalated, waitMin,
    breakdown: `Status ${statusBase} + Fac ${facilityPts} + HH ${hhPts} + Wait ${waitPts}${slaEscalated ? ' + SLA 35' : ''} + Short ${shortagePts}`
  };
}

function buildPriorityHeap() {
  const heap = new MaxHeap(item => item.score);
  state.zones.forEach(z => {
    if (z.status !== 'ok' || hoursToEmpty(z) <= 4) {
      const p = calcPriorityScore(z);
      heap.push({ zoneId: z.id, score: p.total, details: p });
    }
  });
  return heap;
}

function addAudit(actor, text) {
  const prevHash = state.auditLog.length ? state.auditLog[state.auditLog.length - 1].hash : GENESIS_HASH;
  const entry = { idx: state.auditLog.length + 1, t: state.simMin, actor, text, prevHash, hash: '' };
  entry.hash = entryHash(entry);
  state.auditLog.push(entry);
}

function randomOtp() { return String(Math.floor(1000 + Math.random() * 9000)); }

let toastTimer = null;
function showToast(text, level = 'info') {
  const bar = document.getElementById('toastBar');
  document.getElementById('toastText').textContent = text;
  document.getElementById('toastDot').className = 'toast-dot ' + (
    level === 'crit' ? 'dot-crit' : level === 'warn' ? 'dot-low' : level === 'ok' ? 'dot-ok' : 'dot-info'
  );
  bar.classList.remove('hidden');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => bar.classList.add('hidden'), 5200);
}
function hideToast() { document.getElementById('toastBar').classList.add('hidden'); }

// =========================================================================
// 5. CONTROLS: THEME, SKIN, LANGUAGE, AUTO-PLAY & RESET
// =========================================================================
function applyThemeAttributes() {
  document.body.setAttribute('data-theme', state.theme);
  document.body.setAttribute('data-skin', state.skin);
  document.getElementById('themeLabel').textContent = state.theme === 'dark' ? 'Light' : 'Dark';
  document.getElementById('skinLabel').textContent = state.skin === 'dune' ? 'Dune' : 'Civic';
  document.getElementById('brandTitle').textContent = state.skin === 'dune' ? 'Arrakis Pulse · TankerSaathi' : 'TankerSaathi';
  document.getElementById('brandSubtitle').textContent = state.skin === 'dune'
    ? 'One pulse from a sietch, and a water carrier routes before the deep wakes.'
    : 'One button, and water reaches who needs it first.';
  document.getElementById('hazardLegendText').textContent = state.skin === 'dune' ? 'Sandworm Block' : 'Blocked';
  document.getElementById('heatwaveLabel').textContent = state.heatwave ? '1.35× ON' : 'Off';
  document.getElementById('heatwaveLabel').className = state.heatwave ? 'txt-crit strong' : 'muted';
  document.querySelectorAll('[data-term="zones"]').forEach(el => el.textContent = state.skin === 'dune' ? 'Sietches' : 'Areas');
  document.querySelectorAll('[data-term="tankers"]').forEach(el => el.textContent = state.skin === 'dune' ? 'Carriers' : 'Tankers');
  document.getElementById('langToggleBtn').textContent = state.lang.toUpperCase();
  document.getElementById('voiceToggleBtn').textContent = state.voiceOn ? '🔊' : '🔇';
  document.getElementById('key1Lbl').textContent = state.lang === 'hi' ? 'खत्म' : 'Finished';
  document.getElementById('key2Lbl').textContent = state.lang === 'hi' ? 'कम पानी' : 'Low';
  document.getElementById('key3Lbl').textContent = state.lang === 'hi' ? 'OTP पुष्टि' : 'OTP OK';
}

function setMode(mode) {
  state.mode = mode;
  document.getElementById('tankerView').classList.toggle('hidden', mode !== 'tanker');
  document.getElementById('benchView').classList.toggle('hidden', mode !== 'bench');
  document.getElementById('pipeView').classList.toggle('hidden', mode !== 'pipe');
  const map = { tanker: 'modeTankerBtn', bench: 'modeBenchBtn', pipe: 'modePipeBtn' };
  Object.entries(map).forEach(([m, id]) => {
    const b = document.getElementById(id);
    b.classList.toggle('active', m === mode);
    b.setAttribute('aria-selected', String(m === mode));
  });
  saveState();
  if (mode === 'pipe') renderPipeView();
  else if (mode === 'bench') selectBenchmark(state.benchScenario);
  else renderAll();
}

function setSideTab(tab) {
  state.sideTab = tab;
  ['keypad', 'queue', 'alerts'].forEach(k => {
    const cap = k[0].toUpperCase() + k.slice(1);
    document.getElementById(`sidePanel${cap}`).classList.toggle('hidden', k !== tab);
    document.getElementById(`tabBtn${cap}`).classList.toggle('active', k === tab);
  });
  saveState();
}

function toggleSkin() {
  state.skin = state.skin === 'civic' ? 'dune' : 'civic';
  applyThemeAttributes();
  populatePhoneSelect();
  populateJalZoneSelect();
  renderAll();
  if (state.mode === 'pipe') renderPipeView();
  saveState();
}

function toggleLightDark() {
  state.theme = state.theme === 'light' ? 'dark' : 'light';
  applyThemeAttributes();
  saveState();
}

function toggleHeatwave() {
  state.heatwave = !state.heatwave;
  addAudit('Forecast', `${state.heatwave ? 'Enabled' : 'Cleared'} ${state.skin === 'dune' ? 'sandstorm/heat' : 'heatwave'} demand multiplier (1.35×).`);
  applyThemeAttributes();
  renderAll();
  saveState();
}

function toggleLang() {
  state.lang = state.lang === 'en' ? 'hi' : 'en';
  applyThemeAttributes();
  document.getElementById('ivrScreen').textContent = state.lang === 'hi'
    ? 'तैयार। 1 = पानी खत्म, 2 = कम पानी, 3 = OTP पुष्टि, 9 = रद्द करें।'
    : 'Ready. Press 1 (Finished), 2 (Low), 3 (OTP Verify), or 9 (Undo within 10m).';
  saveState();
}

function toggleVoice() {
  state.voiceOn = !state.voiceOn;
  applyThemeAttributes();
  if (state.voiceOn) speakIvr(state.lang === 'hi' ? 'टैंकर साथी आवाज चालू।' : 'TankerSaathi voice enabled.');
  saveState();
}

function toggleAutoPlay() {
  const btn = document.getElementById('playPauseBtn');
  if (autoPlayTimer) {
    clearInterval(autoPlayTimer);
    autoPlayTimer = null;
    btn.textContent = '▶ Auto-Play';
    return;
  }
  btn.textContent = '❚❚ Pause';
  autoPlayTimer = setInterval(() => {
    simulateClock(10, true);
  }, 1800);
}

function resetAll() {
  if (autoPlayTimer) { clearInterval(autoPlayTimer); autoPlayTimer = null; document.getElementById('playPauseBtn').textContent = '▶ Auto-Play'; }
  const keepTheme = state.theme, keepSkin = state.skin, keepMode = state.mode;
  try { if (typeof localStorage !== 'undefined') localStorage.removeItem(STORAGE_KEY); } catch (_) {}
  state = createInitialState();
  state.theme = keepTheme; state.skin = keepSkin; state.mode = keepMode;
  ({ phoneToHousehold, householdById } = buildHouseholdLookups(state));
  applyThemeAttributes();
  populatePhoneSelect();
  populateJalZoneSelect();
  setMode(keepMode);
  setSideTab('keypad');
  document.getElementById('otpInput').value = '';
  document.getElementById('restoreChainBtn').classList.add('hidden');
  document.getElementById('ivrScreen').textContent = 'Ready. Press 1 (Finished), 2 (Low), 3 (OTP Verify), or 9 (Undo within 10m).';
  showToast('Simulation reset with a fresh genesis SHA-256 chain.', 'ok');
  renderAll();
}

// =========================================================================
// 6. KEYPAD IVR, DEDUP, UNDO, LEAK DETECTION & HARDENED MULTI-TANKER OTP
// =========================================================================
function populatePhoneSelect() {
  const sel = document.getElementById('phoneSelect');
  const cur = state.selectedPhone;
  sel.innerHTML = '';
  state.households.forEach(hh => {
    hh.phones.forEach((phone, idx) => {
      const opt = document.createElement('option');
      opt.value = phone;
      opt.textContent = `${phone} · ${nodeName(hh.zoneId)}${hh.phones.length > 1 ? ` (${idx + 1}/${hh.phones.length})` : ''}`;
      sel.appendChild(opt);
    });
  });
  const unreg = document.createElement('option');
  unreg.value = UNREGISTERED_PHONE;
  unreg.textContent = `${UNREGISTERED_PHONE} · Unregistered Caller`;
  sel.appendChild(unreg);

  sel.value = (phoneToHousehold.has(cur) || cur === UNREGISTERED_PHONE) ? cur : state.households[0].phones[1];
  state.selectedPhone = sel.value;
  onPhoneChange();
}

function populateJalZoneSelect() {
  const sel = document.getElementById('jalZoneSelect');
  if (!sel) return;
  sel.innerHTML = '';
  state.zones.forEach(z => {
    const opt = document.createElement('option');
    opt.value = z.id;
    opt.textContent = `${z.id} · ${nodeName(z.id)}`;
    sel.appendChild(opt);
  });
  sel.value = state.jal.linkedZoneId || 'Z1';
}

function onJalZoneChange() {
  state.jal.linkedZoneId = document.getElementById('jalZoneSelect').value;
  renderPipeView();
  saveState();
}

function openLeakTraceForZone(zoneId, demoHomes = ['H1', 'H2', 'H3']) {
  state.jal.linkedZoneId = zoneId;
  state.jal.dirtyHomes = new Set(demoHomes);
  state.jal.closedValves.clear();
  populateJalZoneSelect();
  setMode('pipe');
  showToast(`Leak trace linked directly to ${nodeName(zoneId)}.`, 'warn');
}

function onPhoneChange() {
  const phone = document.getElementById('phoneSelect').value;
  state.selectedPhone = phone;
  const hhId = phoneToHousehold.get(phone);
  const meta = document.getElementById('ivrMetaLine');

  if (!hhId) {
    document.getElementById('hhLookupPill').textContent = 'NEW?';
    document.getElementById('phoneMeta').textContent = 'Unregistered phone — logged as provisional until landmark check.';
    meta.textContent = 'Provisional Caller';
    document.getElementById('otpInput').placeholder = '4-digit OTP';
    return;
  }
  const hh = householdById.get(hhId);
  const activeDels = activeDeliveriesForZone(hh.zoneId);
  document.getElementById('hhLookupPill').textContent = hhId;
  document.getElementById('phoneMeta').textContent = `${hh.label} · ${nodeName(hh.zoneId)} · ${hh.phones.length} linked`;
  if (activeDels.length) {
    const d0 = activeDels[0];
    const ttl = d0.expiresAtMin - state.simMin;
    document.getElementById('otpInput').placeholder = `OTP ${d0.code}`;
    meta.textContent = `${activeDels.length} active drop(s) · TTL ${ttl > 0 ? ttl + 'm' : 'EXPIRED'} · ${d0.attemptsLeft} tries`;
  } else {
    document.getElementById('otpInput').placeholder = '4-digit OTP';
    meta.textContent = 'Ready';
  }
  state.selectedZoneId = hh.zoneId;
  renderMap();
  renderInspector();
}

function pressDigit(d) {
  const inp = document.getElementById('otpInput');
  if (inp.value.length < 4) inp.value += d;
}
function clearOtp() { document.getElementById('otpInput').value = ''; }

function pressKeypad(key) {
  const phone = state.selectedPhone;
  const screen = document.getElementById('ivrScreen');
  const hhId = phoneToHousehold.get(phone);
  const hi = state.lang === 'hi';

  const setMsg = (txt) => { screen.textContent = txt; speakIvr(txt); };

  if (!hhId) {
    if (key === '1' || key === '2') {
      const provId = `PR-${++state.deliverySeq}`;
      state.provisionalReports.unshift({ id: provId, phone, zoneId: state.selectedZoneId, key, t: state.simMin, status: 'open' });
      addAudit('Provisional', `Unregistered caller ${phone} pressed ${key} for ${nodeName(state.selectedZoneId)}.`);
      setMsg(hi
        ? `ℹ नया नंबर (${provId})\nआपकी सूचना अस्थायी रूप से दर्ज हुई। सत्यापन के बाद टैंकर भेजा जाएगा।`
        : `ℹ Unregistered Phone (${provId})\nSaved as PROVISIONAL for ${nodeName(state.selectedZoneId)}. Pending landmark check.`);
      showToast(`Provisional request logged for ${phone}.`, 'warn');
      saveState(); renderAll();
      return;
    }
    setMsg(hi ? 'कृपया 1 या 2 दबाएं।' : 'Unregistered caller: press 1 or 2 for a provisional request.');
    return;
  }

  const hh = householdById.get(hhId);
  const z = getZone(hh.zoneId);

  if (key === '3') {
    const activeDels = activeDeliveriesForZone(z.id);
    if (activeDels.length && !document.getElementById('otpInput').value) {
      document.getElementById('otpInput').value = activeDels[0].code;
    }
    confirmDeliveryWithOtp();
    return;
  }

  if (key === '9') {
    const last = z.lastReportByPhone;
    if (!last || last.phone !== phone || state.simMin - last.t > UNDO_WINDOW_MIN) {
      setMsg(hi ? `पिछले ${UNDO_WINDOW_MIN} मिनट में कोई सूचना नहीं मिली।` : `No recent report from ${phone} within ${UNDO_WINDOW_MIN}m undo window.`);
      return;
    }
    if (activeDeliveriesForZone(z.id).length) {
      setMsg(hi ? 'टैंकर पहले ही निकल चुका है, रद्द नहीं हो सकता।' : `Cannot undo — tanker already dispatched to ${nodeName(z.id)}.`);
      return;
    }
    z.status = last.prevStatus;
    z.reservePct = last.prevReserve;
    z.reportTimeMin = last.prevReportTimeMin;
    state.zoneActiveHouseholds.get(z.id).delete(hhId);
    z.lastReportByPhone = null;
    addAudit('IVR Undo', `${hhId} retracted mistaken report at ${nodeName(z.id)} (Key 9).`);
    setMsg(hi ? `✓ सूचना रद्द की गई (${nodeName(z.id)})।` : `✓ Report cancelled (Key 9). ${nodeName(z.id)} reverted to ${z.status.toUpperCase()}.`);
    saveState(); renderAll();
    return;
  }

  // Rate limit check
  const hist = (state.phoneCallHistory.get(phone) || []).filter(t => state.simMin - t <= 5);
  hist.push(state.simMin);
  state.phoneCallHistory.set(phone, hist);

  // Burn-rate anomaly & leak check
  const minsSinceDrop = state.simMin - z.lastDeliveryMin;
  if (key === '1' && z.status === 'ok' && minsSinceDrop < 45) {
    const expectedL = z.burnLph * getDemandMultiplier(z, state.simMin, state.heatwave).mult * (Math.max(1, minsSinceDrop) / 60);
    const ratio = z.lastDeliveredL / Math.max(1, expectedL);
    if (minsSinceDrop < 15) {
      state.stats.misuseCaught += 1;
      z.pendingVerify = true;
      state.misuseFlags.unshift({
        id: `MF-${++state.deliverySeq}`, kind: 'misuse', zoneId: z.id, hhId, phone,
        reason: `Pressed 1 only ${minsSinceDrop}m post-drop (${ratio.toFixed(1)}× normal burn — likely false report)`,
        t: state.simMin, status: 'open'
      });
      addAudit('Misuse Guard', `Flagged ${nodeName(z.id)} report (${minsSinceDrop}m post-drop).`);
      setMsg(hi ? `⚠ असामान्य सूचना: ${minsSinceDrop} मिनट पहले ही पानी मिला था। जांच के लिए रोका गया।` : `⚠ Suspicious Report: Verified drop was ${minsSinceDrop}m ago (${ratio.toFixed(1)}× burn). Held for review.`);
      showToast(`Misuse check triggered at ${nodeName(z.id)}.`, 'warn');
    } else {
      state.stats.leaksFlagged += 1;
      z.leakSuspect = true;
      z.pendingVerify = true;
      state.misuseFlags.unshift({
        id: `LK-${++state.deliverySeq}`, kind: 'leak', zoneId: z.id, hhId, phone,
        reason: `Empty ${minsSinceDrop}m after ${z.lastDeliveredL} L drop (${ratio.toFixed(1)}× burn) — possible pipe leak / tapping`,
        t: state.simMin, status: 'open'
      });
      addAudit('Leak Detector', `Burn anomaly at ${nodeName(z.id)} (${ratio.toFixed(1)}×) — linked to JalRakshak.`);
      setMsg(hi ? `⚠ संभावित पाइप रिसाव (${ratio.toFixed(1)}× खपत)। Leak Trace खोलें।` : `⚠ Possible Pipe Leak (${ratio.toFixed(1)}× normal drain). Open Leak Trace linked to ${nodeName(z.id)}.`);
      showToast(`Leak anomaly flagged at ${nodeName(z.id)}!`, 'warn');
    }
    saveState(); renderAll();
    return;
  }

  if (hist.length >= 4) {
    state.stats.misuseCaught += 1;
    state.misuseFlags.unshift({
      id: `RL-${++state.deliverySeq}`, kind: 'misuse', zoneId: z.id, hhId, phone,
      reason: `Rapid repeat calls (${hist.length} in 5 min)`, t: state.simMin, status: 'open'
    });
    addAudit('Misuse Guard', `Rate-limited ${phone} (${hhId}).`);
    setMsg(`⚠ Rate limited (${hist.length} calls in 5m). Existing state kept.`);
    saveState(); renderAll();
    return;
  }

  // HashMap Dedup: One home, one request
  const activeSet = state.zoneActiveHouseholds.get(z.id);
  const reqStatus = key === '1' ? 'critical' : 'low';
  if (activeSet.has(hhId) && (z.status === reqStatus || (z.status === 'critical' && reqStatus === 'low'))) {
    state.stats.duplicatesBlocked += 1;
    addAudit('Dedup (HashMap)', `Blocked duplicate ${reqStatus} from ${phone} — ${hhId} already counted.`);
    setMsg(hi ? `ℹ एक घर, एक अनुरोध (${hhId})\nदोहराई गई सूचना अमान्य।` : `ℹ One Home, One Request\n${hhId} already counted via linked phone. Duplicate blocked.`);
    showToast(`Duplicate blocked for ${hhId}.`, 'warn');
    saveState(); renderAll();
    return;
  }

  z.lastReportByPhone = { phone, t: state.simMin, prevStatus: z.status, prevReserve: z.reservePct, prevReportTimeMin: z.reportTimeMin };
  activeSet.add(hhId);
  z.status = reqStatus;
  z.reservePct = key === '1' ? Math.min(z.reservePct, 10) : Math.min(z.reservePct, 32);
  z.reportTimeMin = z.reportTimeMin ?? state.simMin;

  const rank = buildPriorityHeap().toSortedArray().findIndex(x => x.zoneId === z.id) + 1;
  addAudit('IVR', `${nodeName(z.id)} (${hhId}) pressed ${key} (${reqStatus === 'critical' ? 'Finished' : 'Low'}).`);
  setMsg(hi
    ? `✓ दर्ज: ${key === '1' ? 'पानी खत्म' : 'कम पानी'} (${nodeName(z.id)})\nप्राथमिकता #${rank}। रद्द करने हेतु 9 दबाएं।`
    : `✓ Recorded: ${key === '1' ? 'FINISHED' : 'LOW'} (${nodeName(z.id)})\nQueue rank #${rank}. Press 9 within 10m to undo.`);
  showToast(`${nodeName(z.id)} → ${reqStatus.toUpperCase()} (#${rank})`, key === '1' ? 'crit' : 'warn');
  saveState(); renderAll();
}

function confirmDeliveryWithOtp(backupOverride = false, specificDeliveryId = null) {
  const entered = document.getElementById('otpInput').value.trim();
  const phone = state.selectedPhone;
  const hhId = phoneToHousehold.get(phone);
  const hh = hhId ? householdById.get(hhId) : null;
  const targetZoneId = hh ? hh.zoneId : state.selectedZoneId;
  const screen = document.getElementById('ivrScreen');
  const setMsg = (txt) => { screen.textContent = txt; speakIvr(txt); };

  const activeAll = state.deliveries.filter(d => d.status === 'active');

  if (!backupOverride && state.usedOtpCodes.has(entered) && !activeAll.some(d => d.code === entered)) {
    state.stats.replaysBlocked += 1;
    addAudit('OTP Security', `Blocked replay of already-used OTP #${entered}.`);
    setMsg(`✗ Replay Blocked! OTP #${entered} was already used on an earlier drop.`);
    showToast('Replay attack blocked.', 'crit');
    saveState(); renderAll();
    return;
  }

  let del = null;
  if (specificDeliveryId) {
    del = activeAll.find(d => d.deliveryId === specificDeliveryId);
  } else if (backupOverride) {
    del = activeAll.find(d => d.zoneId === targetZoneId) || activeAll.find(d => d.zoneId === state.selectedZoneId);
  } else {
    del = activeAll.find(d => d.zoneId === targetZoneId && d.code === entered) || activeAll.find(d => d.code === entered);
  }

  if (!backupOverride && !del) {
    const zoneDel = activeAll.find(d => d.zoneId === targetZoneId && !d.locked);
    if (zoneDel) {
      zoneDel.attemptsLeft -= 1;
      if (zoneDel.attemptsLeft <= 0) {
        zoneDel.locked = true;
        state.misuseFlags.unshift({
          id: `LK-${++state.deliverySeq}`, kind: 'security', zoneId: zoneDel.zoneId, hhId: hhId || 'Unknown', phone,
          reason: `OTP locked after 3 failed attempts (${zoneDel.deliveryId})`, t: state.simMin, status: 'open'
        });
        addAudit('OTP Lockout', `Locked OTP for ${nodeName(zoneDel.zoneId)} (${zoneDel.deliveryId}).`);
        setMsg(`✗ OTP LOCKED (3 failed attempts). Flagged to Alerts; use Backup Verify if verified.`);
        showToast(`OTP locked for ${nodeName(zoneDel.zoneId)}!`, 'crit');
      } else {
        setMsg(`✗ Wrong OTP for ${nodeName(zoneDel.zoneId)}. ${zoneDel.attemptsLeft} attempt(s) left.`);
      }
      onPhoneChange(); saveState(); renderAll();
    } else {
      setMsg(`No unlocked active delivery matching OTP "${entered}".`);
    }
    return;
  }

  if (!del) { setMsg('No active delivery to verify.'); return; }
  if (!backupOverride && del.locked) { setMsg('✗ OTP locked. Use Backup Verify only after operator check.'); return; }
  if (!backupOverride && state.simMin > del.expiresAtMin) {
    del.status = 'expired';
    state.misuseFlags.unshift({
      id: `EX-${++state.deliverySeq}`, kind: 'security', zoneId: del.zoneId, hhId: hhId || 'N/A', phone,
      reason: `Expired OTP used (${state.simMin - del.expiresAtMin}m past ${OTP_TTL_MIN}m TTL)`, t: state.simMin, status: 'open'
    });
    addAudit('OTP Expired', `Rejected expired OTP #${del.code} (${del.deliveryId}).`);
    setMsg(`✗ OTP Expired (TTL ${OTP_TTL_MIN}m exceeded). Use Backup Verify.`);
    showToast(`OTP expired for ${nodeName(del.zoneId)}.`, 'warn');
    saveState(); renderAll();
    return;
  }

  const z = getZone(del.zoneId);
  const tanker = state.tankers.find(t => t.id === del.tankerId);
  const curL = z.capacityL * (z.reservePct / 100);
  const neededL = Math.max(0, z.capacityL - curL);
  const deliveredL = tanker ? Math.min(tanker.loadL, neededL) : neededL;
  const newPct = Math.min(100, +(((curL + deliveredL) / z.capacityL) * 100).toFixed(1));
  const isPartial = newPct < 95;

  z.reservePct = newPct;
  z.lastDeliveredL = Math.round(deliveredL);
  z.lastDeliveryMin = state.simMin;
  z.status = newPct >= 60 ? 'ok' : newPct >= 28 ? 'low' : 'critical';
  if (!isPartial) {
    z.reportTimeMin = null;
    state.zoneActiveHouseholds.get(z.id).clear();
  }
  z.pendingVerify = false;
  z.leakSuspect = false;
  del.status = 'verified';
  state.usedOtpCodes.add(del.code);

  if (tanker) {
    tanker.nodeId = z.id;
    tanker.loadL = Math.max(0, Math.round(tanker.loadL - deliveredL));
    tanker.targetZoneId = null;
    tanker.route = [];
    tanker.routeStep = 0;
    tanker.status = tanker.loadL < 2000 ? 'needs_refill' : 'idle';
    state.ghostAlerts.forEach(a => {
      if (a.tankerId === tanker.id && a.zoneId === z.id && a.status === 'open') a.status = 'resolved';
    });
  }

  document.getElementById('otpInput').value = '';
  const tag = backupOverride ? 'Backup Verifier' : `OTP #${del.code}`;
  addAudit(backupOverride ? 'Backup Verify' : 'OTP Verified', `${tankerName(tanker || { id: del.tankerId, duneName: del.tankerId })} dropped ${Math.round(deliveredL)} L at ${nodeName(z.id)} (${newPct}%${isPartial ? ', PARTIAL' : ''}) via ${tag}.`);
  setMsg(`✓ ${isPartial ? 'PARTIAL' : 'FULL'} Drop (${Math.round(deliveredL)} L) verified!\n${nodeName(z.id)} now ${newPct}% (${z.status.toUpperCase()}).`);
  showToast(`${nodeName(z.id)} filled to ${newPct}% (${Math.round(deliveredL)} L).`, isPartial ? 'warn' : 'ok');
  onPhoneChange(); saveState(); renderAll();
}

// =========================================================================
// 7. MULTI-TANKER SPLIT DISPATCH, REFILL, STEPPING & ROADS
// =========================================================================
function dispatchTankerTo(zoneId) {
  const z = getZone(zoneId);
  if (!z) return false;
  const idle = state.tankers.filter(t => t.status === 'idle' && t.loadL >= 2000);
  if (!idle.length) {
    showToast('No loaded idle tankers available — refill empty tankers at a depot.', 'warn');
    return false;
  }

  let bestTanker = null, bestRoute = null;
  for (const t of idle) {
    const res = dijkstra(ADJ, t.nodeId, zoneId, state.roadStates, t.capacityL, false);
    if (res.reachable && (!bestRoute || res.etaMin < bestRoute.etaMin)) {
      bestTanker = t; bestRoute = res;
    }
  }
  if (!bestTanker) {
    showToast(`No passable route for available tankers to ${nodeName(zoneId)}.`, 'crit');
    return false;
  }

  const code = randomOtp();
  const deliveryId = `DL-${++state.deliverySeq}`;
  bestTanker.status = 'enroute';
  bestTanker.targetZoneId = zoneId;
  bestTanker.route = bestRoute.path;
  bestTanker.routeStep = 0;
  bestTanker.distanceKm = bestRoute.distanceKm;
  bestTanker.etaMin = bestRoute.etaMin;
  bestTanker.refilling = false;

  state.deliveries.push({
    deliveryId, tankerId: bestTanker.id, zoneId, code,
    expiresAtMin: state.simMin + OTP_TTL_MIN, attemptsLeft: 3, locked: false, status: 'active'
  });

  state.selectedZoneId = zoneId;
  state.lastDijkstraDebug = {
    tanker: `${tankerName(bestTanker)} (${Math.round(bestTanker.loadL / 1000)}k L)`,
    from: nodeName(bestTanker.nodeId), to: nodeName(zoneId),
    path: bestRoute.path.map(nodeName), distanceKm: bestRoute.distanceKm, etaMin: bestRoute.etaMin
  };

  const countNow = activeDeliveriesForZone(zoneId).length;
  addAudit('Dispatch', `${tankerName(bestTanker)} (${bestTanker.loadL} L) → ${nodeName(zoneId)} (${bestRoute.distanceKm} km, ${bestRoute.etaMin}m ETA, ${deliveryId}, OTP #${code})${countNow > 1 ? ' [SPLIT]' : ''}.`);
  showToast(`${tankerName(bestTanker)} dispatched → ${nodeName(zoneId)} (OTP ${code}${countNow > 1 ? ' · split drop' : ''})`, 'info');
  onPhoneChange(); saveState(); renderAll();
  return true;
}

function dispatchTopUrgent() {
  const next = buildPriorityHeap().toSortedArray().find(it => {
    const z = getZone(it.zoneId);
    const remainingNeed = (z.capacityL * (1 - z.reservePct / 100)) - committedLitersForZone(z.id);
    return remainingNeed > 1500;
  });
  if (!next) { showToast('All urgent areas already have enough water committed.', 'ok'); return; }
  dispatchTankerTo(next.zoneId);
}

function sendTankerToRefill(tankerId) {
  const t = state.tankers.find(x => x.id === tankerId);
  if (!t) return;
  const r1 = dijkstra(ADJ, t.nodeId, 'D1', state.roadStates, t.capacityL, false);
  const r2 = dijkstra(ADJ, t.nodeId, 'D2', state.roadStates, t.capacityL, false);
  const best = (!r1.reachable && !r2.reachable) ? null : (r1.etaMin <= r2.etaMin ? { depot: 'D1', ...r1 } : { depot: 'D2', ...r2 });
  if (!best) { showToast('Depots unreachable — clear a road block.', 'crit'); return; }
  t.status = 'enroute'; t.refilling = true; t.targetZoneId = best.depot;
  t.route = best.path; t.routeStep = 0; t.distanceKm = best.distanceKm; t.etaMin = best.etaMin;
  addAudit('Refill', `${tankerName(t)} routing to ${nodeName(best.depot)} (${best.distanceKm} km).`);
  saveState(); renderAll();
}

function stepTankers(quiet = false) {
  let moved = 0;
  state.tankers.forEach(t => {
    if (t.status !== 'enroute' || t.route.length < 2) return;
    moved++;
    if (t.routeStep < t.route.length - 1) {
      t.routeStep += 1;
      t.nodeId = t.route[t.routeStep];
      t.etaMin = Math.max(0, t.etaMin - Math.round(t.etaMin / Math.max(1, t.route.length - t.routeStep)));
    }
    if (t.routeStep >= t.route.length - 1) {
      if (t.refilling) {
        t.loadL = t.capacityL; t.status = 'idle'; t.refilling = false;
        t.targetZoneId = null; t.route = []; t.etaMin = 0;
        addAudit('Refill Complete', `${tankerName(t)} refilled to ${t.capacityL} L at ${nodeName(t.nodeId)}.`);
        showToast(`${tankerName(t)} refilled (${t.capacityL} L)!`, 'ok');
      } else {
        t.status = 'arrived'; t.etaMin = 0;
        showToast(`${tankerName(t)} arrived at ${nodeName(t.targetZoneId)} — verify OTP!`, 'info');
      }
    }
  });
  if (!moved && !quiet) showToast('No tankers currently en route.', 'info');
  saveState(); renderAll();
}

function driverClaimsDelivered(tankerId) {
  const t = state.tankers.find(x => x.id === tankerId);
  if (!t || !t.targetZoneId || t.refilling) return;
  const del = state.deliveries.find(d => d.tankerId === tankerId && d.status === 'active');
  t.status = 'ghost';
  t.nodeId = t.targetZoneId;
  state.ghostAlerts.unshift({
    id: `GA-${++state.deliverySeq}`, tankerId: t.id, zoneId: t.targetZoneId,
    expectedOtp: del ? del.code : 'N/A', t: state.simMin, status: 'open'
  });
  addAudit('Ghost Alert', `${tankerName(t)} claimed delivery at ${nodeName(t.targetZoneId)} WITHOUT OTP.`);
  showToast(`🚨 Ghost Tanker Alert: ${tankerName(t)} unconfirmed!`, 'crit');
  setSideTab('alerts'); saveState(); renderAll();
}

function resolveGhostAlert(alertId) {
  const a = state.ghostAlerts.find(x => x.id === alertId);
  if (!a) return;
  a.status = 'resolved';
  const t = state.tankers.find(x => x.id === a.tankerId);
  state.deliveries.forEach(d => { if (d.tankerId === a.tankerId && d.zoneId === a.zoneId && d.status === 'active') d.status = 'ghost'; });
  if (t) { t.status = t.loadL < 2000 ? 'needs_refill' : 'idle'; t.targetZoneId = null; t.route = []; }
  addAudit('Operator', `Resolved ghost alert ${a.id} (${nodeName(a.zoneId)}).`);
  saveState(); renderAll();
}

function handleMisuseFlag(flagId, decision) {
  const f = state.misuseFlags.find(x => x.id === flagId);
  if (!f) return;
  f.status = decision;
  const z = getZone(f.zoneId);
  if (decision === 'approved' && z) {
    z.status = 'critical'; z.reservePct = Math.min(z.reservePct, 10); z.reportTimeMin = state.simMin; z.pendingVerify = false;
    addAudit('Operator', `Approved flag ${f.id} — ${nodeName(z.id)} escalated to Critical.`);
  } else if (z) {
    z.pendingVerify = false; z.leakSuspect = false;
    addAudit('Operator', `Dismissed flag ${f.id} at ${nodeName(z.id)}.`);
  }
  saveState(); renderAll();
}

function handleProvisional(provId, approve) {
  const p = state.provisionalReports.find(x => x.id === provId);
  if (!p) return;
  p.status = approve ? 'approved' : 'dismissed';
  if (approve) {
    const z = getZone(p.zoneId);
    z.status = p.key === '1' ? 'critical' : 'low';
    z.reservePct = p.key === '1' ? Math.min(z.reservePct, 10) : Math.min(z.reservePct, 32);
    z.reportTimeMin = z.reportTimeMin ?? state.simMin;
    addAudit('Operator', `Verified provisional ${p.id} (${p.phone}) → ${nodeName(p.zoneId)}.`);
  } else {
    addAudit('Operator', `Rejected provisional ${p.id}.`);
  }
  saveState(); renderAll();
}

function cycleRoadState(a, b) {
  const k = edgeKey(a, b);
  const cur = state.roadStates.get(k) || 'open';
  const nxt = cur === 'open' ? 'slow' : cur === 'slow' ? 'blocked' : 'open';
  if (nxt === 'open') state.roadStates.delete(k);
  else state.roadStates.set(k, nxt);
  addAudit('Road Update', `${nodeName(a)}–${nodeName(b)} set to ${nxt.toUpperCase()}.`);
  state.tankers.forEach(t => {
    if (t.status === 'enroute' && t.targetZoneId) {
      const res = dijkstra(ADJ, t.nodeId, t.targetZoneId, state.roadStates, t.capacityL, false);
      if (res.reachable) { t.route = res.path; t.routeStep = 0; t.distanceKm = res.distanceKm; t.etaMin = res.etaMin; }
      else showToast(`⚠ ${tankerName(t)} route cut off! Clear a block.`, 'crit');
    }
  });
  saveState(); renderAll();
}

function manualOverrideStatus(zoneId, newStatus) {
  const z = getZone(zoneId);
  const old = z.status;
  z.status = newStatus;
  if (newStatus === 'ok') { z.reservePct = 85; z.reportTimeMin = null; z.lastDeliveryMin = state.simMin; state.zoneActiveHouseholds.get(z.id).clear(); }
  if (newStatus === 'low') { z.reservePct = Math.min(z.reservePct, 32); z.reportTimeMin = z.reportTimeMin ?? state.simMin; }
  if (newStatus === 'critical') { z.reservePct = Math.min(z.reservePct, 10); z.reportTimeMin = z.reportTimeMin ?? state.simMin; }
  addAudit('Manual Override', `${nodeName(z.id)} ${old.toUpperCase()} → ${newStatus.toUpperCase()}.`);
  saveState(); renderAll();
}

function simulateClock(mins, quiet = false) {
  state.simMin += mins;
  state.zones.forEach(z => {
    const mult = getDemandMultiplier(z, state.simMin, state.heatwave).mult;
    const dropPct = (z.burnLph * mult * (mins / 60)) / z.capacityL * 100;
    z.reservePct = Math.max(0, +(z.reservePct - dropPct).toFixed(1));
    if (z.reservePct <= 14 && z.status !== 'critical') { z.status = 'critical'; z.reportTimeMin = z.reportTimeMin ?? state.simMin; }
    else if (z.reservePct <= 35 && z.status === 'ok') { z.status = 'low'; z.reportTimeMin = z.reportTimeMin ?? state.simMin; }
  });
  stepTankers(quiet);
  onPhoneChange();
  saveState(); renderAll();
}

// SHA-256 tamper & verify
function verifyAndReportChain() {
  const res = verifyAuditChain(state.auditLog);
  const pill = document.getElementById('chainStatusPill');
  if (res.valid) {
    pill.textContent = `Valid (${res.count})`;
    pill.className = 'pill pill-ok mono';
    showToast(`✓ SHA-256 chain intact across ${res.count} entries.`, 'ok');
  } else {
    pill.textContent = `BROKEN #${res.brokenIdx}`;
    pill.className = 'pill pill-crit mono';
    showToast(`✗ Tamper detected at entry #${res.brokenIdx}: ${res.reason}!`, 'crit');
  }
  renderKPIs();
  renderAlerts();
}
function simulateAuditTamper() {
  if (state.auditLog.length < 2) return;
  if (!state.auditBackupSnapshot) state.auditBackupSnapshot = JSON.parse(JSON.stringify(state.auditLog));
  state.auditLog[1].text = '[TAMPERED] Operator silently erased critical shortage record.';
  document.getElementById('restoreChainBtn').classList.remove('hidden');
  verifyAndReportChain();
}
function restoreAuditChain() {
  if (state.auditBackupSnapshot) { state.auditLog = state.auditBackupSnapshot; state.auditBackupSnapshot = null; }
  document.getElementById('restoreChainBtn').classList.add('hidden');
  verifyAndReportChain();
}

// Judge demo shortcuts
function demoDuplicateCall() { setSideTab('keypad'); document.getElementById('phoneSelect').value = '+91 98101-1102'; onPhoneChange(); pressKeypad('1'); }
function demoMisuseCheck() { setSideTab('keypad'); document.getElementById('phoneSelect').value = '+91 98801-8801'; onPhoneChange(); pressKeypad('1'); }
function demoLeakSpike() {
  const z = getZone('Z8');
  z.status = 'ok'; z.lastDeliveryMin = state.simMin - 25; z.lastDeliveredL = 10000;
  setSideTab('keypad'); document.getElementById('phoneSelect').value = '+91 98801-8801'; onPhoneChange(); pressKeypad('1');
}
function demoSplitHospital() {
  const ok1 = dispatchTankerTo('Z2');
  const ok2 = dispatchTankerTo('Z2');
  if (ok1 || ok2) showToast('Hospital Z2 split-dispatched with multiple tankers!', 'ok');
}
function demoOtpLockout() {
  if (!activeDeliveriesForZone('Z1').length) dispatchTankerTo('Z1');
  setSideTab('keypad'); document.getElementById('phoneSelect').value = '+91 98101-1101'; onPhoneChange();
  document.getElementById('otpInput').value = '0000';
  confirmDeliveryWithOtp(); confirmDeliveryWithOtp(); confirmDeliveryWithOtp();
}
function demoGhostTanker() {
  if (!activeDeliveriesForZone('Z5').length) { getZone('Z5').status = 'critical'; dispatchTankerTo('Z5'); }
  const del = activeDeliveriesForZone('Z5')[0];
  if (del) driverClaimsDelivered(del.tankerId);
}
function demoUnregistered() { setSideTab('keypad'); document.getElementById('phoneSelect').value = UNREGISTERED_PHONE; onPhoneChange(); pressKeypad('1'); }

// =========================================================================
// 8. DETERMINISTIC BENCHMARK (Naive FCFS vs. TankerSaathi)
// =========================================================================
const BENCH_SCENARIOS = {
  heatwave: {
    title: 'Heatwave Surge + School Peak (6 Events)',
    roadMap: [],
    events: [
      { t: 0, z: 'Z6', type: 'low' }, { t: 5, z: 'Z4', type: 'critical' },
      { t: 10, z: 'Z2', type: 'critical' }, { t: 12, z: 'Z3', type: 'critical' },
      { t: 18, z: 'Z1', type: 'critical' }, { t: 22, z: 'Z5', type: 'low' }
    ]
  },
  hospital_block: {
    title: 'Hospital Emergency + Road Slowdown & Narrow Lane',
    roadMap: [['J1', 'Z8', 'blocked'], ['Z2', 'Z8', 'slow'], ['D1', 'Z1', 'slow']],
    events: [
      { t: 0, z: 'Z4', type: 'low' }, { t: 2, z: 'Z5', type: 'critical' },
      { t: 4, z: 'Z2', type: 'critical' }, { t: 6, z: 'Z7', type: 'critical' },
      { t: 8, z: 'Z8', type: 'critical' }
    ]
  },
  spam_ghost: {
    title: 'Duplicate Spam + Post-Drop False Call + Ghost Tanker',
    roadMap: [['J1', 'Z8', 'blocked']],
    events: [
      { t: 0, z: 'Z1', type: 'critical', ghost: true },
      { t: 3, z: 'Z1', type: 'critical', dup: true },
      { t: 5, z: 'Z8', type: 'critical', fraud: true },
      { t: 7, z: 'Z2', type: 'critical' },
      { t: 10, z: 'Z5', type: 'low' }
    ]
  }
};

function runBenchmarkEngine(key) {
  const sc = BENCH_SCENARIOS[key];
  const roadStates = new Map();
  sc.roadMap.forEach(([a, b, s]) => roadStates.set(edgeKey(a, b), s));
  const zInfo = Object.fromEntries(createInitialState().zones.map(z => [z.id, z]));

  const sim = (smart) => {
    const fleet = [
      { id: 'T-01', nodeId: 'D1', cap: 10000, freeAt: 0 },
      { id: 'T-02', nodeId: 'D2', cap: 12000, freeAt: 0 },
      { id: 'T-03', nodeId: 'J1', cap: 8000,  freeAt: 0 }
    ];
    const queue = [];
    let wastedDispatches = 0, ghostCaught = 0, ghostUncaught = 0, totalEta = 0, totalKm = 0, dryOuts = 0;
    const priorityWaits = [];

    sc.events.forEach(ev => {
      if (smart && (ev.dup || ev.fraud)) return;
      if (!smart && (ev.dup || ev.fraud)) wastedDispatches++;
      queue.push({ ...ev, isPrio: zInfo[ev.z].hospital || zInfo[ev.z].school });
    });

    if (smart) {
      queue.sort((a, b) => {
        const za = zInfo[a.z], zb = zInfo[b.z];
        const sa = (a.type === 'critical' ? 50 : 28) + (za.hospital ? 24 : 0) + (za.school ? 12 : 0) + Math.min(18, Math.round(za.households / 14)) - a.t * 0.45;
        const sb = (b.type === 'critical' ? 50 : 28) + (zb.hospital ? 24 : 0) + (zb.school ? 12 : 0) + Math.min(18, Math.round(zb.households / 14)) - b.t * 0.45;
        return sb - sa;
      });
    }

    queue.forEach(ev => {
      let chosen = fleet[0], bestRoute = null, bestScore = Infinity;
      fleet.forEach(t => {
        const r = dijkstra(ADJ, t.nodeId, ev.z, roadStates, t.cap, !smart);
        if (!r.reachable) return;
        const realR = smart ? r : dijkstra(ADJ, t.nodeId, ev.z, roadStates, t.cap, false);
        const score = smart ? (t.freeAt + r.etaMin) : t.freeAt;
        if (score < bestScore) { bestScore = score; chosen = t; bestRoute = realR.reachable ? realR : r; }
      });
      if (!bestRoute) { dryOuts++; return; }
      const depart = Math.max(ev.t, chosen.freeAt);
      const wait = (depart - ev.t) + bestRoute.etaMin;
      if (ev.isPrio) priorityWaits.push(wait);
      if (ev.type === 'critical' && wait > 38) dryOuts++;
      if (ev.ghost) { if (smart) ghostCaught++; else ghostUncaught++; }
      totalEta += bestRoute.etaMin;
      totalKm += bestRoute.distanceKm;
      chosen.freeAt = depart + bestRoute.etaMin + 12;
      chosen.nodeId = ev.z;
    });

    return {
      avgHospWait: priorityWaits.length ? Math.round(priorityWaits.reduce((a, b) => a + b, 0) / priorityWaits.length) : 0,
      totalEta, totalKm, wastedDispatches, ghostCaught, ghostUncaught, dryOuts
    };
  };

  return { scenario: sc, naive: sim(false), smart: sim(true) };
}

function selectBenchmark(key) {
  state.benchScenario = key;
  ['heatwave', 'hospital_block', 'spam_ghost'].forEach(k => {
    document.getElementById(`benchBtn-${k}`).className = k === key ? 'btn-sm btn-accent' : 'btn-sm';
  });
  const { scenario, naive, smart } = runBenchmarkEngine(key);
  const waitDiff = naive.avgHospWait > 0 ? Math.round(((naive.avgHospWait - smart.avgHospWait) / naive.avgHospWait) * 100) : 0;
  const etaDiff = naive.totalEta > 0 ? Math.round(((naive.totalEta - smart.totalEta) / naive.totalEta) * 100) : 0;

  document.getElementById('benchContent').innerHTML = `
    <p class="strong">${scenario.title}</p>
    <div class="table-wrap">
      <table class="bench-table">
        <thead>
          <tr><th>Metric</th><th>Naive FCFS</th><th>TankerSaathi</th><th>Improvement</th></tr>
        </thead>
        <tbody class="tabular">
          <tr>
            <td>Hospital / School Avg Wait</td>
            <td>${naive.avgHospWait} min</td>
            <td class="strong">${smart.avgHospWait} min</td>
            <td class="${waitDiff > 0 ? 'txt-ok strong' : 'muted'}">${waitDiff > 0 ? `${waitDiff}% faster` : '—'}</td>
          </tr>
          <tr>
            <td>Total Route Time / Distance</td>
            <td>${naive.totalEta} min (${naive.totalKm} km)</td>
            <td class="strong">${smart.totalEta} min (${smart.totalKm} km)</td>
            <td class="${etaDiff > 0 ? 'txt-ok strong' : 'muted'}">${etaDiff > 0 ? `${etaDiff}% shorter` : '—'}</td>
          </tr>
          <tr>
            <td>Wasted Dispatches (Dup / False)</td>
            <td>${naive.wastedDispatches}</td>
            <td class="strong">0</td>
            <td class="txt-ok strong">${naive.wastedDispatches > 0 ? `100% blocked (${naive.wastedDispatches})` : 'Clean input'}</td>
          </tr>
          <tr>
            <td>Ghost Deliveries Caught</td>
            <td>0 (${naive.ghostUncaught} missed)</td>
            <td class="strong">${smart.ghostCaught} caught</td>
            <td class="txt-ok strong">${smart.ghostCaught > 0 ? 'OTP enforced' : 'None in script'}</td>
          </tr>
          <tr>
            <td>Critical SLA Breaches (&gt;38m)</td>
            <td>${naive.dryOuts}</td>
            <td class="strong">${smart.dryOuts}</td>
            <td class="txt-ok strong">${naive.dryOuts - smart.dryOuts > 0 ? `${naive.dryOuts - smart.dryOuts} prevented` : 'Even'}</td>
          </tr>
        </tbody>
      </table>
    </div>
  `;
}

// =========================================================================
// 9. RENDERING: DISPATCH MAP, INSPECTOR, QUEUE, ALERTS & PIPE TRACE
// =========================================================================
function renderAll() {
  const dm = getDemandMultiplier(null, state.simMin, state.heatwave);
  document.getElementById('simClockLabel').textContent = `Sim ${fmtClock(state.simMin)} · ${dm.mult}× (${dm.reason})`;
  renderKPIs();
  renderMap();
  renderInspector();
  renderForecast();
  renderQueue();
  renderAlerts();
}

function renderKPIs() {
  const crit = state.zones.filter(z => z.status === 'critical').length;
  const low = state.zones.filter(z => z.status === 'low').length;
  const busy = state.tankers.filter(t => ['enroute', 'arrived', 'ghost'].includes(t.status)).length;
  const totalLoadK = Math.round(state.tankers.reduce((s, t) => s + t.loadL, 0) / 1000);
  const alerts = state.ghostAlerts.filter(a => a.status === 'open').length +
                 state.misuseFlags.filter(f => f.status === 'open').length +
                 state.provisionalReports.filter(p => p.status === 'open').length;
  const soonest = [...state.zones].sort((a, b) => hoursToEmpty(a) - hoursToEmpty(b))[0];
  const chain = verifyAuditChain(state.auditLog);

  document.getElementById('kpiCritical').textContent = crit;
  document.getElementById('kpiLowSub').textContent = `${low} low`;
  document.getElementById('kpiFleet').textContent = `${busy} / ${state.tankers.length}`;
  document.getElementById('kpiLoadSub').textContent = `${totalLoadK}k L left`;
  document.getElementById('kpiAlerts').textContent = alerts;
  const cp = document.getElementById('kpiChainSub');
  cp.textContent = chain.valid ? 'Hash OK' : `BROKEN #${chain.brokenIdx}`;
  cp.className = `pill tabular ${chain.valid ? 'pill-ok' : 'pill-crit'}`;
  document.getElementById('kpiNextOut').textContent = fmtHours(hoursToEmpty(soonest));
  document.getElementById('kpiNextName').textContent = nodeName(soonest.id);
  const badge = document.getElementById('alertsTabBadge');
  badge.textContent = alerts;
  badge.classList.toggle('hidden', alerts === 0);
}

function renderMap() {
  document.getElementById('mapContours').innerHTML = `
    <path d="M-20,60 C160,10 260,130 420,40 C580,-10 680,110 790,55" />
    <path d="M-20,170 C140,120 280,235 460,155 C600,105 690,210 790,175" />
    <path d="M-20,295 C160,245 310,360 510,275 C640,220 710,330 790,305" />
  `;

  const edgesG = document.getElementById('mapEdges');
  const labelsG = document.getElementById('mapEdgeLabels');
  edgesG.innerHTML = ''; labelsG.innerHTML = '';

  ROAD_EDGES.forEach(e => {
    const na = NODES[e.a], nb = NODES[e.b];
    const st = state.roadStates.get(edgeKey(e.a, e.b)) || 'open';
    const line = document.createElementNS('http://www.w3.org/2000/svg', 'line');
    line.setAttribute('x1', na.x); line.setAttribute('y1', na.y);
    line.setAttribute('x2', nb.x); line.setAttribute('y2', nb.y);
    line.setAttribute('stroke', st === 'blocked' ? 'var(--map-road-blocked)' : st === 'slow' ? 'var(--map-road-slow)' : 'var(--map-road)');
    line.setAttribute('stroke-width', st === 'open' ? (e.maxL ? '2.5' : '3') : '4');
    if (st === 'blocked') line.setAttribute('stroke-dasharray', '6 5');
    else if (st === 'slow') line.setAttribute('stroke-dasharray', '3 3');
    line.setAttribute('class', 'map-edge');
    line.addEventListener('click', () => cycleRoadState(e.a, e.b));
    edgesG.appendChild(line);

    const labelText = st === 'blocked' ? '✕' : st === 'slow' ? `${e.w}·2×` : e.maxL ? `${e.w}≤10k` : `${e.w}`;
    const upper = na.y <= nb.y ? na : nb;
    const lower = na.y <= nb.y ? nb : na;
    const tFrac = Math.abs(na.y - nb.y) > 40 ? 0.68 : 0.5;
    const lx = upper.x + (lower.x - upper.x) * tFrac;
    const ly = upper.y + (lower.y - upper.y) * tFrac;
    const pillW = Math.max(20, labelText.length * 7.5 + 8);
    const pillG = document.createElementNS('http://www.w3.org/2000/svg', 'g');
    pillG.style.pointerEvents = 'none';
    pillG.innerHTML = `<rect x="${lx - pillW / 2}" y="${ly - 9}" width="${pillW}" height="17" rx="4" fill="var(--map-surface)" stroke="var(--border)" stroke-width="0.8"/><text x="${lx}" y="${ly + 3.5}" text-anchor="middle" font-size="12" font-weight="${st === 'open' ? '500' : '700'}" fill="${st === 'blocked' ? '#ef4444' : st === 'slow' ? '#d97706' : 'var(--muted)'}">${labelText}</text>`;
    labelsG.appendChild(pillG);
  });

  const routesG = document.getElementById('mapRoutes');
  routesG.innerHTML = '';
  state.tankers.forEach(t => {
    if ((t.status === 'enroute' || t.status === 'ghost') && t.route.length > 1) {
      for (let i = t.routeStep; i < t.route.length - 1; i++) {
        const p1 = NODES[t.route[i]], p2 = NODES[t.route[i + 1]];
        const rl = document.createElementNS('http://www.w3.org/2000/svg', 'line');
        rl.setAttribute('x1', p1.x); rl.setAttribute('y1', p1.y);
        rl.setAttribute('x2', p2.x); rl.setAttribute('y2', p2.y);
        rl.setAttribute('stroke', t.status === 'ghost' ? '#ef4444' : t.refilling ? '#0891b2' : 'var(--route-active)');
        rl.setAttribute('stroke-width', '5');
        rl.setAttribute('stroke-linecap', 'round');
        rl.setAttribute('class', 'route-dash');
        rl.style.pointerEvents = 'none';
        routesG.appendChild(rl);
      }
    }
  });

  const depotsG = document.getElementById('mapDepots');
  depotsG.innerHTML = '';
  Object.values(NODES).filter(n => n.type !== 'zone').forEach(n => {
    const g = document.createElementNS('http://www.w3.org/2000/svg', 'g');
    g.innerHTML = n.type === 'depot'
      ? `<rect x="${n.x - 14}" y="${n.y - 14}" width="28" height="28" rx="6" fill="var(--water)" stroke="var(--node-stroke)" stroke-width="2.5"/>
         <text x="${n.x}" y="${n.y + 4}" text-anchor="middle" font-size="12" font-weight="700" fill="#fff">D</text>
         <text x="${n.x}" y="${n.y + 30}" text-anchor="middle" font-size="12" font-weight="600" fill="var(--text)">${nodeName(n.id)}</text>`
      : `<circle cx="${n.x}" cy="${n.y}" r="6" fill="var(--surface)" stroke="var(--muted)" stroke-width="2"/>`;
    depotsG.appendChild(g);
  });

  const zonesG = document.getElementById('mapZones');
  zonesG.innerHTML = '';
  const ranks = new Map();
  buildPriorityHeap().toSortedArray().forEach((it, i) => ranks.set(it.zoneId, i + 1));

  state.zones.forEach(z => {
    const n = NODES[z.id];
    const fill = z.status === 'critical' ? '#dc2626' : z.status === 'low' ? '#d97706' : '#16a34a';
    const rank = ranks.get(z.id);
    const p = calcPriorityScore(z);
    const label = nodeName(z.id);
    const g = document.createElementNS('http://www.w3.org/2000/svg', 'g');
    g.setAttribute('class', 'zone-group');
    g.addEventListener('click', () => { state.selectedZoneId = z.id; renderMap(); renderInspector(); });
    g.innerHTML = `
      ${(z.status === 'critical' || z.pendingVerify || p.slaEscalated) ? `<circle class="pulse-ring" cx="${n.x}" cy="${n.y}" r="21" fill="none" stroke="${z.pendingVerify ? '#f59e0b' : '#dc2626'}" stroke-width="2.5"/>` : ''}
      ${state.selectedZoneId === z.id ? `<circle cx="${n.x}" cy="${n.y}" r="24" fill="none" stroke="var(--text)" stroke-width="2" stroke-dasharray="4 3"/>` : ''}
      <circle cx="${n.x}" cy="${n.y}" r="18" fill="${fill}" stroke="var(--node-stroke)" stroke-width="2.5"/>
      <text x="${n.x}" y="${n.y + 4}" text-anchor="middle" font-size="12" font-weight="700" fill="#fff">${rank ? '#' + rank : 'OK'}</text>
      ${(z.hospital || z.school) ? `<circle cx="${n.x + 15}" cy="${n.y - 14}" r="9" fill="var(--surface)" stroke="var(--text)" stroke-width="1.5"/><text x="${n.x + 15}" y="${n.y - 10}" text-anchor="middle" font-size="12" font-weight="700" fill="var(--text)">${z.hospital ? 'H' : 'S'}</text>` : ''}
      <text x="${n.x}" y="${n.y + 34}" text-anchor="middle" font-size="12" font-weight="600" fill="var(--text)">${label}</text>
      <text x="${n.x}" y="${n.y + 49}" text-anchor="middle" font-size="12" fill="var(--muted)">${Math.round(z.reservePct)}% · ${fmtHours(hoursToEmpty(z))}${p.slaEscalated ? ' · SLA' : ''}</text>
    `;
    zonesG.appendChild(g);
  });

  // Group tankers by current node so stacked badges never overlap
  const byNode = new Map();
  state.tankers.forEach(t => {
    if (!byNode.has(t.nodeId)) byNode.set(t.nodeId, []);
    byNode.get(t.nodeId).push(t);
  });
  const tankersG = document.getElementById('mapTankers');
  tankersG.innerHTML = '';
  byNode.forEach((list, nid) => {
    const base = NODES[nid];
    list.forEach((t, idx) => {
      const offsetX = (idx - (list.length - 1) / 2) * 78;
      const tx = Math.max(40, Math.min(760, base.x + offsetX));
      const ty = Math.max(18, base.y - 31);
      const bg = t.status === 'ghost' ? '#b91c1c' : t.status === 'needs_refill' ? '#7c2d12' : t.status === 'enroute' ? '#0284c7' : t.status === 'arrived' ? '#0f766e' : '#334155';
      const g = document.createElementNS('http://www.w3.org/2000/svg', 'g');
      g.innerHTML = `
        <rect x="${tx - 36}" y="${ty - 10}" width="72" height="20" rx="5" fill="${bg}" stroke="#fff" stroke-width="1.5"/>
        <text x="${tx}" y="${ty + 4}" text-anchor="middle" font-size="12" font-weight="700" fill="#fff">${tankerName(t)}·${Math.round(t.loadL / 1000)}k</text>
      `;
      tankersG.appendChild(g);
    });
  });
}

function renderInspector() {
  const z = getZone(state.selectedZoneId);
  if (!z) return;
  const p = calcPriorityScore(z);
  const dels = activeDeliveriesForZone(z.id);
  const pillCls = z.status === 'critical' ? 'pill-crit' : z.status === 'low' ? 'pill-low' : 'pill-ok';
  const curL = Math.round(z.capacityL * z.reservePct / 100);
  const committed = committedLitersForZone(z.id);

  const delChips = dels.map(d => {
    const t = state.tankers.find(x => x.id === d.tankerId);
    const ttl = Math.max(0, d.expiresAtMin - state.simMin);
    return `
      <span class="pill pill-water mono tabular">${t ? tankerName(t) : d.tankerId} · OTP ${d.code} (${ttl}m)</span>
      <button type="button" class="btn-sm" onclick="confirmDeliveryWithOtp(true, '${d.deliveryId}')">Backup Verify</button>
      <button type="button" class="btn-sm btn-danger-outline" onclick="driverClaimsDelivered('${d.tankerId}')">No-OTP</button>
    `;
  }).join('');

  document.getElementById('zoneInspector').innerHTML = `
    <div class="inspector-wrap">
      <div class="inspector-meta">
        <div class="inspector-title-row">
          <h3 class="panel-title">${nodeName(z.id)}</h3>
          <span class="pill ${pillCls}">${z.status.toUpperCase()}</span>
          ${z.hospital ? '<span class="pill pill-outline">Hospital</span>' : ''}
          ${z.school ? '<span class="pill pill-outline">School</span>' : ''}
          ${p.slaEscalated ? '<span class="pill pill-crit">SLA Escalated</span>' : ''}
          ${z.leakSuspect ? '<span class="pill pill-low">Leak Suspect</span>' : ''}
        </div>
        <p class="panel-sub tabular">${z.households} HH · Reserve ${Math.round(z.reservePct)}% (${curL} / ${z.capacityL} L)${committed ? ` · +${committed} L en route` : ''} · Empty in ${fmtHours(hoursToEmpty(z))}</p>
        <p class="panel-sub tabular">Priority Score: <strong class="strong">${p.total}</strong> (${p.breakdown})</p>
      </div>
      <div class="inspector-actions">
        <button type="button" class="btn-sm btn-accent" onclick="dispatchTankerTo('${z.id}')">${dels.length ? '+ Split Dispatch' : 'Dispatch Tanker'}</button>
        ${delChips}
        ${z.leakSuspect ? `<button type="button" class="btn-sm" onclick="openLeakTraceForZone('${z.id}')">Trace Leak</button>` : ''}
        <button type="button" class="btn-sm" onclick="manualOverrideStatus('${z.id}', '${z.status === 'critical' ? 'ok' : 'critical'}')">Override</button>
      </div>
    </div>
  `;
}

function renderForecast() {
  const sorted = [...state.zones].sort((a, b) => hoursToEmpty(a) - hoursToEmpty(b)).slice(0, 6);
  document.getElementById('forecastChart').innerHTML = sorted.map(z => {
    const hrs = hoursToEmpty(z);
    const pct = Math.max(4, Math.min(100, (hrs / 14) * 100));
    const col = hrs < 2 ? '#dc2626' : hrs < 5 ? '#d97706' : '#16a34a';
    const mult = getDemandMultiplier(z, state.simMin, state.heatwave).mult;
    return `
      <div class="forecast-row">
        <button type="button" class="forecast-name" onclick="state.selectedZoneId='${z.id}';renderMap();renderInspector();">${nodeName(z.id)}</button>
        <div class="bar-track"><div class="bar-fill" style="width:${pct}%; background:${col};"></div></div>
        <span class="forecast-val mono tabular">${fmtHours(hrs)} · ${mult}×</span>
      </div>
    `;
  }).join('');
}

function renderQueue() {
  const sorted = buildPriorityHeap().toSortedArray();
  document.getElementById('priorityList').innerHTML = sorted.length
    ? sorted.map((it, idx) => {
        const z = getZone(it.zoneId);
        const cls = z.status === 'critical' ? 'pill-crit' : z.status === 'low' ? 'pill-low' : 'pill-ok';
        const dels = activeDeliveriesForZone(z.id);
        return `
          <div class="item-card">
            <div class="item-row">
              <div class="item-left">
                <span class="mono muted">#${idx + 1}</span>
                <span class="strong truncate">${nodeName(z.id)}</span>
                ${it.details.slaEscalated ? '<span class="pill pill-crit">SLA</span>' : ''}
                ${z.hospital ? '<span class="pill pill-outline">H</span>' : ''}
                ${z.school ? '<span class="pill pill-outline">S</span>' : ''}
              </div>
              <span class="pill mono tabular ${cls}">${it.score}</span>
            </div>
            <div class="item-row muted tabular">
              <span>Out in ${fmtHours(hoursToEmpty(z))} · Wait ${it.details.waitMin}m${dels.length ? ` · ${dels.length} sent` : ''}</span>
              <button type="button" class="btn-sm btn-accent" onclick="dispatchTankerTo('${z.id}')">${dels.length ? '+Split' : 'Send'}</button>
            </div>
          </div>
        `;
      }).join('')
    : `<p class="panel-sub">All areas have sufficient reserve.</p>`;

  document.getElementById('fleetList').innerHTML = state.tankers.map(t => {
    const cls = t.status === 'ghost' ? 'pill-crit' : t.status === 'needs_refill' ? 'pill-low' : (t.status === 'enroute' || t.status === 'arrived') ? 'pill-water' : 'pill-ok';
    const lbl = t.status === 'ghost' ? 'GHOST' : t.status === 'needs_refill' ? 'Refill' : t.status === 'enroute' ? `ETA ${t.etaMin}m` : t.status === 'arrived' ? 'Arrived' : 'Idle';
    return `
      <div class="item-card">
        <div class="item-row">
          <div class="item-left" style="flex-direction:column;align-items:flex-start;gap:1px;">
            <span class="strong tabular">${tankerName(t)} · ${Math.round(t.loadL)}/${t.capacityL} L</span>
            <span class="muted">${t.targetZoneId ? `→ ${nodeName(t.targetZoneId)}${t.refilling ? ' (Refill)' : ''}` : `At ${nodeName(t.nodeId)}`}</span>
          </div>
          <div class="item-left">
            <span class="pill tabular ${cls}">${lbl}</span>
            ${(t.status === 'needs_refill' || (t.status === 'idle' && t.loadL < t.capacityL)) ? `<button type="button" class="btn-sm" onclick="sendTankerToRefill('${t.id}')">Refill</button>` : ''}
          </div>
        </div>
      </div>
    `;
  }).join('');
}

function renderAlerts() {
  const cards = [];
  state.ghostAlerts.filter(a => a.status === 'open').forEach(a => {
    const t = state.tankers.find(x => x.id === a.tankerId);
    cards.push(`
      <div class="item-card flag-crit">
        <div class="item-row"><span class="pill pill-crit">Ghost Tanker</span><span class="mono muted">${fmtClock(a.t)}</span></div>
        <p>${t ? tankerName(t) : a.tankerId} claimed delivery at <strong>${nodeName(a.zoneId)}</strong> without OTP #${a.expectedOtp}.</p>
        <div class="chip-row"><button type="button" class="btn-sm" onclick="resolveGhostAlert('${a.id}')">Investigate & Resolve</button></div>
      </div>
    `);
  });
  state.misuseFlags.filter(f => f.status === 'open').forEach(f => {
    const lbl = f.kind === 'leak' ? 'Leak Suspect' : f.kind === 'security' ? 'OTP Security' : 'Misuse Check';
    cards.push(`
      <div class="item-card flag-low">
        <div class="item-row"><span class="pill pill-low">${lbl}</span><span class="mono muted">${fmtClock(f.t)}</span></div>
        <p><strong>${nodeName(f.zoneId)}</strong> (${f.hhId}): ${f.reason}.</p>
        <div class="chip-row">
          <button type="button" class="btn-sm btn-accent" onclick="handleMisuseFlag('${f.id}','approved')">Approve</button>
          <button type="button" class="btn-sm" onclick="handleMisuseFlag('${f.id}','dismissed')">Dismiss</button>
          ${f.kind === 'leak' ? `<button type="button" class="btn-sm" onclick="openLeakTraceForZone('${f.zoneId}')">Trace Pipe</button>` : ''}
        </div>
      </div>
    `);
  });
  state.provisionalReports.filter(p => p.status === 'open').forEach(p => {
    cards.push(`
      <div class="item-card">
        <div class="item-row"><span class="pill pill-water">Unregistered #</span><span class="mono muted">${fmtClock(p.t)}</span></div>
        <p>${p.phone} pressed ${p.key} for <strong>${nodeName(p.zoneId)}</strong>.</p>
        <div class="chip-row">
          <button type="button" class="btn-sm btn-accent" onclick="handleProvisional('${p.id}',true)">Verify Landmark</button>
          <button type="button" class="btn-sm" onclick="handleProvisional('${p.id}',false)">Reject</button>
        </div>
      </div>
    `);
  });
  document.getElementById('alertsList').innerHTML = cards.length ? cards.join('') : `<p class="panel-sub">No open integrity alerts.</p>`;

  const chain = verifyAuditChain(state.auditLog);
  document.getElementById('auditLogList').innerHTML = [...state.auditLog].reverse().map(e => {
    const broken = !chain.valid && e.idx >= chain.brokenIdx;
    return `
      <div class="audit-entry ${broken ? 'broken' : ''}">
        <div class="mono muted tabular">#${e.idx} · ${fmtClock(e.t)} · <strong style="color:var(--text)">${e.actor}</strong></div>
        <div>${e.text}</div>
        <div class="audit-hash mono" title="${e.hash}">${e.prevHash.slice(0, 8)} → ${e.hash.slice(0, 12)}…</div>
      </div>
    `;
  }).join('');
}

function openAlgoModal(which) {
  const title = document.getElementById('algoModalTitle');
  const sub = document.getElementById('algoModalSub');
  const body = document.getElementById('algoModalBody');
  if (which === 'heap') {
    const heap = buildPriorityHeap();
    title.textContent = 'Binary Max-Heap + SLA Starvation Prevention';
    sub.textContent = 'Uncapped aging (0.45/min) + automatic +35 SLA jump at 120m wait.';
    body.innerHTML = `<div class="info-box mono">[${heap.data.map(x => `${x.zoneId}:${x.score}`).join(', ')}]</div>` +
      heap.toSortedArray().map((it, i) => `<div class="algo-row"><span><strong>#${i + 1}</strong> ${nodeName(it.zoneId)}</span><span class="mono muted">${it.details.breakdown} = <strong style="color:var(--text)">${it.score}</strong></span></div>`).join('');
  } else if (which === 'map') {
    title.textContent = 'HashMap Household Deduplication';
    sub.textContent = `O(1) phone → householdId · Duplicates blocked: ${state.stats.duplicatesBlocked}`;
    const rows = [];
    for (const [phone, hhId] of phoneToHousehold.entries()) {
      const hh = householdById.get(hhId);
      rows.push(`<div class="algo-row mono"><span>${phone} → ${hhId}</span><span>${state.zoneActiveHouseholds.get(hh.zoneId).has(hhId) ? 'Active' : 'Idle'}</span></div>`);
    }
    body.innerHTML = rows.join('');
  } else {
    title.textContent = 'Constrained Time-Weighted Dijkstra';
    sub.textContent = 'Avoids blocked edges, penalizes 2× slowdowns, reroutes >10k L off narrow lanes.';
    const d = state.lastDijkstraDebug;
    body.innerHTML = d
      ? `<div class="info-box mono"><div>Tanker: ${d.tanker}</div><div>${d.from} → ${d.to}</div><div>Path: ${d.path.join(' → ')}</div><div>Distance: ${d.distanceKm} km · ETA: ${d.etaMin} min</div></div>`
      : `<p class="muted">Dispatch a tanker first to inspect its computed route.</p>`;
  }
  document.getElementById('algoModal').classList.remove('hidden');
}
function closeAlgoModal(ev) {
  if (!ev || ev.target.id === 'algoModal') document.getElementById('algoModal').classList.add('hidden');
}

// =========================================================================
// 10. JALRAKSHAK PIPE LEAK / CONTAMINATION TRACE
// =========================================================================
function analyzePipes() {
  const revAdj = {}, fwdAdj = {};
  Object.keys(PIPE_NODES).forEach(k => { revAdj[k] = []; fwdAdj[k] = []; });
  PIPE_EDGES.forEach(e => { revAdj[e.to].push({ node: e.from, edgeId: e.id }); fwdAdj[e.from].push({ node: e.to, edgeId: e.id }); });
  const dirty = Array.from(state.jal.dirtyHomes);
  if (!dirty.length) return { suspectNode: null, suspectEdgeId: null, warnedHomes: new Set(), protectedHomes: new Set(), suggestedValve: null };

  const hitCounts = new Map();
  dirty.forEach(h => {
    const seen = new Set([h]), q = [h];
    while (q.length) {
      const cur = q.shift();
      for (const p of revAdj[cur]) if (!seen.has(p.node)) { seen.add(p.node); q.push(p.node); }
    }
    seen.forEach(a => hitCounts.set(a, (hitCounts.get(a) || 0) + 1));
  });
  const order = ['B1', 'B2', 'B3', 'V1', 'V2', 'V3', 'M1', 'SRC'];
  const suspectNode = dirty.length === 1 ? revAdj[dirty[0]][0].node : (order.find(c => hitCounts.get(c) === dirty.length) || 'M1');
  const incoming = revAdj[suspectNode][0];
  const valveMap = { B1: 'V1', B2: 'V2', B3: 'V3', V1: 'V1', V2: 'V2', V3: 'V3', M1: 'V2', SRC: 'V2' };
  const suggestedValve = valveMap[suspectNode] || 'V1';

  const bfs = (respectClosed) => {
    const vis = new Set([suspectNode]), q = [suspectNode], out = new Set();
    while (q.length) {
      const cur = q.shift();
      if (PIPE_NODES[cur].kind === 'home' && !state.jal.dirtyHomes.has(cur)) out.add(cur);
      if (respectClosed && state.jal.closedValves.has(cur)) continue;
      for (const nxt of fwdAdj[cur]) {
        if (!vis.has(nxt.node) && !(respectClosed && state.jal.closedValves.has(nxt.node))) { vis.add(nxt.node); q.push(nxt.node); }
      }
    }
    return out;
  };
  const raw = bfs(false);
  const act = (state.jal.closedValves.has(suggestedValve) && ['B1','B2','B3','V1','V2','V3'].includes(suspectNode)) ? new Set() : bfs(true);
  const warnedHomes = new Set(), protectedHomes = new Set();
  raw.forEach(h => (act.has(h) ? warnedHomes : protectedHomes).add(h));
  return { suspectNode, suspectEdgeId: incoming ? incoming.edgeId : null, warnedHomes, protectedHomes, suggestedValve };
}

function toggleDirtyHome(id) { state.jal.dirtyHomes.has(id) ? state.jal.dirtyHomes.delete(id) : state.jal.dirtyHomes.add(id); saveState(); renderPipeView(); }
function toggleValve(id) { state.jal.closedValves.has(id) ? state.jal.closedValves.delete(id) : state.jal.closedValves.add(id); saveState(); renderPipeView(); }
function runJalDemo() { state.jal.dirtyHomes = new Set(['H1', 'H2', 'H3']); state.jal.closedValves.clear(); saveState(); renderPipeView(); }
function resetPipes() { state.jal.dirtyHomes = new Set(); state.jal.closedValves = new Set(); saveState(); renderPipeView(); }
function dispatchCleanFromJal() {
  if (dispatchTankerTo(state.jal.linkedZoneId)) { setMode('tanker'); setSideTab('queue'); }
}

function renderPipeView() {
  const info = analyzePipes();
  const pe = document.getElementById('pipeEdges'), pv = document.getElementById('pipeValves'), pn = document.getElementById('pipeNodes');
  pe.innerHTML = ''; pv.innerHTML = ''; pn.innerHTML = '';

  PIPE_EDGES.forEach(e => {
    const a = PIPE_NODES[e.from], b = PIPE_NODES[e.to];
    const susp = e.id === info.suspectEdgeId;
    const line = document.createElementNS('http://www.w3.org/2000/svg', 'line');
    line.setAttribute('x1', a.x); line.setAttribute('y1', a.y); line.setAttribute('x2', b.x); line.setAttribute('y2', b.y);
    line.setAttribute('stroke', susp ? '#dc2626' : 'var(--map-road)');
    line.setAttribute('stroke-width', susp ? '7' : '4');
    if (susp) line.setAttribute('class', 'blink-pipe');
    pe.appendChild(line);
  });

  Object.values(PIPE_NODES).forEach(n => {
    const g = document.createElementNS('http://www.w3.org/2000/svg', 'g');
    if (n.kind === 'valve') {
      const closed = state.jal.closedValves.has(n.id);
      g.style.cursor = 'pointer';
      g.addEventListener('click', () => toggleValve(n.id));
      g.innerHTML = `<rect x="${n.x-16}" y="${n.y-16}" width="32" height="32" rx="6" fill="${closed ? '#dc2626' : '#0284c7'}" stroke="var(--node-stroke)" stroke-width="2.5"/><text x="${n.x}" y="${n.y+4}" text-anchor="middle" font-size="12" font-weight="700" fill="#fff">${n.id}</text><text x="${n.x}" y="${n.y+32}" text-anchor="middle" font-size="12" fill="var(--muted)">${closed ? 'CLOSED' : 'OPEN'}</text>`;
      pv.appendChild(g);
    } else {
      const isD = state.jal.dirtyHomes.has(n.id), isW = info.warnedHomes.has(n.id), isP = info.protectedHomes.has(n.id), isS = info.suspectNode === n.id;
      const fill = n.kind === 'home' ? (isD ? '#92400e' : isW ? '#d97706' : isP ? '#0284c7' : '#16a34a') : (isS ? '#dc2626' : 'var(--water)');
      if (n.kind === 'home') { g.style.cursor = 'pointer'; g.addEventListener('click', () => toggleDirtyHome(n.id)); }
      g.innerHTML = `${isS ? `<circle class="pulse-ring" cx="${n.x}" cy="${n.y}" r="22" fill="none" stroke="#dc2626" stroke-width="2.5"/>` : ''}<circle cx="${n.x}" cy="${n.y}" r="${n.kind==='source'?20:16}" fill="${fill}" stroke="var(--node-stroke)" stroke-width="2.5"/><text x="${n.x}" y="${n.y+4}" text-anchor="middle" font-size="12" font-weight="700" fill="#fff">${n.id}</text><text x="${n.x}" y="${n.y+30}" text-anchor="middle" font-size="12" font-weight="600" fill="var(--text)">${n.label}${isW?' ⚠':isP?' (Safe)':''}</text>`;
      pn.appendChild(g);
    }
  });

  const sum = document.getElementById('jalSummary'), act = document.getElementById('jalActions');
  if (!state.jal.dirtyHomes.size) {
    sum.innerHTML = `<p class="muted" style="margin:0;">Click any <strong>Home</strong> node or click <strong>Run 3-Home Demo</strong> to trace upstream contamination.</p>`;
    act.innerHTML = '';
  } else {
    const closed = state.jal.closedValves.has(info.suggestedValve);
    sum.innerHTML = `
      <div><strong>Dirty / leak homes:</strong> ${Array.from(state.jal.dirtyHomes).map(id => PIPE_NODES[id].label).join(', ')}</div>
      <div><strong>Suspect upstream:</strong> <span class="pill pill-crit">${PIPE_NODES[info.suspectNode].label}</span> (${info.suspectEdgeId || 'root'})</div>
      <div><strong>Downstream BFS alert:</strong> ${Array.from(info.warnedHomes).map(id => PIPE_NODES[id].label).join(', ') || 'None'}</div>
      ${info.protectedHomes.size ? `<div class="txt-water"><strong>Protected:</strong> ${Array.from(info.protectedHomes).map(id => PIPE_NODES[id].label).join(', ')}</div>` : ''}
    `;
    act.innerHTML = `
      <button type="button" class="btn-sm btn-full ${closed ? 'pill-ok' : 'btn-accent'}" onclick="toggleValve('${info.suggestedValve}')">${closed ? `✓ ${PIPE_NODES[info.suggestedValve].label} Closed` : `Close Recommended ${PIPE_NODES[info.suggestedValve].label}`}</button>
      <button type="button" class="btn-sm btn-full" onclick="dispatchCleanFromJal()">Dispatch Fleet Tanker → ${nodeName(state.jal.linkedZoneId)}</button>
    `;
  }
}

// =========================================================================
// 11. PYTHON FASTAPI + SQLITE SYNC BRIDGE (Auto-fallback to localStorage)
// =========================================================================
let backendOnline = false;
let apiBase = '';
let pollTimer = null;

function resolveApiCandidate() {
  if (typeof window === 'undefined' || !window.location) return null;
  const params = new URLSearchParams(window.location.search || '');
  const override = params.get('api');
  if (override) return override.replace(/\/+$/, '');
  const host = window.location.hostname;
  if (host === '127.0.0.1' || host === 'localhost') {
    return window.location.port === '8000' ? '' : 'http://127.0.0.1:8000';
  }
  return null; // Skip probing localhost on GitHub Pages HTTPS (avoids mixed-content errors)
}

function hydrateState(remote) {
  if (!remote || !Array.isArray(remote.zones)) return;
  const keep = {
    theme: state.theme, skin: state.skin, lang: state.lang, voiceOn: state.voiceOn,
    mode: state.mode, sideTab: state.sideTab, benchScenario: state.benchScenario,
    selectedZoneId: state.selectedZoneId, selectedPhone: state.selectedPhone
  };
  state = {
    ...remote,
    ...keep,
    zoneActiveHouseholds: new Map((remote.zoneActiveHouseholds || []).map(([k, arr]) => [k, new Set(arr)])),
    phoneCallHistory: new Map(remote.phoneCallHistory || []),
    roadStates: new Map(remote.roadStates || []),
    usedOtpCodes: new Set(remote.usedOtpCodes || []),
    deliveries: Array.isArray(remote.deliveries) ? remote.deliveries : [],
    jal: {
      dirtyHomes: new Set((remote.jal && remote.jal.dirtyHomes) || []),
      closedValves: new Set((remote.jal && remote.jal.closedValves) || []),
      linkedZoneId: (remote.jal && remote.jal.linkedZoneId) || 'Z1'
    }
  };
  ({ phoneToHousehold, householdById } = buildHouseholdLookups(state));
  const restoreBtn = document.getElementById('restoreChainBtn');
  if (restoreBtn) restoreBtn.classList.toggle('hidden', !state.auditBackupSnapshot);
}

function updateApiBadge(online) {
  const el = document.getElementById('apiStatusLink');
  if (!el) return;
  if (online) {
    el.textContent = 'API: Live';
    el.className = 'ctrl-btn api-pill api-online';
    el.href = `${apiBase || ''}/docs`;
    el.title = 'Connected to Python FastAPI + SQLite backend. Click to open /docs.';
  } else {
    el.textContent = 'Local';
    el.className = 'ctrl-btn api-pill api-local';
    el.href = '#';
    el.title = 'Running offline in browser (localStorage). Start Python backend for shared SQLite sync.';
  }
}

async function apiJson(path, method = 'GET', body = null) {
  const opts = { method, headers: { 'Content-Type': 'application/json' } };
  if (body !== null) opts.body = JSON.stringify(body);
  const res = await fetch(`${apiBase}${path}`, opts);
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

function applyApiResponse(res, updateScreen = false) {
  if (res && res.state) hydrateState(res.state);
  if (updateScreen && res && res.screenText) {
    const scr = document.getElementById('ivrScreen');
    if (scr) scr.textContent = res.screenText;
    speakIvr(res.screenText);
  }
  if (res && res.message) showToast(res.message, res.level || 'info');
  applyThemeAttributes();
  onPhoneChange();
  populateJalZoneSelect();
  renderAll();
  if (state.mode === 'pipe') renderPipeView();
}

async function probeBackend() {
  const cand = resolveApiCandidate();
  if (cand === null || typeof fetch === 'undefined') { updateApiBadge(false); return; }
  const ac = typeof AbortController !== 'undefined' ? new AbortController() : null;
  const tid = ac ? setTimeout(() => ac.abort(), 1200) : null;
  try {
    const r = await fetch(`${cand}/api/health`, ac ? { signal: ac.signal } : {});
    if (!r.ok) throw new Error('unhealthy');
    apiBase = cand;
    backendOnline = true;
    const stRes = await apiJson('/api/state');
    hydrateState(stRes.state);
    updateApiBadge(true);
    applyThemeAttributes();
    populatePhoneSelect();
    populateJalZoneSelect();
    renderAll();
    if (state.mode === 'pipe') renderPipeView();
    if (state.mode === 'bench') selectBenchmark(state.benchScenario);
    if (pollTimer) clearInterval(pollTimer);
    pollTimer = setInterval(async () => {
      if (!backendOnline) return;
      try {
        const sr = await apiJson('/api/state');
        hydrateState(sr.state);
        applyThemeAttributes();
        renderAll();
        if (state.mode === 'pipe') renderPipeView();
      } catch (_) {}
    }, 3000);
  } catch (_) {
    backendOnline = false;
    updateApiBadge(false);
  } finally {
    if (tid) clearTimeout(tid);
  }
}

// Wrap global actions to route through FastAPI when online, else fall back locally
const _local = {
  resetAll, toggleHeatwave, simulateClock, stepTankers, dispatchTopUrgent,
  dispatchTankerTo, sendTankerToRefill, pressKeypad, confirmDeliveryWithOtp,
  driverClaimsDelivered, resolveGhostAlert, handleMisuseFlag, handleProvisional,
  cycleRoadState, manualOverrideStatus, verifyAndReportChain, simulateAuditTamper,
  restoreAuditChain, toggleDirtyHome, toggleValve, runJalDemo, resetPipes,
  onJalZoneChange, openLeakTraceForZone, dispatchCleanFromJal, selectBenchmark,
  demoLeakSpike, demoSplitHospital, demoOtpLockout, demoGhostTanker
};

async function runApi(fn, fallback) {
  if (!backendOnline) return fallback();
  try {
    return await fn();
  } catch (err) {
    backendOnline = false;
    updateApiBadge(false);
    showToast('Backend disconnected — switched to offline local mode.', 'warn');
    return fallback();
  }
}

resetAll = () => runApi(async () => {
  if (autoPlayTimer) { clearInterval(autoPlayTimer); autoPlayTimer = null; document.getElementById('playPauseBtn').textContent = '▶ Auto-Play'; }
  const res = await apiJson('/api/reset', 'POST');
  document.getElementById('otpInput').value = '';
  document.getElementById('ivrScreen').textContent = 'Ready. Press 1 (Finished), 2 (Low), 3 (OTP Verify), or 9 (Undo within 10m).';
  applyApiResponse(res);
}, _local.resetAll);

toggleHeatwave = () => runApi(async () => applyApiResponse(await apiJson('/api/heatwave', 'POST')), _local.toggleHeatwave);
simulateClock = (mins = 30, quiet = false) => runApi(async () => {
  const res = await apiJson('/api/sim/tick', 'POST', { mins });
  hydrateState(res.state);
  if (!quiet && res.message) showToast(res.message, res.level || 'info');
  onPhoneChange(); renderAll();
}, () => _local.simulateClock(mins, quiet));
stepTankers = (quiet = false) => runApi(async () => {
  const res = await apiJson('/api/tankers/step', 'POST');
  hydrateState(res.state);
  if (!quiet && res.message) showToast(res.message, res.level || 'info');
  renderAll();
}, () => _local.stepTankers(quiet));
dispatchTopUrgent = () => runApi(async () => applyApiResponse(await apiJson('/api/tankers/dispatch-top', 'POST')), _local.dispatchTopUrgent);
dispatchTankerTo = (zoneId) => runApi(async () => {
  const res = await apiJson('/api/tankers/dispatch', 'POST', { zoneId });
  state.selectedZoneId = zoneId;
  applyApiResponse(res);
  return res.ok;
}, () => _local.dispatchTankerTo(zoneId));
sendTankerToRefill = (tid) => runApi(async () => applyApiResponse(await apiJson(`/api/tankers/${encodeURIComponent(tid)}/refill`, 'POST')), () => _local.sendTankerToRefill(tid));
driverClaimsDelivered = (tid) => runApi(async () => {
  const res = await apiJson(`/api/tankers/${encodeURIComponent(tid)}/ghost-claim`, 'POST');
  applyApiResponse(res);
  setSideTab('alerts');
}, () => _local.driverClaimsDelivered(tid));
pressKeypad = (key) => runApi(async () => {
  if (key === '3') {
    const activeDels = activeDeliveriesForZone((householdById.get(phoneToHousehold.get(state.selectedPhone)) || {}).zoneId || state.selectedZoneId);
    if (activeDels.length && !document.getElementById('otpInput').value) document.getElementById('otpInput').value = activeDels[0].code;
    return confirmDeliveryWithOtp();
  }
  const res = await apiJson('/api/ivr/report', 'POST', { phone: state.selectedPhone, key, zoneId: state.selectedZoneId, lang: state.lang });
  applyApiResponse(res, true);
}, () => _local.pressKeypad(key));
confirmDeliveryWithOtp = (backupOverride = false, specificDeliveryId = null) => runApi(async () => {
  const code = document.getElementById('otpInput').value.trim();
  const res = await apiJson('/api/deliveries/verify', 'POST', {
    deliveryId: specificDeliveryId, code, phone: state.selectedPhone, zoneId: state.selectedZoneId, backupOverride: Boolean(backupOverride)
  });
  if (res.ok) document.getElementById('otpInput').value = '';
  applyApiResponse(res, true);
}, () => _local.confirmDeliveryWithOtp(backupOverride, specificDeliveryId));
resolveGhostAlert = (aid) => runApi(async () => applyApiResponse(await apiJson(`/api/alerts/ghost/${encodeURIComponent(aid)}/resolve`, 'POST')), () => _local.resolveGhostAlert(aid));
handleMisuseFlag = (fid, decision) => runApi(async () => applyApiResponse(await apiJson(`/api/alerts/flag/${encodeURIComponent(fid)}`, 'POST', { decision })), () => _local.handleMisuseFlag(fid, decision));
handleProvisional = (pid, approve) => runApi(async () => applyApiResponse(await apiJson(`/api/alerts/provisional/${encodeURIComponent(pid)}`, 'POST', { approve })), () => _local.handleProvisional(pid, approve));
cycleRoadState = (a, b) => runApi(async () => applyApiResponse(await apiJson('/api/roads/cycle', 'POST', { a, b })), () => _local.cycleRoadState(a, b));
manualOverrideStatus = (zid, st) => runApi(async () => applyApiResponse(await apiJson(`/api/zones/${encodeURIComponent(zid)}/override`, 'POST', { status: st })), () => _local.manualOverrideStatus(zid, st));
verifyAndReportChain = () => runApi(async () => {
  const res = await apiJson('/api/audit/verify');
  const pill = document.getElementById('chainStatusPill');
  if (res.valid) { pill.textContent = `Valid (${res.count})`; pill.className = 'pill pill-ok mono'; showToast(`✓ SHA-256 chain intact across ${res.count} entries.`, 'ok'); }
  else { pill.textContent = `BROKEN #${res.brokenIdx}`; pill.className = 'pill pill-crit mono'; showToast(`✗ Tamper detected at entry #${res.brokenIdx}: ${res.reason}!`, 'crit'); }
  renderKPIs(); renderAlerts();
}, _local.verifyAndReportChain);
simulateAuditTamper = () => runApi(async () => {
  const res = await apiJson('/api/audit/tamper', 'POST');
  applyApiResponse(res);
  const av = res.extra && res.extra.auditVerify;
  if (av) { const pill = document.getElementById('chainStatusPill'); pill.textContent = `BROKEN #${av.brokenIdx}`; pill.className = 'pill pill-crit mono'; }
}, _local.simulateAuditTamper);
restoreAuditChain = () => runApi(async () => {
  const res = await apiJson('/api/audit/restore', 'POST');
  applyApiResponse(res);
  const av = res.extra && res.extra.auditVerify;
  if (av) { const pill = document.getElementById('chainStatusPill'); pill.textContent = `Valid (${av.count})`; pill.className = 'pill pill-ok mono'; }
}, _local.restoreAuditChain);
toggleDirtyHome = (id) => runApi(async () => applyApiResponse(await apiJson('/api/jal', 'POST', { action: 'toggle_home', nodeId: id })), () => _local.toggleDirtyHome(id));
toggleValve = (id) => runApi(async () => applyApiResponse(await apiJson('/api/jal', 'POST', { action: 'toggle_valve', nodeId: id })), () => _local.toggleValve(id));
runJalDemo = () => runApi(async () => applyApiResponse(await apiJson('/api/jal', 'POST', { action: 'demo' })), _local.runJalDemo);
resetPipes = () => runApi(async () => applyApiResponse(await apiJson('/api/jal', 'POST', { action: 'reset' })), _local.resetPipes);
onJalZoneChange = () => runApi(async () => {
  const zid = document.getElementById('jalZoneSelect').value;
  applyApiResponse(await apiJson('/api/jal', 'POST', { action: 'link_zone', zoneId: zid }));
}, _local.onJalZoneChange);
openLeakTraceForZone = (zid) => runApi(async () => {
  applyApiResponse(await apiJson('/api/jal', 'POST', { action: 'open_for_zone', zoneId: zid }));
  setMode('pipe');
}, () => _local.openLeakTraceForZone(zid));
dispatchCleanFromJal = () => runApi(async () => {
  const ok = await dispatchTankerTo(state.jal.linkedZoneId);
  if (ok) { setMode('tanker'); setSideTab('queue'); }
}, _local.dispatchCleanFromJal);
demoLeakSpike = () => runApi(async () => {
  setSideTab('keypad');
  document.getElementById('phoneSelect').value = '+91 98801-8801';
  onPhoneChange();
  applyApiResponse(await apiJson('/api/demo/leak-spike', 'POST'), true);
}, _local.demoLeakSpike);
demoSplitHospital = () => runApi(async () => {
  const ok1 = await dispatchTankerTo('Z2');
  const ok2 = await dispatchTankerTo('Z2');
  if (ok1 || ok2) showToast('Hospital Z2 split-dispatched with multiple tankers!', 'ok');
}, _local.demoSplitHospital);
demoOtpLockout = () => runApi(async () => {
  if (!activeDeliveriesForZone('Z1').length) await dispatchTankerTo('Z1');
  setSideTab('keypad');
  document.getElementById('phoneSelect').value = '+91 98101-1101';
  onPhoneChange();
  document.getElementById('otpInput').value = '0000';
  await confirmDeliveryWithOtp();
  await confirmDeliveryWithOtp();
  await confirmDeliveryWithOtp();
}, _local.demoOtpLockout);
demoGhostTanker = () => runApi(async () => {
  if (!activeDeliveriesForZone('Z5').length) await dispatchTankerTo('Z5');
  const del = activeDeliveriesForZone('Z5')[0];
  if (del) await driverClaimsDelivered(del.tankerId);
}, _local.demoGhostTanker);
selectBenchmark = (key) => {
  if (!backendOnline) return _local.selectBenchmark(key);
  state.benchScenario = key;
  ['heatwave', 'hospital_block', 'spam_ghost'].forEach(k => {
    document.getElementById(`benchBtn-${k}`).className = k === key ? 'btn-sm btn-accent' : 'btn-sm';
  });
  apiJson(`/api/benchmark/${encodeURIComponent(key)}`).then(({ scenario, naive, smart }) => {
    const waitDiff = naive.avgHospWait > 0 ? Math.round(((naive.avgHospWait - smart.avgHospWait) / naive.avgHospWait) * 100) : 0;
    const etaDiff = naive.totalEta > 0 ? Math.round(((naive.totalEta - smart.totalEta) / naive.totalEta) * 100) : 0;
    document.getElementById('benchContent').innerHTML = `
      <p class="strong">${scenario.title} <span class="pill pill-ok">Python API</span></p>
      <div class="table-wrap"><table class="bench-table"><thead><tr><th>Metric</th><th>Naive FCFS</th><th>TankerSaathi</th><th>Improvement</th></tr></thead>
      <tbody class="tabular">
        <tr><td>Hospital / School Avg Wait</td><td>${naive.avgHospWait} min</td><td class="strong">${smart.avgHospWait} min</td><td class="${waitDiff > 0 ? 'txt-ok strong' : 'muted'}">${waitDiff > 0 ? `${waitDiff}% faster` : '—'}</td></tr>
        <tr><td>Total Route Time / Distance</td><td>${naive.totalEta} min (${naive.totalKm} km)</td><td class="strong">${smart.totalEta} min (${smart.totalKm} km)</td><td class="${etaDiff > 0 ? 'txt-ok strong' : 'muted'}">${etaDiff > 0 ? `${etaDiff}% shorter` : '—'}</td></tr>
        <tr><td>Wasted Dispatches (Dup / False)</td><td>${naive.wastedDispatches}</td><td class="strong">0</td><td class="txt-ok strong">${naive.wastedDispatches > 0 ? `100% blocked (${naive.wastedDispatches})` : 'Clean input'}</td></tr>
        <tr><td>Ghost Deliveries Caught</td><td>0 (${naive.ghostUncaught} missed)</td><td class="strong">${smart.ghostCaught} caught</td><td class="txt-ok strong">${smart.ghostCaught > 0 ? 'OTP enforced' : 'None in script'}</td></tr>
        <tr><td>Critical SLA Breaches (&gt;38m)</td><td>${naive.dryOuts}</td><td class="strong">${smart.dryOuts}</td><td class="txt-ok strong">${naive.dryOuts - smart.dryOuts > 0 ? `${naive.dryOuts - smart.dryOuts} prevented` : 'Even'}</td></tr>
      </tbody></table></div>`;
  }).catch(() => _local.selectBenchmark(key));
};

// =========================================================================
// BOOT
// =========================================================================
applyThemeAttributes();
populatePhoneSelect();
populateJalZoneSelect();
setSideTab(state.sideTab || 'keypad');
setMode(state.mode || 'tanker');
renderAll();
probeBackend();
