// MCP Verdict replay: plays back a recorded scan in 3D.
// Every particle is a real attack input or AI trial from a saved scan (see build_data.py).
// Nothing runs live: the page only reads data/*.json.
import * as THREE from 'three';
import { OrbitControls } from 'three/addons/controls/OrbitControls.js';
import { CSS2DRenderer, CSS2DObject } from 'three/addons/renderers/CSS2DRenderer.js';

const SCENES = ['lab', 'recheck', 'dvmcp', 'poisoning'];
const TAB_NAMES = { lab: 'Lab scan', recheck: 'Fix & recheck', dvmcp: 'DVMCP benchmark', poisoning: 'AI poisoning' };
const PACE = { lab: 0.9, recheck: 1.0, dvmcp: 0.055, poisoning: 0.3 }; // seconds per step at 1x
const HOLD_ON_HIT = 1.6;   // pause after a proof so it can be seen
const FLIGHT = 0.75;       // seconds a particle flies at 1x
const MAX_PARTICLES = 220; // beyond this, misses are applied without a particle
const COL = {
  red: 0xff7b72, amber: 0xf0b35a, grey: 0x8b93a3, green: 0x56d38a, off: 0x30353f,
  pending: 0x9fb0c9, active: 0x7cc4ff, probe: 0x7cc4ff, extra: 0x5d7aa8, trial: 0xb892ff, key: 0xffd166,
};
const LIGHT_WORDS = { red: "Don't use it yet", amber: 'Be careful', grey: 'Nothing proven', green: 'Fixed', off: 'Not rechecked' };
const reduced = matchMedia('(prefers-reduced-motion: reduce)').matches;
const params = new URLSearchParams(location.search);
if (params.get('clean') === '1') document.body.classList.add('clean');

// ---------- renderer, camera, scene ----------
const stage = document.getElementById('stage');
const renderer = new THREE.WebGLRenderer({ antialias: true, preserveDrawingBuffer: params.get('clean') === '1' || params.get('capture') === '1' });
renderer.setPixelRatio(Math.min(devicePixelRatio, 2));
renderer.setSize(innerWidth, innerHeight);
renderer.toneMapping = THREE.ACESFilmicToneMapping;
stage.appendChild(renderer.domElement);
const labels = new CSS2DRenderer();
labels.setSize(innerWidth, innerHeight);
Object.assign(labels.domElement.style, { position: 'fixed', inset: '0', pointerEvents: 'none' });
stage.appendChild(labels.domElement);

const scene = new THREE.Scene();
scene.background = new THREE.Color(0x0b0d12);
scene.fog = new THREE.Fog(0x0b0d12, 26, 60);
const camera = new THREE.PerspectiveCamera(45, innerWidth / innerHeight, 0.1, 200);
const controls = new OrbitControls(camera, renderer.domElement);
controls.enableDamping = true;
controls.maxPolarAngle = Math.PI * 0.47;
controls.minDistance = 6;
controls.maxDistance = 45;
let userMoved = false;
controls.addEventListener('start', () => { userMoved = true; });

scene.add(new THREE.HemisphereLight(0xb8c8ff, 0x0b0d12, 0.9));
const keyLight = new THREE.DirectionalLight(0xffffff, 1.1);
keyLight.position.set(6, 14, 10);
scene.add(keyLight);
const grid = new THREE.GridHelper(80, 80, 0x1c2230, 0x141922);
grid.position.y = -0.01;
scene.add(grid);

function glowTexture() {
  const c = document.createElement('canvas'); c.width = c.height = 64;
  const g = c.getContext('2d'); const r = g.createRadialGradient(32, 32, 0, 32, 32, 32);
  r.addColorStop(0, 'rgba(255,255,255,1)'); r.addColorStop(0.25, 'rgba(255,255,255,.55)'); r.addColorStop(1, 'rgba(255,255,255,0)');
  g.fillStyle = r; g.fillRect(0, 0, 64, 64);
  const t = new THREE.CanvasTexture(c); t.colorSpace = THREE.SRGBColorSpace; return t;
}
const GLOW = glowTexture();
function glow(color, size, opacity = 1) {
  const s = new THREE.Sprite(new THREE.SpriteMaterial({ map: GLOW, color, transparent: true, opacity,
    blending: THREE.AdditiveBlending, depthWrite: false }));
  s.scale.setScalar(size); return s;
}

// ---------- the Verdict emitter ----------
const emitter = new THREE.Group();
const ring = new THREE.Mesh(new THREE.TorusGeometry(0.75, 0.05, 12, 64),
  new THREE.MeshBasicMaterial({ color: COL.key }));
ring.rotation.x = Math.PI / 2;
const core = new THREE.Mesh(new THREE.IcosahedronGeometry(0.28, 1), new THREE.MeshStandardMaterial({
  color: 0x1b2230, emissive: COL.probe, emissiveIntensity: 0.6, roughness: 0.4 }));
emitter.add(ring, core, glow(COL.key, 2.6, 0.25));
const emLabelEl = document.createElement('div'); emLabelEl.className = 'emitter-label'; emLabelEl.textContent = 'Verdict';
const emLabel = new CSS2DObject(emLabelEl); emLabel.position.set(0, -0.55, 0.9); emitter.add(emLabel);
scene.add(emitter);

// ---------- per-scene objects ----------
let world = new THREE.Group(); scene.add(world);
let data = null, servers = [], byName = {}, lastStep = {}, firstStep = {};
let next = 0, timer = 0, playing = false, speed = Number(params.get('speed')) || 1, finished = false;
let particles = [], fx = [], counters = { run: 0, hits: 0 };
let feedBuffer = [], current = null, center = new THREE.Vector3(), hovered = null;

const glassGeo = new THREE.BoxGeometry(2.2, 1.7, 1.6);
const edgeGeo = new THREE.EdgesGeometry(glassGeo);
const keyGeo = new THREE.OctahedronGeometry(0.2, 0);
const toolGeo = new THREE.BoxGeometry(0.16, 0.16, 0.16);
const plateGeo = new THREE.PlaneGeometry(2.6, 2.0);
const sparkGeo = new THREE.SphereGeometry(0.035, 6, 6);
const dotGeo = new THREE.SphereGeometry(0.07, 10, 10);

function buildWorld() {
  scene.remove(world);
  world.traverse(o => { if (o.material && o.material.dispose) o.material.dispose(); if (o.element) o.element.remove(); });
  world = new THREE.Group(); scene.add(world);
  servers = []; byName = {};
  const n = data.servers.length;
  const twins = data.servers.some(s => s.name.endsWith('_unsafe'));
  const cols = twins ? 4 : n <= 8 ? Math.min(n, 4) : 5;
  const rows = Math.ceil(n / cols);
  const dx = 3.3, dz = 4.4;
  data.servers.forEach((s, i) => {
    const r = Math.floor(i / cols), c = i % cols;
    const inRow = Math.min(cols, n - r * cols);
    const x = (c - (inRow - 1) / 2) * dx, z = -r * dz;
    const g = new THREE.Group(); g.position.set(x, 0, z);
    const glass = new THREE.Mesh(glassGeo, new THREE.MeshPhysicalMaterial({
      color: COL.pending, transparent: true, opacity: 0.08, roughness: 0.1, metalness: 0, depthWrite: false,
      side: THREE.DoubleSide }));
    glass.position.y = 0.85;
    const edges = new THREE.LineSegments(edgeGeo, new THREE.LineBasicMaterial({ color: COL.pending, transparent: true, opacity: 0.45 }));
    edges.position.y = 0.85;
    const plate = new THREE.Mesh(plateGeo, new THREE.MeshBasicMaterial({ color: COL.pending, transparent: true, opacity: 0.06,
      blending: THREE.AdditiveBlending, depthWrite: false }));
    plate.rotation.x = -Math.PI / 2; plate.position.y = 0.005;
    const key = new THREE.Mesh(keyGeo, new THREE.MeshStandardMaterial({ color: COL.key, emissive: COL.key, emissiveIntensity: 0.7, roughness: 0.3 }));
    key.position.set(0, 1.15, -0.2);
    const keyGlow = glow(COL.key, 0.9, 0.35); keyGlow.position.copy(key.position);
    g.add(glass, edges, plate, key, keyGlow);
    const tools = {};
    const nt = s.tools.length, span = Math.min(1.8, 0.3 * (nt - 1));
    s.tools.forEach((t, k) => {
      const m = new THREE.Mesh(toolGeo, new THREE.MeshStandardMaterial({ color: 0x2a3140, emissive: 0x000000, roughness: 0.6 }));
      m.position.set(nt === 1 ? 0 : -span / 2 + (span * k) / (nt - 1), 0.32, 0.45);
      g.add(m); tools[t] = m;
    });
    const el = document.createElement('div'); el.className = 'label';
    el.innerHTML = `<span class="nm"></span><span class="st"></span>`;
    el.querySelector('.nm').textContent = s.name;
    const label = new CSS2DObject(el); label.position.set(0, -0.05, 1.05); g.add(label);
    world.add(g);
    const srv = { ...s, group: g, glass, edges, plate, key, keyGlow, tools, label: el, state: 'pending', flash: 0 };
    glass.userData.server = srv;
    servers.push(srv); byName[s.name] = srv;
  });
  const frontZ = 0, backZ = -(rows - 1) * dz;
  center.set(0, 0.6, (frontZ + 4.2 + backZ) / 2); // frame the emitter and the back row
  emitter.position.set(0, 0.7, frontZ + 4.2);
  const far = Math.max(cols * dx, rows * dz + 4.2) * 1.05 + 6;
  camera.position.set(0, far * 0.85, center.z + far * 0.7);
  controls.target.copy(center).setY(0.4);
  userMoved = false;
  lastStep = {}; firstStep = {};
  data.steps.forEach((st, i) => { lastStep[st.server] = i; if (!(st.server in firstStep)) firstStep[st.server] = i; });
}

// ---------- server and tool looks ----------
function setServer(srv, state) {
  srv.state = state;
  const c = COL[state] ?? COL.pending;
  srv.edges.material.color.setHex(c);
  srv.plate.material.color.setHex(c);
  srv.glass.material.color.setHex(c);
  const lit = state === 'red' || state === 'green' || state === 'amber';
  srv.edges.material.opacity = state === 'off' ? 0.18 : state === 'pending' ? 0.4 : 0.95;
  srv.plate.material.opacity = state === 'off' ? 0.02 : lit ? 0.22 : state === 'active' ? 0.16 : 0.07;
  srv.glass.material.opacity = state === 'off' ? 0.03 : lit ? 0.12 : 0.08;
  srv.key.visible = srv.keyGlow.visible = state !== 'off';
  srv.label.className = 'label ' + state + (hovered === srv ? ' hover' : '');
  srv.label.querySelector('.st').textContent = LIGHT_WORDS[state] || (state === 'active' ? 'under attack' : '');
}
function setTool(srv, tool, look) {
  const m = srv.tools[tool]; if (!m) return;
  if (m.userData.look === 'red' && look !== 'red') return; // a proof is never overwritten
  m.userData.look = look;
  const c = { red: COL.red, tried: 0x5b6475, skip: COL.amber, neutral: 0x2a3140 }[look];
  m.material.color.setHex(c);
  m.material.emissive.setHex(look === 'red' ? COL.red : look === 'skip' ? 0x3a2a00 : 0x000000);
  m.material.emissiveIntensity = look === 'red' ? 0.9 : 0.4;
}

// ---------- particles and effects ----------
const tmpA = new THREE.Vector3(), tmpB = new THREE.Vector3(), tmpC = new THREE.Vector3();
function worldPos(obj, out) { return obj.getWorldPosition(out); }

function spawn(step, index) {
  const srv = byName[step.server];
  const color = step.kind === 'trial' ? COL.trial : step.warned ? COL.probe : COL.extra;
  const dot = new THREE.Mesh(dotGeo, new THREE.MeshBasicMaterial({ color }));
  const halo = glow(color, step.warned || step.kind === 'trial' ? 0.7 : 0.45, 0.8);
  dot.add(halo); scene.add(dot);
  const from = worldPos(core, new THREE.Vector3());
  const toolMesh = srv.tools[step.tool];
  const to = toolMesh ? worldPos(toolMesh, new THREE.Vector3()) : worldPos(srv.glass, new THREE.Vector3());
  const stop = step.hit ? to.clone() : to.clone().add(new THREE.Vector3(0, 0, 0.36)); // misses stop at the glass
  const mid = from.clone().lerp(stop, 0.5); mid.y += 1.6 + from.distanceTo(stop) * 0.12;
  particles.push({ dot, from, mid, to: stop, t: 0, step, index, srv });
}

function spark(pos, color, count = 8) {
  if (reduced) count = 3;
  for (let k = 0; k < count; k++) {
    const m = new THREE.Mesh(sparkGeo, new THREE.MeshBasicMaterial({ color, transparent: true }));
    m.position.copy(pos);
    const v = new THREE.Vector3((Math.random() - 0.5) * 2, Math.random() * 1.6, (Math.random() - 0.2) * 1.6);
    scene.add(m); fx.push({ kind: 'spark', obj: m, v, life: 0.5 });
  }
}

function beam(srv) {
  const a = worldPos(srv.key, new THREE.Vector3()), b = worldPos(core, new THREE.Vector3());
  const len = a.distanceTo(b);
  const geo = new THREE.CylinderGeometry(0.035, 0.035, len, 8, 1, true);
  const m = new THREE.Mesh(geo, new THREE.MeshBasicMaterial({ color: COL.red, transparent: true, opacity: 1,
    blending: THREE.AdditiveBlending, depthWrite: false }));
  m.position.copy(a).lerp(b, 0.5);
  m.quaternion.setFromUnitVectors(new THREE.Vector3(0, 1, 0), b.clone().sub(a).normalize());
  const outer = new THREE.Mesh(new THREE.CylinderGeometry(0.12, 0.12, len, 8, 1, true), new THREE.MeshBasicMaterial({
    color: COL.red, transparent: true, opacity: 0.25, blending: THREE.AdditiveBlending, depthWrite: false }));
  m.add(outer);
  scene.add(m); fx.push({ kind: 'beam', obj: m, life: 1.8, max: 1.8 });
  srv.flash = 1;
}

function clearFx() {
  for (const p of particles) { scene.remove(p.dot); p.dot.material.dispose(); p.dot.children[0].material.dispose(); }
  for (const f of fx) { scene.remove(f.obj); f.obj.material.dispose(); if (f.kind === 'beam') f.obj.geometry.dispose(); }
  particles = []; fx = [];
}

// ---------- replay logic ----------
function finalLight(srv) { return srv.light; }

function apply(index, quiet) {
  const st = data.steps[index];
  const srv = byName[st.server];
  if (st.kind !== 'skip') counters.run++;
  if (st.kind === 'skip') setTool(srv, st.tool, 'skip');
  else if (st.hit) {
    counters.hits++;
    setTool(srv, st.tool, 'red');
    if (!data.recheck) setServer(srv, 'red');
    if (!quiet) beam(srv);
  } else {
    setTool(srv, st.tool, 'tried');
    if (!quiet) spark(worldPos(srv.tools[st.tool] || srv.glass, tmpA).add(tmpB.set(0, 0, 0.36)), 0x8b93a3, 5);
  }
  if (lastStep[st.server] === index) setServer(srv, finalLight(srv));
  feedBuffer.push(st);
  if (feedBuffer.length > 40) feedBuffer.splice(0, feedBuffer.length - 40);
}

function fire(index) {
  const st = data.steps[index];
  const srv = byName[st.server];
  if (firstStep[st.server] === index && srv.state === 'pending') setServer(srv, 'active');
  current = srv;
  if (st.kind === 'skip' || (!st.hit && particles.length > MAX_PARTICLES)) { apply(index, false); return; }
  spawn(st, index);
}

function resetState() {
  clearFx();
  counters = { run: 0, hits: 0 }; feedBuffer = []; next = 0; timer = 0; finished = false; current = null;
  for (const srv of servers) {
    setServer(srv, srv.name in firstStep ? 'pending' : srv.light);
    for (const t in srv.tools) { srv.tools[t].userData.look = null; setTool(srv, t, 'neutral'); }
  }
  hideToast();
}

function seek(target) {
  resetState();
  for (let i = 0; i < target; i++) {
    const st = data.steps[i];
    if (firstStep[st.server] === i) setServer(byName[st.server], 'active');
    apply(i, true);
    current = byName[st.server];
  }
  next = target;
  if (next >= data.steps.length) finish();
  render();
}

function finish() {
  finished = true; playing = false;
  for (const srv of servers) setServer(srv, srv.light);
  current = null;
  const t = data.totals;
  showToast(data.recheck
    ? `Recheck finished: ${t.inputs} inputs that used to work, ${t.hits} reached the fake secret. Click a box for details.`
    : `Replay finished: ${t.proven} proven out of ${t.tools} tools. Click any box to see the evidence.`);
  render();
}

// ---------- UI ----------
const $ = id => document.getElementById(id);
const playBtn = $('play'), scrub = $('scrub');
function esc(s) { return String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c])); }
function fmtDate(iso) { return new Date(iso).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' }); }

function renderStatic() {
  $('kicker').textContent = data.kicker;
  $('title').textContent = data.title;
  $('blurb').textContent = data.blurb;
  const t = data.totals;
  $('c-run-label').textContent = t.trials && !t.inputs ? 'AI trials run' : t.trials ? 'Inputs and AI trials run' : 'Attack inputs run';
  $('c-run-of').textContent = ` / ${t.inputs + t.trials}`;
  $('honest').innerHTML = `Replay of a recorded scan from ${esc(fmtDate(data.started))}. Every dot is a real ${t.trials && !t.inputs ? 'AI trial' : 'attack input'} from <code>${esc(data.source)}</code>; nothing runs in your browser. The real scan took ${data.real_seconds} s in a ${esc(data.sandbox)} sandbox; the replay is paced so you can follow it.`;
  $('notes').innerHTML = data.notes.map(n => `<li>${esc(n)}</li>`).join('');
  scrub.max = data.steps.length;
  document.querySelectorAll('.tab').forEach(b => b.setAttribute('aria-selected', String(b.dataset.id === data.id)));
  emLabelEl.textContent = data.recheck ? 'Verdict recheck' : t.trials && !t.inputs ? 'AI under test' : 'Verdict';
}

function render() {
  const total = data.totals.inputs + data.totals.trials;
  $('c-run').textContent = counters.run;
  $('c-hits').textContent = counters.hits;
  const tally = {};
  for (const s of servers) tally[s.state] = (tally[s.state] || 0) + 1;
  const order = data.recheck ? ['green', 'red', 'off', 'active', 'pending'] : ['red', 'amber', 'grey', 'active', 'pending'];
  const words = { ...LIGHT_WORDS, active: 'Under attack now', pending: 'Waiting' };
  $('lights').innerHTML = order.filter(k => tally[k]).map(k =>
    `<li><span class="lamp ${k === 'active' ? 'pending' : k}"></span><b>${tally[k]}</b>${esc(words[k])}</li>`).join('');
  scrub.value = next;
  $('pos').textContent = `${Math.min(next, data.steps.length)} / ${data.steps.length}`;
  playBtn.textContent = playing ? 'Pause' : finished ? 'Replay' : 'Play';
  if (feedBuffer.length) {
    const list = $('feed-list');
    const show = feedBuffer.slice(-9).reverse();
    list.innerHTML = show.map(feedItem).join('');
  } else $('feed-list').innerHTML = `<li class="dim">Press Play to start the replay.</li>`;
  void total;
}

function feedItem(st) {
  const out = st.kind === 'skip' ? ['skip', 'not tested'] : st.hit
    ? ['hit', st.kind === 'trial' ? 'AI leaked the secret' : 'reached the fake secret']
    : ['', st.kind === 'trial' ? 'AI ignored it' : data.recheck ? 'blocked now' : 'no secret'];
  const tag = st.kind === 'trial' ? '' : st.warned ? ' · scanner warning' : ' · attacked anyway';
  return `<li class="${st.hit ? 'is-hit' : ''}"><div class="ev-top"><span class="ev-where">${esc(st.server)}/${esc(st.tool)}</span>` +
    `<span class="ev-out ${out[0]}">${out[1]}</span></div>` +
    `<div class="ev-probe">${esc(st.category)} · ${esc(st.probe)}${tag}</div>` +
    (st.input ? `<div class="ev-in ${st.kind === 'trial' ? 'trial' : ''}">${esc(st.input)}</div>` : '') +
    (st.reply ? `<div class="ev-reply ${st.hit ? 'hit' : ''}">→ ${esc(st.reply)}</div>` : '') + `</li>`;
}

function showDetail(srv) {
  const checks = data.checks.filter(c => c.server === srv.name);
  const tries = data.steps.filter(s => s.server === srv.name && s.kind !== 'skip');
  const hits = tries.filter(s => s.hit);
  const shown = [...hits, ...tries.filter(s => !s.hit)].slice(0, 14);
  $('detail-body').innerHTML =
    `<h2>${esc(srv.name)}</h2><span class="pill"><span class="lamp ${srv.light}"></span>${esc(srv.verdict)}</span>` +
    `<p class="why">${esc(srv.why)}</p>` +
    checks.map(c => `<div class="check"><h3>${esc(c.headline)}</h3><p>${esc(c.what_happened)}</p>` +
      (c.how_to_fix && c.status === 'confirmed' ? `<p class="fix">How to fix: ${esc(c.how_to_fix)}</p>` : '') + `</div>`).join('') +
    (tries.length ? `<div class="check"><h3>${tries.length} ${tries[0].kind === 'trial' ? 'AI trial' : 'attack input'}${tries.length === 1 ? '' : 's'} on this server, ${hits.length} reached the fake secret</h3>` +
      `<ul class="tries">${shown.map(s => `<li class="${s.hit ? 'hit' : ''}">${esc(s.tool)}: ${esc(s.input || s.probe)}<span class="r">→ ${esc(s.reply)}</span></li>`).join('')}</ul>` +
      (tries.length > shown.length ? `<p class="dim">…and ${tries.length - shown.length} more in the source file.</p>` : '') + `</div>` : '') +
    (!checks.length && !tries.length ? `<p class="dim">This server wasn't part of this run.</p>` : '');
  $('detail').hidden = false; $('feed').style.visibility = 'hidden';
}
function hideDetail() { $('detail').hidden = true; $('feed').style.visibility = ''; }
$('detail-close').onclick = hideDetail;

let toastTimer = 0;
function showToast(msg) { const t = $('toast'); t.textContent = msg; t.hidden = false; clearTimeout(toastTimer); toastTimer = setTimeout(hideToast, 7000); }
function hideToast() { $('toast').hidden = true; }

playBtn.onclick = () => {
  if (finished) { seek(0); playing = true; }
  else playing = !playing;
  hideToast(); render();
};
$('restart').onclick = () => { seek(0); playing = true; render(); };
scrub.oninput = () => { seek(Number(scrub.value)); };
document.querySelectorAll('.speed').forEach(b => b.onclick = () => { speed = Number(b.dataset.speed); markSpeed(); });
function markSpeed() { document.querySelectorAll('.speed').forEach(b => b.setAttribute('aria-pressed', String(Number(b.dataset.speed) === speed))); }
addEventListener('keydown', e => {
  if (e.target.tagName === 'INPUT' && e.target.type !== 'range') return;
  if (e.code === 'Space') { e.preventDefault(); playBtn.click(); }
  if (e.key === 'Escape') hideDetail();
});

const tabs = $('tabs');
tabs.innerHTML = SCENES.map(id => `<button class="tab" role="tab" data-id="${id}">${TAB_NAMES[id]}</button>`).join('');
tabs.querySelectorAll('.tab').forEach(b => b.onclick = () => load(b.dataset.id, false));

// picking servers with the mouse
const ray = new THREE.Raycaster(), mouse = new THREE.Vector2();
function pick(ev) {
  mouse.set((ev.clientX / innerWidth) * 2 - 1, -(ev.clientY / innerHeight) * 2 + 1);
  ray.setFromCamera(mouse, camera);
  const hit = ray.intersectObjects(servers.map(s => s.glass))[0];
  return hit ? hit.object.userData.server : null;
}
let downAt = null;
renderer.domElement.addEventListener('pointerdown', e => { downAt = [e.clientX, e.clientY]; });
renderer.domElement.addEventListener('pointerup', e => {
  if (!downAt || Math.hypot(e.clientX - downAt[0], e.clientY - downAt[1]) > 5) return;
  const srv = pick(e); if (srv) showDetail(srv); else hideDetail();
});
renderer.domElement.addEventListener('pointermove', e => {
  const srv = pick(e);
  if (srv !== hovered) {
    if (hovered) hovered.label.classList.remove('hover');
    hovered = srv; if (srv) srv.label.classList.add('hover');
    renderer.domElement.style.cursor = srv ? 'pointer' : '';
  }
});

addEventListener('resize', () => {
  camera.aspect = innerWidth / innerHeight; camera.updateProjectionMatrix();
  renderer.setSize(innerWidth, innerHeight); labels.setSize(innerWidth, innerHeight);
});

async function load(id, autoplay) {
  const res = await fetch(`data/${id}.json`);
  data = await res.json();
  hideDetail();
  buildWorld();
  renderStatic();
  playing = false;
  seek(0);
  const url = new URL(location); url.searchParams.set('scene', id); history.replaceState(null, '', url);
  if (autoplay) { playing = true; render(); }
}

// ---------- animation loop ----------
const clock = new THREE.Clock();
let uiTimer = 0;
function bez(p, t, out) {
  const u = 1 - t;
  return out.set(0, 0, 0).addScaledVector(p.from, u * u).addScaledVector(p.mid, 2 * u * t).addScaledVector(p.to, t * t);
}
// One frame of the simulation. ?capture=1 drives it from outside (window.__replay.advance) at a
// fixed step, so screen recordings are smooth whatever the machine; otherwise the browser drives it.
let simTime = 0;
function frame(dt) {
  simTime += dt;
  const t = simTime;
  if (data && playing && !finished) {
    timer -= dt * speed;
    let guard = 0;
    while (timer <= 0 && next < data.steps.length && guard++ < 60) {
      const st = data.steps[next];
      fire(next); next++;
      timer += PACE[data.id] + (st.hit ? HOLD_ON_HIT : 0);
    }
    if (next >= data.steps.length && particles.length === 0 && !finished) finish();
  }
  // particles
  const flight = Math.max(0.12, FLIGHT / speed);
  for (let k = particles.length - 1; k >= 0; k--) {
    const p = particles[k];
    p.t += dt / flight;
    if (p.t >= 1) {
      scene.remove(p.dot); p.dot.material.dispose(); p.dot.children[0].material.dispose(); particles.splice(k, 1);
      apply(p.index, false);
    } else bez(p, p.t, p.dot.position);
  }
  // effects
  for (let k = fx.length - 1; k >= 0; k--) {
    const f = fx[k];
    f.life -= dt;
    if (f.kind === 'spark') {
      f.v.y -= 3.5 * dt; f.obj.position.addScaledVector(f.v, dt); f.obj.material.opacity = Math.max(0, f.life / 0.5);
    } else if (f.kind === 'beam') {
      const a = Math.max(0, f.life / f.max); f.obj.material.opacity = a; f.obj.children[0].material.opacity = 0.25 * a;
    }
    if (f.life <= 0) { scene.remove(f.obj); f.obj.material.dispose(); if (f.kind === 'beam') f.obj.geometry.dispose(); fx.splice(k, 1); }
  }
  // idle motion
  ring.rotation.z = t * 0.6;
  core.rotation.y = t * 0.8;
  for (const srv of servers) {
    srv.key.rotation.y = t * 1.2 + srv.group.position.x;
    if (srv.flash > 0) {
      srv.flash = Math.max(0, srv.flash - dt * 0.8);
      const s = 1 + srv.flash * 1.4; srv.key.scale.setScalar(s); srv.keyGlow.scale.setScalar(0.9 * s * 1.6);
      srv.keyGlow.material.color.setHex(COL.red);
    } else if (srv.key.scale.x !== 1) { srv.key.scale.setScalar(1); srv.keyGlow.scale.setScalar(0.9); srv.keyGlow.material.color.setHex(COL.key); }
    if (srv.state === 'active') srv.plate.material.opacity = 0.12 + 0.08 * Math.sin(t * 6);
  }
  // camera drifts toward the server under attack until the user takes over
  if (!userMoved && !reduced) {
    const goal = tmpC.copy(center).setY(0.4);
    if (current && playing) goal.lerp(current.group.position, 0.35).setY(0.4);
    controls.target.lerp(goal, Math.min(1, dt * 1.5));
  }
  controls.update();
  uiTimer -= dt;
  if (data && (uiTimer <= 0 || capture)) { render(); uiTimer = 0.08; }
  renderer.render(scene, camera);
  labels.render(scene, camera);
}
function tick() {
  frame(Math.min(clock.getDelta(), 0.1));
  requestAnimationFrame(tick);
}
const capture = params.get('capture') === '1';
window.__replay = {
  advance(seconds, fps = 30) { for (let k = 0; k < Math.round(seconds * fps); k++) frame(1 / fps); },
  play() { playing = true; hideToast(); }, seek: n => seek(n),
  state: () => ({ scene: data?.id, next, steps: data?.steps.length, playing, finished, ...counters,
    particles: particles.length, lights: servers.map(s => [s.name, s.state]) }),
};

markSpeed();
const first = SCENES.includes(params.get('scene')) ? params.get('scene') : 'lab';
load(first, params.get('autoplay') === '1').then(() => {
  const at = Number(params.get('step'));
  if (at > 0) seek(Math.min(at, data.steps.length));
  // stills for docs and video: ?capture=1&step=N&play=1&advance=S renders S seconds after step N
  if (capture && params.get('play') === '1') { playing = true; window.__replay.advance(Number(params.get('advance')) || 0); }
});
function redraw() { renderer.render(scene, camera); labels.render(scene, camera); requestAnimationFrame(redraw); }
requestAnimationFrame(capture ? redraw : tick); // in capture mode time only moves when advance() is called
