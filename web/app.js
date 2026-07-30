const API = "";

function esc(str) {
  const div = document.createElement("div");
  div.textContent = str ?? "";
  return div.innerHTML;
}

function escAttr(str) {
  return esc(str).replaceAll('"', "&quot;");
}

document.querySelectorAll(".tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById(btn.dataset.tab).classList.add("active");
  });
});

function setLoading(elId) {
  document.getElementById(elId).innerHTML = '<p class="loading">Querying platforms…</p>';
}

function statusTag(exists) {
  if (exists === true) return '<span class="tag found">FOUND</span>';
  if (exists === false) return '<span class="tag not-found">not found</span>';
  return '<span class="tag inconclusive">inconclusive</span>';
}

async function runUsername() {
  const name = document.getElementById("u-name").value.trim();
  const permutations = document.getElementById("u-permutations").checked;
  if (!name) return;
  setLoading("username-result");
  const res = await fetch(`${API}/api/username/${encodeURIComponent(name)}?permutations=${permutations}`);
  const data = await res.json();
  let rows = data.found
    .map(
      (r) =>
        `<tr><td>${esc(r.site)}</td><td>${esc(r.confidence)}</td>${permutations ? `<td>${esc(r.variant)}</td>` : ""}<td><a href="${escAttr(r.url)}" target="_blank">${esc(r.url)}</a></td></tr>`
    )
    .join("");
  const variantNote = permutations
    ? `<p class="muted">Variants checked: ${esc(data.variants_checked.join(", "))}</p>`
    : "";
  document.getElementById("username-result").innerHTML = `
    <div class="card">
      <p><strong>${data.found.length}</strong> site(s) found for <strong>${esc(data.username)}</strong>.
      <span class="muted">${Number(data.not_found_count)} not found, ${Number(data.inconclusive_count)} inconclusive.</span></p>
      ${variantNote}
      <table><tr><th>Site</th><th>Confidence</th>${permutations ? "<th>Matched as</th>" : ""}<th>URL</th></tr>${rows || `<tr><td colspan=${permutations ? 4 : 3} class='muted'>No matches.</td></tr>`}</table>
    </div>`;
}

async function runEmail() {
  const address = document.getElementById("e-address").value.trim();
  if (!address) return;
  setLoading("email-result");
  const res = await fetch(`${API}/api/email/${encodeURIComponent(address)}`);
  const data = await res.json();
  let providerRows = data.providers
    .map((p) => `<tr><td>${esc(p.provider)}</td><td>${statusTag(p.exists)}</td><td class="muted">${esc(p.note)}</td></tr>`)
    .join("");
  document.getElementById("email-result").innerHTML = `
    <div class="card">
      <p>Valid format: <strong>${esc(data.valid_format)}</strong> · Has MX: <strong>${esc(data.has_mx)}</strong></p>
      <p>Breaches: <strong>${esc(data.breaches.join(", ") || "none")}</strong> <span class="muted">${esc(data.breach_check_note)}</span></p>
      <table><tr><th>Provider</th><th>Status</th><th>Note</th></tr>${providerRows}</table>
    </div>`;
}

async function runPhone() {
  const number = document.getElementById("ph-number").value.trim();
  const region = document.getElementById("ph-region").value.trim() || "US";
  if (!number) return;
  setLoading("phone-result");
  const res = await fetch(`${API}/api/phone/${encodeURIComponent(number)}?region=${encodeURIComponent(region)}`);
  if (!res.ok) {
    const errData = await res.json();
    document.getElementById("phone-result").innerHTML = `<p class="muted">${esc(errData.detail)}</p>`;
    return;
  }
  const d = await res.json();
  document.getElementById("phone-result").innerHTML = `
    <div class="card">
      <table>
        <tr><th>Valid</th><td>${esc(d.valid)}</td></tr>
        <tr><th>International</th><td>${esc(d.international)}</td></tr>
        <tr><th>Region</th><td>${esc(d.region)}</td></tr>
        <tr><th>Carrier</th><td>${esc(d.carrier_name)}</td></tr>
        <tr><th>Line type</th><td>${esc(d.line_type)}</td></tr>
      </table>
    </div>`;
}

async function runImage() {
  const fileInput = document.getElementById("img-file");
  if (!fileInput.files.length) return;
  setLoading("image-result");
  const form = new FormData();
  form.append("file", fileInput.files[0]);
  const res = await fetch(`${API}/api/image`, { method: "POST", body: form });
  const d = await res.json();
  const gpsCell = d.has_gps
    ? `${esc(d.latitude)}, ${esc(d.longitude)} — <a href="${escAttr(d.maps_url)}" target="_blank">view map</a>`
    : "none";
  const links = Object.entries(d.reverse_search_links)
    .filter(([k]) => k !== "note")
    .map(([k, v]) => `<a href="${escAttr(v)}" target="_blank">${esc(k)}</a>`)
    .join(" · ");
  document.getElementById("image-result").innerHTML = `
    <div class="card">
      <table>
        <tr><th>Camera</th><td>${esc(`${d.camera_make} ${d.camera_model}`.trim())}</td></tr>
        <tr><th>Captured</th><td>${esc(d.datetime_original || "unknown")}</td></tr>
        <tr><th>GPS</th><td>${gpsCell}</td></tr>
      </table>
      <p class="muted">Reverse image search (manual upload required): ${links}</p>
    </div>`;
}

async function runProfile() {
  const params = buildProfileParams();
  if (!params) return;
  setLoading("profile-result");
  const res = await fetch(`${API}/api/profile?${params}`);
  const d = await res.json();
  document.getElementById("profile-result").innerHTML = `<div class="card"><pre>${esc(JSON.stringify(d.summary, null, 2))}</pre></div>`;
}

function buildProfileParams() {
  const username = document.getElementById("p-username").value.trim();
  const email = document.getElementById("p-email").value.trim();
  const phone = document.getElementById("p-phone").value.trim();
  if (!username && !email && !phone) return null;
  const p = new URLSearchParams();
  if (username) p.set("username", username);
  if (email) p.set("email", email);
  if (phone) p.set("phone", phone);
  return p.toString();
}

async function exportProfile(fmt) {
  const params = buildProfileParams();
  if (!params) return;
  window.open(`${API}/api/profile/export?fmt=${encodeURIComponent(fmt)}&${params}`, "_blank");
}

const NODE_COLORS = {
  target: "#4fd1c5",
  identifier: "#f6ad55",
  finding: "#68a0e6",
};

const NODE_RADIUS = { target: 10, identifier: 8, finding: 6 };

// Single mutable graph simulation, driven by requestAnimationFrame so nodes
// can be dragged, the view panned/zoomed, and findings clicked to open.
const graphState = {
  nodes: [],
  edges: [],
  camera: { x: 0, y: 0, scale: 1 },
  dragNode: null,
  panning: false,
  lastMouse: { x: 0, y: 0 },
  rafId: null,
};

function screenToGraph(canvas, sx, sy) {
  const rect = canvas.getBoundingClientRect();
  const scaleX = canvas.width / rect.width;
  const scaleY = canvas.height / rect.height;
  const cx = (sx - rect.left) * scaleX;
  const cy = (sy - rect.top) * scaleY;
  const { camera } = graphState;
  return { x: (cx - camera.x) / camera.scale, y: (cy - camera.y) / camera.scale };
}

function nodeAt(gx, gy) {
  for (let i = graphState.nodes.length - 1; i >= 0; i--) {
    const n = graphState.nodes[i];
    const r = (NODE_RADIUS[n.type] || 6) + 4;
    if ((n.x - gx) ** 2 + (n.y - gy) ** 2 <= r * r) return n;
  }
  return null;
}

function stepPhysics(width, height) {
  const { nodes, edges } = graphState;
  for (let i = 0; i < nodes.length; i++) {
    for (let j = i + 1; j < nodes.length; j++) {
      const a = nodes[i];
      const b = nodes[j];
      let dx = a.x - b.x;
      let dy = a.y - b.y;
      const dist2 = dx * dx + dy * dy || 0.01;
      const force = 2200 / dist2;
      const dist = Math.sqrt(dist2);
      dx /= dist;
      dy /= dist;
      if (a !== graphState.dragNode) {
        a.vx += dx * force;
        a.vy += dy * force;
      }
      if (b !== graphState.dragNode) {
        b.vx -= dx * force;
        b.vy -= dy * force;
      }
    }
  }
  edges.forEach((e) => {
    const a = e._a;
    const b = e._b;
    if (!a || !b) return;
    const dx = b.x - a.x;
    const dy = b.y - a.y;
    const dist = Math.sqrt(dx * dx + dy * dy) || 0.01;
    const force = (dist - 90) * 0.02;
    const fx = (dx / dist) * force;
    const fy = (dy / dist) * force;
    if (a !== graphState.dragNode) {
      a.vx += fx;
      a.vy += fy;
    }
    if (b !== graphState.dragNode) {
      b.vx -= fx;
      b.vy -= fy;
    }
  });
  nodes.forEach((n) => {
    if (n === graphState.dragNode) return;
    n.vx += (width / 2 - n.x) * 0.001;
    n.vy += (height / 2 - n.y) * 0.001;
    n.vx *= 0.82;
    n.vy *= 0.82;
    n.x += n.vx;
    n.y += n.vy;
  });
}

function drawFrame() {
  const canvas = document.getElementById("graph-canvas");
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  const { width, height } = canvas;
  const { camera, nodes, edges } = graphState;

  stepPhysics(width, height);

  ctx.clearRect(0, 0, width, height);
  ctx.save();
  ctx.translate(camera.x, camera.y);
  ctx.scale(camera.scale, camera.scale);

  ctx.strokeStyle = "#2a2f3a";
  ctx.lineWidth = 1;
  edges.forEach((e) => {
    if (!e._a || !e._b) return;
    ctx.beginPath();
    ctx.moveTo(e._a.x, e._a.y);
    ctx.lineTo(e._b.x, e._b.y);
    ctx.stroke();
  });

  nodes.forEach((n) => {
    const radius = NODE_RADIUS[n.type] || 6;
    ctx.beginPath();
    ctx.arc(n.x, n.y, radius, 0, Math.PI * 2);
    ctx.fillStyle = NODE_COLORS[n.type] || "#8b93a1";
    ctx.fill();
    if (n === graphState.hoverNode) {
      ctx.lineWidth = 2;
      ctx.strokeStyle = "#e6e8eb";
      ctx.stroke();
    }

    ctx.fillStyle = "#e6e8eb";
    ctx.font = "11px -apple-system, sans-serif";
    ctx.fillText(n.label, n.x + radius + 4, n.y + 4);
  });

  ctx.restore();
  graphState.rafId = requestAnimationFrame(drawFrame);
}

function initGraphInteraction() {
  const canvas = document.getElementById("graph-canvas");
  const tooltip = document.getElementById("graph-tooltip");
  if (canvas.dataset.wired) return;
  canvas.dataset.wired = "1";

  canvas.addEventListener("mousedown", (ev) => {
    const g = screenToGraph(canvas, ev.clientX, ev.clientY);
    const hit = nodeAt(g.x, g.y);
    if (hit) {
      graphState.dragNode = hit;
      graphState.dragMoved = false;
    } else {
      graphState.panning = true;
    }
    graphState.lastMouse = { x: ev.clientX, y: ev.clientY };
  });

  window.addEventListener("mousemove", (ev) => {
    const rect = canvas.getBoundingClientRect();
    const inside = ev.clientX >= rect.left && ev.clientX <= rect.right && ev.clientY >= rect.top && ev.clientY <= rect.bottom;

    if (graphState.dragNode) {
      const g = screenToGraph(canvas, ev.clientX, ev.clientY);
      graphState.dragNode.x = g.x;
      graphState.dragNode.y = g.y;
      graphState.dragNode.vx = 0;
      graphState.dragNode.vy = 0;
      graphState.dragMoved = true;
      tooltip.style.display = "none";
    } else if (graphState.panning) {
      const dx = ev.clientX - graphState.lastMouse.x;
      const dy = ev.clientY - graphState.lastMouse.y;
      graphState.camera.x += dx;
      graphState.camera.y += dy;
      graphState.lastMouse = { x: ev.clientX, y: ev.clientY };
      tooltip.style.display = "none";
    } else if (inside) {
      const g = screenToGraph(canvas, ev.clientX, ev.clientY);
      const hit = nodeAt(g.x, g.y);
      graphState.hoverNode = hit;
      if (hit) {
        tooltip.style.display = "block";
        tooltip.style.left = `${ev.clientX - rect.left + 12}px`;
        tooltip.style.top = `${ev.clientY - rect.top + 12}px`;
        tooltip.innerHTML = hit.url ? `${esc(hit.label)}<br><span class="muted">${esc(hit.url)}</span>` : esc(hit.label);
      } else {
        tooltip.style.display = "none";
      }
    }
  });

  window.addEventListener("mouseup", () => {
    if (graphState.dragNode && !graphState.dragMoved && graphState.dragNode.url) {
      window.open(graphState.dragNode.url, "_blank");
    }
    graphState.dragNode = null;
    graphState.panning = false;
  });

  canvas.addEventListener("wheel", (ev) => {
    ev.preventDefault();
    const { camera } = graphState;
    const rect = canvas.getBoundingClientRect();
    const mx = (ev.clientX - rect.left) * (canvas.width / rect.width);
    const my = (ev.clientY - rect.top) * (canvas.height / rect.height);
    const factor = ev.deltaY < 0 ? 1.1 : 0.9;
    const newScale = Math.min(3, Math.max(0.3, camera.scale * factor));
    camera.x = mx - ((mx - camera.x) / camera.scale) * newScale;
    camera.y = my - ((my - camera.y) / camera.scale) * newScale;
    camera.scale = newScale;
  }, { passive: false });
}

async function runGraph() {
  const username = document.getElementById("g-username").value.trim();
  const email = document.getElementById("g-email").value.trim();
  const phone = document.getElementById("g-phone").value.trim();
  if (!username && !email && !phone) return;
  const p = new URLSearchParams();
  if (username) p.set("username", username);
  if (email) p.set("email", email);
  if (phone) p.set("phone", phone);

  const res = await fetch(`${API}/api/profile/graph?${p.toString()}`);
  const data = await res.json();

  const canvas = document.getElementById("graph-canvas");
  const nodes = data.nodes.map((n, i) => {
    const angle = (i / data.nodes.length) * Math.PI * 2;
    return {
      ...n,
      x: canvas.width / 2 + Math.cos(angle) * 150,
      y: canvas.height / 2 + Math.sin(angle) * 150,
      vx: 0,
      vy: 0,
    };
  });
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const edges = data.edges.map((e) => ({ ...e, _a: byId.get(e.source), _b: byId.get(e.target) }));

  graphState.nodes = nodes;
  graphState.edges = edges;
  graphState.camera = { x: 0, y: 0, scale: 1 };
  graphState.dragNode = null;
  graphState.hoverNode = null;

  initGraphInteraction();
  if (graphState.rafId) cancelAnimationFrame(graphState.rafId);
  drawFrame();
}

async function loadHistory() {
  setLoading("history-result");
  const res = await fetch(`${API}/api/history`);
  const data = await res.json();
  const rows = data
    .map(
      (h) =>
        `<tr><td>${esc(h.target_type)}</td><td>${esc(h.target)}</td><td>${esc(h.scanned_at)}</td><td>${Number(h.hit_count)}</td></tr>`
    )
    .join("");
  document.getElementById("history-result").innerHTML = `
    <div class="card">
      <table><tr><th>Type</th><th>Target</th><th>Scanned</th><th>Hits</th></tr>${rows || "<tr><td colspan=4 class='muted'>No scans cached yet.</td></tr>"}</table>
    </div>`;
}
