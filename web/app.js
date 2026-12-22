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

function showError(elId, message) {
  document.getElementById(elId).innerHTML = `<p class="muted">${esc(message)}</p>`;
}

// Fetch JSON, or show the server's error message in elId and return null.
async function getJson(url, elId, options) {
  try {
    const res = await fetch(url, options);
    const data = await res.json();
    if (res.ok) return data;
    showError(elId, typeof data.detail === "string" ? data.detail : "The request was rejected.");
  } catch {
    showError(elId, "The scan failed. Check that the server is still running.");
  }
  return null;
}

function breachTable(details) {
  if (!details.length) return "";
  const rows = details
    .map((b) => `<tr><td>${esc(b.name)}</td><td>${esc(b.year)}</td><td>${esc(b.data.join(", ") || "not listed")}</td></tr>`)
    .join("");
  return `<table><tr><th>Breach</th><th>Year</th><th>Data types exposed</th></tr>${rows}</table>`;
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
  const data = await getJson(`${API}/api/username/${encodeURIComponent(name)}?permutations=${permutations}`, "username-result");
  if (!data) return;
  let rows = data.found
    .map(
      (r) =>
        `<tr><td>${esc(r.site)}</td><td>${esc(r.confidence)}</td>${permutations ? `<td>${esc(r.variant)}</td>` : ""}<td><a href="${escAttr(r.url)}" target="_blank" rel="noopener noreferrer">${esc(r.url)}</a></td></tr>`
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
  const data = await getJson(`${API}/api/email/${encodeURIComponent(address)}`, "email-result");
  if (!data) return;
  let providerRows = data.providers
    .map((p) => `<tr><td>${esc(p.provider)}</td><td>${statusTag(p.exists)}</td><td class="muted">${esc(p.note)}</td></tr>`)
    .join("");
  document.getElementById("email-result").innerHTML = `
    <div class="card">
      <p>Valid format: <strong>${esc(data.valid_format)}</strong> · Has MX: <strong>${esc(data.has_mx)}</strong></p>
      <p>Breaches: <strong>${data.breach_details.length}</strong> <span class="muted">${esc(data.breach_check_note)}</span></p>
      ${breachTable(data.breach_details)}
      <table><tr><th>Provider</th><th>Status</th><th>Note</th></tr>${providerRows}</table>
    </div>`;
}

const LEAK_KINDS = { breach: "Breach", infostealer: "Malware log", ransomware: "Ransomware site" };

function exposureTable(exposures) {
  const rows = exposures
    .map((e) => `<tr><td>${esc(e.date || "unknown")}</td><td>${esc(LEAK_KINDS[e.kind] || e.kind)}</td><td>${e.target ? `${esc(e.target)}: ` : ""}${esc(e.title)}${e.name_only ? ' <span class="tag inconclusive">name match only</span>' : ""}</td><td>${esc(e.detail)}</td><td>${esc(e.source)}</td></tr>`)
    .join("");
  return `<table class="exposures"><tr><th>Date</th><th>Kind</th><th>Finding</th><th>Detail</th><th>Source</th></tr>${rows}</table>`;
}

function leakReportHtml(d) {
  const failed = d.sources.filter((s) => !s.ok);
  const summary = d.exposures.length
    ? `<strong>${d.exposures.length}</strong> exposure(s) for <strong>${esc(d.target)}</strong>`
    : `Nothing found for <strong>${esc(d.target)}</strong>${failed.length ? " in the sources that answered" : ""}`;
  const notes = failed.map((s) => `<p class="muted">${esc(s.name)} not checked: ${esc(s.note)}</p>`).join("");
  return `<p>${summary} <span class="muted">(${esc(d.target_type)}; checked ${esc(d.sources.filter((s) => s.ok).map((s) => s.name).join(", ") || "nothing")})</span></p>${notes}${d.exposures.length ? exposureTable(d.exposures) : ""}`;
}

function leakTarget() {
  return {
    target: document.getElementById("l-target").value.trim(),
    target_type: document.getElementById("l-type").value || null,
  };
}

document.getElementById("leak-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const { target, target_type } = leakTarget();
  if (!target) return;
  setLoading("leak-result");
  const params = new URLSearchParams({ target });
  if (target_type) params.set("target_type", target_type);
  const data = await getJson(`${API}/api/leaks?${params}`, "leak-result");
  if (data) document.getElementById("leak-result").innerHTML = `<div class="card">${leakReportHtml(data)}</div>`;
});

document.getElementById("l-watch").addEventListener("click", async () => {
  const { target, target_type } = leakTarget();
  if (!target) return;
  const authorized = document.getElementById("l-authorized").checked;
  const added = await getJson(`${API}/api/watch`, "watch-message", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ target, target_type, authorized }),
  });
  if (!added) return;
  showError("watch-message", `Added ${added.target}. Check the watchlist to record what is already known.`);
  loadWatchlist();
});

document.getElementById("watch-check").addEventListener("click", async (ev) => {
  const button = ev.currentTarget;
  button.disabled = true;
  setLoading("watch-message");
  const data = await getJson(`${API}/api/watch/check`, "watch-message", { method: "POST" });
  button.disabled = false;
  if (!data) return;
  showError("watch-message", data.new ? `${data.new} new exposure(s) found.` : "No new exposures since the last check.");
  loadWatchlist();
});

document.getElementById("watch-result").addEventListener("click", async (ev) => {
  const id = ev.target.dataset.remove;
  if (!id) return;
  if (await getJson(`${API}/api/watch/${encodeURIComponent(id)}`, "watch-message", { method: "DELETE" })) loadWatchlist();
});

document.querySelector('.tab-btn[data-tab="leaks"]').addEventListener("click", loadWatchlist);

async function loadWatchlist() {
  const data = await getJson(`${API}/api/watch`, "watch-result");
  if (!data) return;
  if (!data.watches.length) {
    showError("watch-result", "Nothing on the watchlist yet.");
    return;
  }
  const rows = data.watches
    .map((w) => {
      const checked = w.last_checked ? new Date(w.last_checked).toLocaleString() : "never";
      const failed = w.failed_sources.length ? `<br><span class="muted">Not checked: ${esc(w.failed_sources.join(", "))}</span>` : "";
      return `<tr><td>${esc(w.target)}</td><td>${esc(w.target_type)}</td><td>${esc(checked)}${failed}</td><td>${w.last_checked ? Number(w.known_count) : ""}</td><td><button class="small" data-remove="${Number(w.id)}" aria-label="Remove ${escAttr(w.target)}">Remove</button></td></tr>`;
    })
    .join("");
  const alerts = data.alerts.map((a) => ({ ...a.exposure, target: a.target }));
  document.getElementById("watch-result").innerHTML = `
    <div class="card"><h3>New since monitoring began</h3>${alerts.length ? exposureTable(alerts) : '<p class="muted">No new exposures. The first check of a target only records what is already known.</p>'}</div>
    <div class="card"><h3>Watched targets</h3><table><tr><th>Target</th><th>Type</th><th>Last checked</th><th>Known exposures</th><th></th></tr>${rows}</table></div>`;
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
    ? `${esc(d.latitude)}, ${esc(d.longitude)} — <a href="${escAttr(d.maps_url)}" target="_blank" rel="noopener noreferrer">view map</a>`
    : "none";
  const links = Object.entries(d.reverse_search_links)
    .filter(([k]) => k !== "note")
    .map(([k, v]) => `<a href="${escAttr(v)}" target="_blank" rel="noopener noreferrer">${esc(k)}</a>`)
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
  const d = await getJson(`${API}/api/profile?${params}`, "profile-result");
  if (!d) return;
  showGraph(d.graph);

  const cards = [];
  const card = (title, body) => cards.push(`<div class="card"><h3>${title}</h3>${body}</div>`);
  if (d.actions.length) {
    const items = d.actions
      .map((a) => `<li><span class="tag ${escAttr(a.severity)}">${esc(a.severity)}</span> <strong>${esc(a.title)}</strong><br><span class="muted">${esc(a.detail)}</span></li>`)
      .join("");
    card("What to fix first", `<ul class="actions">${items}</ul>`);
  }
  if (d.links?.links.length) {
    const rows = d.links.links
      .map((l) => `<tr><td>${esc(l.from_site)}: ${esc(l.from_handle)}</td><td><a href="${escAttr(l.url)}" target="_blank" rel="noopener noreferrer">${esc(l.url)}</a></td><td>${l.verified ? "verified" : "self-declared"}</td></tr>`)
      .join("");
    card("Links published on profiles", `<table><tr><th>From</th><th>To</th><th>Evidence</th></tr>${rows}</table>`);
  }
  if (d.links?.details.length) {
    const rows = d.links.details
      .map((p) => `<tr><td><a href="${escAttr(p.url)}" target="_blank" rel="noopener noreferrer">${esc(p.site)}: ${esc(p.handle)}</a></td><td>${esc(p.created || "unknown")}</td><td>${esc(p.exposes.join(", ") || "nothing extra")}</td></tr>`)
      .join("");
    card("Personal data these profiles make public", `<table><tr><th>Profile</th><th>Created</th><th>Kinds of data shown</th></tr>${rows}</table>`);
  }
  if (d.email) {
    card("Email breaches", breachTable(d.email.breach_details) || `<p class="muted">${esc(d.email.valid_format ? d.email.breach_check_note : "That is not a valid email address.")}</p>`);
  }
  if (d.leaks.length) {
    card("Password-stealing malware logs", d.leaks.map(leakReportHtml).join(""));
  }
  if (d.username) {
    const rows = d.username.found
      .map((f) => `<tr><td>${esc(f.site)}</td><td><a href="${escAttr(f.url)}" target="_blank" rel="noopener noreferrer">${esc(f.url)}</a></td></tr>`)
      .join("");
    card(
      `${d.username.found.length} sites where this handle exists`,
      `<p class="muted">Not proof of the same owner. ${d.username.inconclusive.length} other sites gave no reliable answer.</p><table><tr><th>Site</th><th>Profile</th></tr>${rows}</table>`
    );
  }
  if (d.phone) {
    card("Phone", `<p>${esc(d.phone.valid ? `${d.phone.international}, ${d.phone.region}, ${d.phone.carrier_name}` : d.phone.error || "Not a valid number.")}</p>`);
  }
  document.getElementById("profile-result").innerHTML =
    `<div><button onclick="openTab('graph')">View map</button></div>${cards.join("")}`;
}

function openTab(name) {
  document.querySelector(`.tab-btn[data-tab="${name}"]`).click();
}

async function countPasswordExposures(password) {
  const digest = await crypto.subtle.digest("SHA-1", new TextEncoder().encode(password));
  const hash = [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();
  const res = await fetch(`https://api.pwnedpasswords.com/range/${hash.slice(0, 5)}`, { headers: { "Add-Padding": "true" } });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const line = (await res.text()).split("\n").find((l) => l.startsWith(hash.slice(5)));
  return line ? Number(line.split(":")[1]) : 0;
}

document.getElementById("pw-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const input = document.getElementById("pw-value");
  const password = input.value;
  if (!password) return;
  input.value = "";
  try {
    const count = await countPasswordExposures(password);
    document.getElementById("password-result").innerHTML = count
      ? `<div class="card"><span class="tag high">exposed</span> Seen ${count.toLocaleString()} times in breaches. Stop using it everywhere.</div>`
      : `<div class="card"><span class="tag found">not found</span> Not in known breaches. That does not make it a strong password.</div>`;
  } catch {
    showError("password-result", "The lookup failed. Check your connection and try again.");
  }
});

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
  target: "#e6e8eb",
  identifier: "#e6e8eb",
  finding: "#338ced",
  linked: "#00a888",
  breach: "#e76624",
};

const NODE_RADIUS = { target: 10, identifier: 8, finding: 6, linked: 7, breach: 6 };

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

  edges.forEach((e) => {
    if (!e._a || !e._b) return;
    const published = e.relation === "links to" || e.relation === "verified link";
    ctx.strokeStyle = published ? NODE_COLORS.linked : "#475063";
    ctx.lineWidth = published ? 2 : 1;
    ctx.beginPath();
    ctx.moveTo(e._a.x, e._a.y);
    ctx.lineTo(e._b.x, e._b.y);
    ctx.stroke();
  });

  nodes.forEach((n) => {
    const radius = NODE_RADIUS[n.type] || 6;
    ctx.beginPath();
    if (n.type === "breach") {
      ctx.moveTo(n.x, n.y - radius);
      ctx.lineTo(n.x + radius, n.y);
      ctx.lineTo(n.x, n.y + radius);
      ctx.lineTo(n.x - radius, n.y);
      ctx.closePath();
    } else {
      ctx.arc(n.x, n.y, radius, 0, Math.PI * 2);
    }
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
      window.open(graphState.dragNode.url, "_blank", "noopener,noreferrer");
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

  const table = document.getElementById("graph-table");
  table.innerHTML = "<summary>Scanning…</summary>";
  const data = await getJson(`${API}/api/profile/graph?${p.toString()}`, "graph-table");
  if (data) showGraph(data);
}

function showGraph(data) {
  const label = new Map(data.nodes.map((n) => [n.id, n.label]));
  const rows = data.edges
    .map((e) => `<tr><td>${esc(label.get(e.source))}</td><td>${esc(e.relation)}</td><td>${esc(label.get(e.target))}</td></tr>`)
    .join("");
  document.getElementById("graph-table").innerHTML =
    `<summary>Show the map as a table (${data.edges.length} connections)</summary><table><tr><th>From</th><th>Relation</th><th>To</th></tr>${rows}</table>`;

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
