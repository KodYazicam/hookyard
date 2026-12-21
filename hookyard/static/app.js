const listEl = document.getElementById("list");
const detailEl = document.getElementById("detail");
const binEl = document.getElementById("bin");
const urlEl = document.getElementById("url");
const searchEl = document.getElementById("search");
const methodEl = document.getElementById("method");
const emptyEl = document.getElementById("empty");
const pinEl = document.getElementById("pin");
const feedEl = document.getElementById("feed");

// The inspector can be served under a path prefix (an ASGI root_path from a
// mount or a reverse proxy). Every URL this page builds must carry it, or the
// browser addresses the parent application instead. The server injects it into
// the meta tag; the plain deployment gets an empty prefix.
const ROOT = (
  (document.querySelector('meta[name="hookyard-root"]') || {}).content || ""
).replace(/\/+$/, "");

function rooted(path) {
  return ROOT + path;
}

const LIST_PAGE = 100;
const LIST_MAX = 500;

let selectedId = null;
let selectedPreset = null;
let presets = [];
let pinnedBins = new Set();
let currentItems = [];
let searchTimer = 0;
let loadSeq = 0;
let detailSeq = 0;
let listLimit = LIST_PAGE;
let currentBin = null;

function binId() {
  return binEl.value.trim() || "demo";
}

function authHeaders() {
  const params = new URLSearchParams(location.search);
  const token = params.get("token");
  return token ? { Authorization: `Bearer ${token}` } : {};
}

function wsUrl() {
  const proto = location.protocol === "https:" ? "wss" : "ws";
  const params = new URLSearchParams(location.search);
  const token = params.get("token");
  const q = token ? `?token=${encodeURIComponent(token)}` : "";
  return `${proto}://${location.host}${ROOT}/ws${q}`;
}

function refreshUrl() {
  urlEl.textContent = `${location.origin}${ROOT}/b/${binId()}`;
}

function formatTime(seconds) {
  const date = new Date(seconds * 1000);
  const now = new Date();
  if (date.toDateString() === now.toDateString()) {
    return date.toLocaleTimeString();
  }
  const options = { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" };
  if (date.getFullYear() !== now.getFullYear()) options.year = "numeric";
  return date.toLocaleString([], options);
}

function setFeed(state, label) {
  if (!feedEl) return;
  feedEl.className = `feed ${state}`.trim();
  feedEl.textContent = label;
}

function updatePinButton() {
  const pinned = pinnedBins.has(binId());
  pinEl.textContent = pinned ? "Pinned" : "Pin";
  pinEl.classList.toggle("active", pinned);
  pinEl.title = pinned
    ? "Retention keeps this bin (click to unpin)"
    : "Protect this bin from retention";
}

async function loadPins() {
  try {
    const res = await fetch(rooted("/api/bins"), { headers: authHeaders() });
    if (!res.ok) return;
    const data = await res.json();
    pinnedBins = new Set(Array.isArray(data.pinned) ? data.pinned : []);
    const datalist = document.getElementById("bins");
    if (datalist) {
      datalist.replaceChildren();
      for (const bin of Array.isArray(data.bins) ? data.bins : []) {
        const option = document.createElement("option");
        option.value = bin;
        datalist.appendChild(option);
      }
    }
  } catch {
    pinnedBins = new Set();
  }
  updatePinButton();
}

function resetDetail() {
  // Any detail fetch still in flight belongs to the old selection.
  detailSeq += 1;
  selectedId = null;
  selectedPreset = null;
  detailEl.innerHTML = '<p class="empty">Waiting for webhooks…</p>';
}

function filterQuery() {
  const params = new URLSearchParams();
  const q = searchEl.value.trim();
  if (q) params.set("q", q);
  if (methodEl.value) params.set("method", methodEl.value);
  params.set("limit", String(listLimit));
  // The list only renders metadata; do not transfer payload bodies.
  params.set("include_body", "false");
  return `?${params.toString()}`;
}

async function loadBin() {
  refreshUrl();
  const bin = binId();
  if (bin !== currentBin) {
    // The detail pane, replay target, and diff picker all belong to the
    // previously selected request; never carry them into another bin.
    currentBin = bin;
    listLimit = LIST_PAGE;
    resetDetail();
    updatePinButton();
  }
  const seq = ++loadSeq;
  try {
    const created = await fetch(rooted("/api/bins"), {
      method: "POST",
      headers: { "content-type": "application/json", ...authHeaders() },
      body: JSON.stringify({ id: binId() }),
    });
    if (!created.ok) throw new Error(`create bin: HTTP ${created.status}`);
    loadPins();
    const res = await fetch(
      rooted(`/api/bins/${encodeURIComponent(binId())}${filterQuery()}`),
      { headers: authHeaders() },
    );
    if (seq !== loadSeq) return;
    if (!res.ok) throw new Error(`list requests: HTTP ${res.status}`);
    const data = await res.json();
    renderList(data.requests || []);
  } catch (error) {
    if (seq !== loadSeq) return;
    currentItems = [];
    listEl.replaceChildren();
    emptyEl.hidden = false;
    emptyEl.textContent = `Cannot load this bin: ${error.message}`;
  }
}

function renderList(items) {
  currentItems = items;
  listEl.replaceChildren();
  for (const item of items) {
    const li = document.createElement("li");
    const method = document.createElement("span");
    method.className = "method";
    method.textContent = item.method;
    const path = document.createTextNode(
      item.path + (item.query ? `?${item.query}` : ""),
    );
    const meta = document.createElement("div");
    meta.className = "meta";
    meta.textContent = formatTime(item.created_at);
    li.append(method, path, meta);
    if (item.id === selectedId) li.classList.add("active");
    li.onclick = () => {
      selectedId = item.id;
      for (const row of listEl.children) row.classList.toggle("active", row === li);
      show(item.id);
    };
    listEl.appendChild(li);
  }
  if (items.length >= listLimit && listLimit < LIST_MAX) {
    const more = document.createElement("li");
    more.className = "more";
    const button = document.createElement("button");
    button.type = "button";
    button.className = "ghost";
    button.textContent = `Load ${Math.min(LIST_PAGE, LIST_MAX - listLimit)} more`;
    button.onclick = () => {
      listLimit = Math.min(listLimit + LIST_PAGE, LIST_MAX);
      loadBin();
    };
    more.appendChild(button);
    listEl.appendChild(more);
  }
  const filtering = Boolean(searchEl.value.trim() || methodEl.value);
  emptyEl.hidden = items.length > 0;
  emptyEl.textContent = filtering
    ? "No requests match your filters."
    : "No requests yet. POST a webhook to the catch URL.";
}

async function show(id) {
  const seq = ++detailSeq;
  selectedId = id;
  selectedPreset = null;
  let item;
  try {
    const res = await fetch(
      rooted(`/api/bins/${encodeURIComponent(binId())}/${encodeURIComponent(id)}`),
      { headers: authHeaders() },
    );
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    item = await res.json();
  } catch (error) {
    if (seq !== detailSeq) return;
    detailEl.replaceChildren();
    const message = document.createElement("p");
    message.className = "error";
    message.textContent = `Cannot load request ${id}: ${error.message}`;
    detailEl.appendChild(message);
    return;
  }
  // The bin or the selection changed while the fetch was in flight.
  if (seq !== detailSeq) return;
  const sigs = Object.entries(item.signatures || {})
    .map(([k, v]) => `<span class="sig ${v ? "ok" : "bad"}">${escapeHtml(k)}: ${v ? "valid" : "invalid"}</span>`)
    .join("");
  const headers = Object.entries(item.headers)
    .map(([k, v]) => `${k}: ${v}`)
    .join("\n");
  detailEl.innerHTML = `
    <h2></h2>
    <p class="meta"></p>
    <div class="sigs">${sigs}</div>
    <div class="row">
      <button id="copy-curl" class="ghost small" type="button">Copy as cURL</button>
      <button id="delete-request" class="ghost small" type="button">Delete request</button>
    </div>
    <h3>Compare</h3>
    <div class="row">
      <select id="diff-target" aria-label="Compare with request" style="flex:1"></select>
      <button id="diff" class="ghost">Diff</button>
    </div>
    <pre id="diff-out"></pre>
    <h3>Headers</h3>
    <pre class="headers"></pre>
    <h3>Body</h3>
    <pre class="body"></pre>
    <h3>Replay</h3>
    <div class="row">
      <select id="preset" aria-label="Replay preset" style="flex:1">
        <option value="">Custom target</option>
      </select>
    </div>
    <div class="row">
      <input id="target" placeholder="http://127.0.0.1:3000/webhook" style="flex:1">
      <button id="replay">Replay</button>
    </div>
    <p id="openapi-note" class="hint"></p>
    <pre id="replay-out"></pre>
  `;
  const label = `${item.method} ${item.path}${item.query ? `?${item.query}` : ""}`;
  detailEl.querySelector("h2").textContent = label;
  detailEl.querySelector(".meta").textContent = `${item.id} · ${item.size} bytes · ${item.remote}`;
  detailEl.querySelector(".headers").textContent = headers;
  detailEl.querySelector(".body").textContent = item.pretty || item.body || "";
  renderPresets();
  renderDiffOptions(id);
  document.getElementById("copy-curl").onclick = async () => {
    const button = document.getElementById("copy-curl");
    const target = document.getElementById("target").value.trim();
    const params = new URLSearchParams();
    if (target) params.set("target", target);
    const query = params.toString();
    try {
      const res = await fetch(
        rooted(`/api/bins/${encodeURIComponent(binId())}/${encodeURIComponent(id)}/curl${query ? `?${query}` : ""}`),
        { headers: authHeaders() },
      );
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      await navigator.clipboard.writeText(data.curl);
      button.textContent = "Copied";
    } catch (error) {
      button.textContent = "Copy failed";
      button.title = error.message;
    }
    setTimeout(() => {
      button.textContent = "Copy as cURL";
    }, 1500);
  };
  document.getElementById("delete-request").onclick = async () => {
    if (!window.confirm(`Delete request ${id}? This cannot be undone.`)) return;
    try {
      const res = await fetch(
        rooted(`/api/bins/${encodeURIComponent(binId())}/${encodeURIComponent(id)}`),
        { method: "DELETE", headers: authHeaders() },
      );
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      resetDetail();
      await loadBin();
    } catch (error) {
      emptyEl.hidden = false;
      emptyEl.textContent = `Cannot delete this request: ${error.message}`;
    }
  };
  document.getElementById("replay").onclick = async () => {
    const out = document.getElementById("replay-out");
    const target = document.getElementById("target").value;
    const body = selectedPreset ? { preset: selectedPreset } : { target };
    out.classList.remove("error");
    out.textContent = "Replaying…";
    try {
      const res = await fetch(
        rooted(`/api/bins/${encodeURIComponent(binId())}/${encodeURIComponent(id)}/replay`),
        {
          method: "POST",
          headers: { "content-type": "application/json", ...authHeaders() },
          body: JSON.stringify(body),
        },
      );
      const data = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
      out.textContent = JSON.stringify(data, null, 2);
      if (!res.ok) out.classList.add("error");
    } catch (error) {
      out.textContent = `Replay failed: ${error.message}`;
      out.classList.add("error");
    }
  };
  suggestOpenApi(id);
}

function renderPresets() {
  const select = document.getElementById("preset");
  const targetEl = document.getElementById("target");
  if (!select || !targetEl) return;
  for (const preset of presets) {
    const option = document.createElement("option");
    option.value = preset.name;
    option.textContent = preset.sign
      ? `${preset.name} · signed: ${preset.sign}`
      : preset.name;
    select.appendChild(option);
  }
  select.hidden = presets.length === 0;
  select.onchange = () => {
    const preset = presets.find((entry) => entry.name === select.value);
    if (!preset) {
      selectedPreset = null;
      return;
    }
    selectedPreset = preset.name;
    targetEl.value = preset.target;
  };
  targetEl.oninput = () => {
    if (!selectedPreset) return;
    selectedPreset = null;
    select.value = "";
  };
}

async function loadPresets() {
  try {
    const res = await fetch(rooted("/api/presets"), { headers: authHeaders() });
    if (!res.ok) return;
    const data = await res.json();
    presets = Array.isArray(data.presets) ? data.presets : [];
  } catch {
    presets = [];
  }
}

function renderDiffOptions(id) {
  const select = document.getElementById("diff-target");
  const button = document.getElementById("diff");
  if (!select || !button) return;
  for (const item of currentItems) {
    if (item.id === id) continue;
    const option = document.createElement("option");
    option.value = item.id;
    option.textContent = `${item.method} ${item.path} · ${formatTime(item.created_at)}`;
    select.appendChild(option);
  }
  button.disabled = select.options.length === 0;
  if (select.options.length === 0) {
    const option = document.createElement("option");
    option.value = "";
    option.textContent = "No other requests to compare";
    select.appendChild(option);
  }
  button.onclick = async () => {
    if (!select.value) return;
    const out = document.getElementById("diff-out");
    out.classList.remove("error");
    try {
      const res = await fetch(
        rooted(`/api/bins/${encodeURIComponent(binId())}/diff?left=${encodeURIComponent(id)}&right=${encodeURIComponent(select.value)}`),
        { headers: authHeaders() },
      );
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      out.textContent = JSON.stringify(await res.json(), null, 2);
    } catch (error) {
      out.textContent = `Diff failed: ${error.message}`;
      out.classList.add("error");
    }
  };
}

async function suggestOpenApi(id) {
  let data;
  try {
    const res = await fetch(
      rooted(`/api/bins/${encodeURIComponent(binId())}/${encodeURIComponent(id)}/openapi`),
      { headers: authHeaders() },
    );
    if (!res.ok) return;
    data = await res.json();
  } catch {
    return;
  }
  if (selectedId !== id || !data.matched) return;
  const targetEl = document.getElementById("target");
  const noteEl = document.getElementById("openapi-note");
  if (!targetEl || !noteEl) return;
  const op = data.operation || {};
  noteEl.textContent = `OpenAPI: ${op.operation_id || `${op.method} ${op.path}`}`;
  if (!targetEl.value && data.target) targetEl.value = data.target;
}

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (c) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  }[c]));
}

document.getElementById("create").onclick = () => {
  selectedId = null;
  selectedPreset = null;
  loadBin();
};
pinEl.onclick = async () => {
  const bin = binId();
  const pinned = !pinnedBins.has(bin);
  let errorMessage = "";
  try {
    const res = await fetch(rooted(`/api/bins/${encodeURIComponent(bin)}/pin`), {
      method: "PUT",
      headers: { "content-type": "application/json", ...authHeaders() },
      body: JSON.stringify({ pinned }),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    if (data.pinned) pinnedBins.add(bin);
    else pinnedBins.delete(bin);
  } catch (error) {
    errorMessage = `Pin failed: ${error.message}`;
  }
  updatePinButton();
  if (errorMessage) pinEl.title = errorMessage;
};
binEl.addEventListener("input", updatePinButton);
document.getElementById("clear").onclick = async () => {
  if (!window.confirm(`Clear every request in bin "${binId()}"? This cannot be undone.`)) {
    return;
  }
  try {
    const res = await fetch(rooted(`/api/bins/${encodeURIComponent(binId())}`), {
      method: "DELETE",
      headers: authHeaders(),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    resetDetail();
    await loadBin();
  } catch (error) {
    emptyEl.hidden = false;
    emptyEl.textContent = `Cannot clear this bin: ${error.message}`;
  }
};

document.getElementById("remove").onclick = async () => {
  const bin = binId();
  if (!window.confirm(`Remove bin "${bin}" and its pin? This cannot be undone.`)) {
    return;
  }
  try {
    const res = await fetch(rooted(`/api/bins/${encodeURIComponent(bin)}?purge=true`), {
      method: "DELETE",
      headers: authHeaders(),
    });
    if (!res.ok && res.status !== 404) throw new Error(`HTTP ${res.status}`);
    pinnedBins.delete(bin);
    updatePinButton();
    resetDetail();
    currentItems = [];
    listEl.replaceChildren();
    emptyEl.hidden = false;
    emptyEl.textContent = "Bin removed. Open a bin to start again.";
    await loadPins();
  } catch (error) {
    emptyEl.hidden = false;
    emptyEl.textContent = `Cannot remove this bin: ${error.message}`;
  }
};

function downloadFile(name, content, type) {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  document.body.appendChild(link);
  link.click();
  link.remove();
  // Give the browser a moment to start the download before dropping the blob.
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

document.getElementById("export").onclick = async () => {
  const bin = binId();
  try {
    const res = await fetch(rooted(`/api/bins/${encodeURIComponent(bin)}/export`), {
      headers: authHeaders(),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    downloadFile(`${bin}.json`, JSON.stringify(data, null, 2), "application/json");
  } catch (error) {
    emptyEl.hidden = false;
    emptyEl.textContent = `Cannot export this bin: ${error.message}`;
  }
};

document.getElementById("share").onclick = async () => {
  const bin = binId();
  try {
    const res = await fetch(rooted(`/api/bins/${encodeURIComponent(bin)}/share`), {
      headers: authHeaders(),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    downloadFile(`${bin}.html`, await res.text(), "text/html");
  } catch (error) {
    emptyEl.hidden = false;
    emptyEl.textContent = `Cannot share this bin: ${error.message}`;
  }
};

const importFileEl = document.getElementById("import-file");
document.getElementById("import").onclick = () => importFileEl.click();
importFileEl.onchange = async () => {
  const file = importFileEl.files[0];
  importFileEl.value = "";
  if (!file) return;
  const text = await file.text();
  let archiveDocument;
  try {
    archiveDocument = JSON.parse(text);
  } catch (error) {
    if (!text.trimStart().startsWith("<")) {
      emptyEl.hidden = false;
      emptyEl.textContent = `Cannot read this archive: ${error.message}`;
      return;
    }
    // An HTML share snapshot embeds its archive; the API extracts it.
    archiveDocument = text;
  }
  const send = (rename) =>
    fetch(rooted(`/api/bins/import?rename=${rename}`), {
      method: "POST",
      headers: { "content-type": "application/json", ...authHeaders() },
      body: JSON.stringify(archiveDocument),
    });
  try {
    let res = await send(false);
    let data = await res.json();
    if (!res.ok && String(data.error || "").includes("already exists")) {
      if (!window.confirm(`${data.error}\n\nImport it under a new name?`)) return;
      res = await send(true);
      data = await res.json();
    }
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    binEl.value = data.bin;
    await loadBin();
  } catch (error) {
    emptyEl.hidden = false;
    emptyEl.textContent = `Cannot import this archive: ${error.message}`;
  }
};

searchEl.addEventListener("input", () => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(() => {
    listLimit = LIST_PAGE;
    loadBin();
  }, 200);
});
methodEl.addEventListener("change", () => {
  listLimit = LIST_PAGE;
  loadBin();
});

let ws = null;
let reconnectDelay = 1000;
let reconnectTimer = 0;
let connectedBefore = false;

function connectFeed() {
  clearTimeout(reconnectTimer);
  setFeed("", "connecting…");
  ws = new WebSocket(wsUrl());
  ws.onopen = () => {
    reconnectDelay = 1000;
    setFeed("live", "live");
    // Catch up on requests that arrived while the feed was down.
    if (connectedBefore) loadBin();
    connectedBefore = true;
  };
  ws.onmessage = (ev) => {
    let msg;
    try {
      msg = JSON.parse(ev.data);
    } catch {
      return;
    }
    if (msg.type === "request" && msg.record && msg.record.bin_id === binId()) loadBin();
  };
  ws.onclose = async (event) => {
    if (event.code === 1008) {
      // Policy rejection: a missing or wrong token cannot fix itself.
      setFeed("down", "feed rejected (check token)");
      return;
    }
    // A rejected handshake (bad token or origin) is an HTTP 403, which the
    // browser reports as an abnormal 1006 close. Probe the API once to tell a
    // rejected credential from a transient outage instead of retrying forever.
    try {
      const res = await fetch(rooted("/api/bins"), { headers: authHeaders() });
      if (res.status === 401) {
        setFeed("down", "feed rejected (check token)");
        return;
      }
    } catch {
      // The inspector is unreachable: fall through and keep reconnecting.
    }
    setFeed("down", "reconnecting…");
    reconnectTimer = setTimeout(connectFeed, reconnectDelay);
    reconnectDelay = Math.min(reconnectDelay * 2, 15000);
  };
}

document.getElementById("copy").onclick = async () => {
  const button = document.getElementById("copy");
  try {
    await navigator.clipboard.writeText(urlEl.textContent);
    button.textContent = "Copied";
  } catch {
    button.textContent = "Copy failed";
  }
  setTimeout(() => {
    button.textContent = "Copy";
  }, 1500);
};

async function init() {
  await loadPresets();
  refreshUrl();
  await loadBin();
  connectFeed();
}

init();
