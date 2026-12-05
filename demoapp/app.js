// SPDX-License-Identifier: Apache-2.0
// A page that calls every device API of Mestra Agent and shows what comes back. No build step, no libraries,
// no requests to anything but the agent on this machine.
"use strict";

// The agent opens this page with #mestra-agent=<base64url JSON {"api": ..., "token": ...}>. The fragment is
// never sent to a server. Keep it in sessionStorage so a reload still has it.
function readHandoff() {
  const m = /(?:^|[#&])mestra-agent=([A-Za-z0-9_-]+)/.exec(location.hash);
  if (m) {
    const b64 = m[1].replace(/-/g, "+").replace(/_/g, "/");
    const json = new TextDecoder().decode(Uint8Array.from(atob(b64), (c) => c.charCodeAt(0)));
    sessionStorage.setItem("mestra-agent", json);
    // Take the token out of the address bar and the history entry.
    history.replaceState(null, "", location.pathname + location.search);
  }
  const saved = sessionStorage.getItem("mestra-agent");
  return saved ? JSON.parse(saved) : null;
}

const handoff = (() => { try { return readHandoff(); } catch (e) { return null; } })();
const out = (id) => document.getElementById(id);

// call runs one API request and returns {status, body}. Errors are the API's {"error", "message"} JSON.
async function call(method, path, body, raw) {
  const headers = { Authorization: "Bearer " + handoff.token };
  let payload;
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    payload = JSON.stringify(body);
  }
  const res = await fetch(handoff.api + path, { method, headers, body: payload });
  if (raw && res.ok) return { status: res.status, body: await res.blob() };
  const text = await res.text();
  let parsed = text;
  try { parsed = text ? JSON.parse(text) : null; } catch (e) { /* keep the text */ }
  return { status: res.status, body: parsed };
}

function show(pre, r) {
  const ok = r.status >= 200 && r.status < 300;
  pre.className = ok ? "ok" : "fail";
  pre.textContent = r.status + (r.status === 204 ? " No Content" : "") + "\n" +
    (r.body === null || r.body === "" ? "" : typeof r.body === "string" ? r.body : JSON.stringify(r.body, null, 2));
}

// panel builds one card: a title, a note, controls and an output box. actions is a list of
// {label, run(inputs) -> Promise<{status, body}>}.
function card(title, note, fields, actions) {
  const sec = document.createElement("section");
  const h = document.createElement("h2");
  const code = document.createElement("code");
  code.textContent = title;
  h.append(code);
  const p = document.createElement("p");
  p.textContent = note;
  const row = document.createElement("div");
  row.className = "row";
  const inputs = {};
  for (const [name, placeholder, value] of fields) {
    const el = document.createElement("input");
    el.placeholder = placeholder;
    el.value = value || "";
    el.setAttribute("aria-label", placeholder);
    inputs[name] = el;
    row.append(el);
  }
  const pre = document.createElement("pre");
  const extra = document.createElement("div");
  for (const a of actions) {
    const b = document.createElement("button");
    b.textContent = a.label;
    b.addEventListener("click", async () => {
      pre.className = "";
      pre.textContent = "…";
      try {
        const vals = Object.fromEntries(Object.entries(inputs).map(([k, el]) => [k, el.value]));
        const r = await a.run(vals, extra);
        show(pre, r);
      } catch (e) {
        pre.className = "fail";
        pre.textContent = String(e);
      }
    });
    row.append(b);
  }
  sec.append(h, p, row, pre, extra);
  out("calls").append(sec);
}

if (!handoff) {
  out("handoff").textContent = "No device API address. Open this page from the agent: the address and token come in the " +
    "#mestra-agent=… part of the URL.";
} else {
  out("handoff").textContent = "Device API at " + handoff.api + " (token held in this tab only).";
  const key = "demo.note";
  const cacheOrigin = new URL(handoff.api).origin;

  card("GET /device", "Who this device is.", [], [{ label: "Get", run: () => call("GET", "/device") }]);
  card("GET /time", "The device's clock and time zone.", [], [{ label: "Get", run: () => call("GET", "/time") }]);
  card("/cache", "Media files stored on the device. Give a media URL to download it into the cache.",
    [["url", "https://… media URL", ""], ["id", "cache id (24 hex)", ""]],
    [
      { label: "List (GET)", run: () => call("GET", "/cache") },
      { label: "Download (POST)", run: (v) => call("POST", "/cache", { url: v.url }) },
      { label: "Delete (DELETE)", run: (v) => call("DELETE", "/cache/" + encodeURIComponent(v.id)) },
      {
        label: "Fetch file (GET /cache/{id}/file)",
        run: async (v, extra) => {
          const r = await call("GET", "/cache/" + encodeURIComponent(v.id) + "/file", undefined, true);
          if (r.status === 200) {
            const link = document.createElement("a");
            link.href = cacheOrigin + "/cache/" + encodeURIComponent(v.id);
            link.textContent = "token-free address, for <img src> and <video src>";
            extra.replaceChildren(link);
            return { status: 200, body: { size: r.body.size, type: r.body.type } };
          }
          return r;
        },
      },
    ]);
  card("POST /screenshot", "Takes a picture of the screen.", [], [{
    label: "Take",
    run: async (v, extra) => {
      const r = await call("POST", "/screenshot", undefined, true);
      if (r.status !== 200) return r;
      const img = document.createElement("img");
      img.alt = "Screenshot of the device's screen";
      img.src = URL.createObjectURL(r.body);
      extra.replaceChildren(img);
      return { status: 200, body: { type: r.body.type, size: r.body.size } };
    },
  }]);
  card("/volume", "The device's sound level, 0 to 100.", [["volume", "0 to 100", "30"]], [
    { label: "Get", run: () => call("GET", "/volume") },
    { label: "Set (PUT)", run: (v) => call("PUT", "/volume", { volume: Number(v.volume) }) },
  ]);
  card("/display/power", "Turns the display on or off.", [], [
    { label: "Get", run: () => call("GET", "/display/power") },
    { label: "On (PUT)", run: () => call("PUT", "/display/power", { on: true }) },
    { label: "Off (PUT)", run: () => call("PUT", "/display/power", { on: false }) },
  ]);
  card("/panel", "The display panel, when one is configured (otherwise 409 no_panel). Commands are the panel library's, for example input, brightness, powerOn.",
    [["command", "command", "input"], ["value", "value (a number or a name)", "hdmi1"]], [
      { label: "Get", run: () => call("GET", "/panel") },
      {
        label: "Run (POST)",
        run: (v) => {
          const body = { command: v.command };
          if (v.value !== "") body.value = /^-?\d+$/.test(v.value) ? Number(v.value) : v.value;
          return call("POST", "/panel", body);
        },
      },
    ]);
  card("/store/{key}", "A small key-value store that survives restarts. Key: " + key,
    [["value", "value", "hello from the demo"]], [
      { label: "Put", run: (v) => fetch(handoff.api + "/store/" + key, { method: "PUT", headers: { Authorization: "Bearer " + handoff.token }, body: v.value })
          .then(async (res) => ({ status: res.status, body: await res.text() })) },
      { label: "Get", run: () => fetch(handoff.api + "/store/" + key, { headers: { Authorization: "Bearer " + handoff.token } })
          .then(async (res) => ({ status: res.status, body: await res.text() })) },
      { label: "Delete", run: () => call("DELETE", "/store/" + key) },
    ]);
}
