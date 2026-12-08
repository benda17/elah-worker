// ELAH Monitor edge reporting: tell Monitor about an agent request the Worker saw (ELAH MONITOR follow-ups 2026-12).
//
// Standalone copy: the same code is inlined in src/index.js (Worker 8, ELAH-128), since the Worker is one pasted file.
// Agents that never run the page's JavaScript (fetchers, crawlers) and requests the Worker turns away (403 by the
// site's Controls) otherwise never reach Monitor. Each hit becomes one `edge.request` event (contract v1, source
// "edge"), signed with the site's Monitor ingest key, the same way the Gate signs its batches:
//   X-ELAH-Signature: v1=<hex HMAC-SHA256(key, timestamp + "." + body)>
//
// Needs two Worker secrets: ELAH_MONITOR_KEY (a site key from Monitor > Sites) and ELAH_SITE_ID. ELAH_MONITOR_URL
// defaults to https://monitor.elahsecurity.com. Without a key it does nothing. It never sends an IP address, a
// cookie, a query string or a full user agent: the visit id is a hash of the IP, family and day, so one agent's
// requests on one day fold into one Monitor session.
//
// Use: ctx.waitUntil(reportAgentHit(env, request, { family, basis, entrance, agent })) - never awaited on the
// visitor's path, and every failure is swallowed (Monitor being down must never break the site).

const DEFAULT_MONITOR = "https://monitor.elahsecurity.com";
const BASES = ["signed", "page_marker", "declared", "fingerprint"];

const enc = new TextEncoder();
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");

async function sha256(text) {
  return hex(await crypto.subtle.digest("SHA-256", enc.encode(text)));
}

export async function signBatch(key, timestamp, body) {
  const k = await crypto.subtle.importKey("raw", enc.encode(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return "v1=" + hex(await crypto.subtle.sign("HMAC", k, enc.encode(`${timestamp}.${body}`)));
}

export async function edgeEvent(env, request, hit, now = Date.now()) {
  const url = new URL(request.url);
  const day = new Date(now).toISOString().slice(0, 10);
  const ip = request.headers.get("cf-connecting-ip") || "";
  const visit = "e" + (await sha256(`${env.ELAH_SITE_ID}|${ip}|${hit.family}|${day}`)).slice(0, 31);
  const at = new Date(now).toISOString();
  const data = { family: hit.family, entrance: hit.entrance === "blocked" ? "blocked" : "allowed",
                 path: url.pathname.slice(0, 300) };
  if (BASES.includes(hit.basis)) data.basis = hit.basis;
  if (hit.agent) data.agent = String(hit.agent).slice(0, 80);
  const country = request.cf && request.cf.country;
  if (/^[A-Z]{2}$/.test(country || "")) data.country = country;
  return { v: 1, event_id: (await sha256(`${visit}|${at}|${data.path}`)).slice(0, 32), type: "edge.request",
           site: env.ELAH_SITE_ID, visit, at, source: "edge", data };
}

export async function reportAgentHit(env, request, hit, fetcher = fetch) {
  try {
    if (!env.ELAH_MONITOR_KEY || !env.ELAH_SITE_ID || !hit || !hit.family) return false;
    const body = JSON.stringify({ v: 1, events: [await edgeEvent(env, request, hit)] });
    const stamp = String(Math.floor(Date.now() / 1000));
    const response = await fetcher(`${(env.ELAH_MONITOR_URL || DEFAULT_MONITOR).replace(/\/$/, "")}/ingest/v1/events`, {
      method: "POST", body, signal: AbortSignal.timeout(3000),
      headers: { "content-type": "application/json", authorization: `Bearer ${env.ELAH_MONITOR_KEY}`,
                 "x-elah-timestamp": stamp, "x-elah-signature": await signBatch(env.ELAH_MONITOR_KEY, stamp, body) },
    });
    return response.ok;
  } catch {
    return false;
  }
}
