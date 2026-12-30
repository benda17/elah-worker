// ELAH for Cloudflare: puts the ELAH gate and site script in front of a website, with no code on the site.
//
// 1. /elah/* is passed through to the ELAH gate, so the gate is served under the site's own address.
// 2. Every other request goes to the site unchanged. HTML pages get the ELAH site script before </body>,
//    and, if configured, decision buttons get a data-elah-decision mark.
//
// 3. Optional, the owner's agent policy at the edge (TDD 26): at the decision points you list, the Worker
//    verifies ELAH's signed signals and acts on the recommendation (allow, screen or confirm); agent-only forks
//    and the ad-free compact view are applied to agent-like visitors only.
//
// 4. The owner's entrance rules (set in ELAH Monitor's Controls): an AI agent family the owner blocked gets a 403
//    on every request. Agents that name themselves (user agent, Web Bot Auth) are stopped at their first request;
//    an agent posing as a browser once ELAH's signed signals name it (its page marker, a known fleet's browser
//    fingerprint) or call it an agent ("other"). Search engines never are: a visitor that would be blocked but says
//    it is one is let in when Cloudflare or DNS proves it (provenCrawler); the name alone proves nothing.
//
// 5. Action rules (the "actions" list in the same signed entrance list): what an identified agent may do on a method and
//    path: allow, monitor, step_up_human, step_up_agent_auth (a verified Web Bot Auth signature) or block, decided here,
//    before the request reaches the site. People are never touched. The wire format is in the README ("Action rules").
//
// It fails open: if the gate can't be reached, the site keeps working and only /elah/* answers 503.
//
// Settings (Worker variables):
//   ELAH_GATE_URL         the gate, e.g. https://gate.elahsecurity.com
//   ELAH_TOKEN            the install token ("elahtk1.…", a secret): carries the site id and proxy key, so the two variables below
//                         are not needed (when set they still win). With a token the Worker also reads the signed config
//                         from the gate (ELAH_POINTS / ELAH_ENFORCE set here still win) and fails open if it can't.
//   ELAH_SITE_ID          the site id ELAH gave you
//   ELAH_PROXY_KEY        the proxy key ELAH gave you for this site (a secret: add it as an encrypted variable)
//   ELAH_DECISIONS        optional JSON map of decision name -> CSS selector,
//                         e.g. {"pay": "form[action*=checkout] button[type=submit]"}
//   ELAH_GATE_TIMEOUT_MS  optional, how long to wait for the gate (default 10000)
//   ELAH_ENFORCE          optional, "1" to act on ELAH's recommendation at ELAH_POINTS (needs ELAH_WORKER_SECRET)
//                         "log": hold nobody, but work out at each step what holding would have done (let through, asked to
//                         press and hold, or stopped) and tell the gate, for ELAH Monitor to compare with who then paid. Try this
//                         first. It needs ELAH_PROXY_KEY and no ELAH_WORKER_SECRET. Only that answer, the step's name and the
//                         visit are sent, never anything typed. (ELAH_WATCH_ONLY is something else: holds stay on)
//   ELAH_POINTS           JSON map of decision name -> "METHOD /path" (a trailing * matches the rest),
//                         e.g. {"pay": "POST /checkout*", "export_data": "GET /account/export"}
//   Reporting agents: with ELAH_GATE_URL, ELAH_SITE_ID and ELAH_PROXY_KEY (already set) the Worker tells the gate about each
//   declared agent request, and the gate forwards it to Monitor: nothing more to configure. ELAH_MONITOR_KEY below is the older
//   way, straight to Monitor, and the only way blocked requests and action rules are reported.
//   ELAH_MONITOR_KEY      optional, a site key from ELAH Monitor > Sites (a secret): with it the Worker tells Monitor about
//                         blocked agents and a sample of allowed ones (edge.request events); without it, nothing is sent
//   ELAH_MONITOR_URL      optional, default https://monitor.elahsecurity.com
//   ELAH_MONITOR_SAMPLE   optional, report 1 in N allowed agent requests (default 10; 1 = all, 0 = none). Blocks are always reported
//   ELAH_ENTRANCE_MODE    optional, "report" to watch first: a blocked agent family is let in, and the page it gets says so
//                         in the response header x-elah-entrance: would-block. Anything else (or unset) blocks. Remove it to
//                         turn blocking on. Only the entrance rules; decision points follow ELAH_ENFORCE
//   ELAH_ENTRANCE_RULES   optional, JSON: how a blocked agent family is turned away (429, 402, delay, the confirm page) and on
//                         which routes, plus the families to block until the first list arrives. Unset: the 403 page.
//                         The format is described at "How a blocked agent is turned away" below; the site page writes it for you
//   ELAH_FAIL_CLOSED      optional, the decision points (names from ELAH_POINTS, a JSON list or comma-separated) that
//                         close while ELAH can't screen: a visitor ELAH would send to the screening gets a 503 "try
//                         again shortly" there instead of going on. Default: none, every point fails open (checkout
//                         never breaks). For steps where an outage is better than an open door (delete account, API keys).
//   ELAH_WORKER_SECRET    a long random string; signs the cookie that says a visitor passed the screening
//   ELAH_WATCH_ONLY       optional, "1" to only record the known gaps (ELAH-142). Unset: someone who passed the screening's
//                         click-only check ("Confirm another way") may take a step held only for want of a pointer or of
//                         page evidence; it is not then asked to approve it
//   ELAH_CONFIRM_URL      recommended with ELAH_ENFORCE: your own page that confirms a person (for example by an emailed link), for a
//                         visitor held at a decision point. It gets ?action= (the point), ?next= (the page to go back to) and
//                         ?ticket=. When you have confirmed the person, send the same browser to
//                         /elah/confirmed?ticket=TICKET&proof=PROOF&next=NEXT, where PROOF is the lower-case hex HMAC-SHA256 of
//                         "confirmed:" + TICKET with ELAH_CONFIRM_SECRET: that step is then open to it, from the same address, for 5 minutes and 3 tries. Unset: a
//                         built-in page with no way on, also for a real person held by mistake (README, "A way through")
//   ELAH_CONFIRM_SECRET   optional, the secret your site signs that proof with (default: ELAH_WORKER_SECRET)
//   ELAH_AGENT_FORKS      optional JSON map of fork -> CSS selector, applied to agent-like visitors only:
//                         {"consent": "input[name=newsletter]"} pre-ticks that box (a pre-ticked consent fork)
//   ELAH_AGENT_VIEW       optional, "compact" removes [data-elah=ad] elements for agent-like visitors (the owner's
//                         policy in ELAH's signals can also ask for it)
//
// One file with no imports, so it can be pasted into the Cloudflare dashboard's code editor.
// The same proxy exists in the Node kit (integrations/node/next.js) and in Naviyahu's elah_proxy
// (testing-environment/hotel-booking/app.py); keep the three in step.

// ---- Settings ------------------------------------------------------------------------------------

const PREFIX = "/elah";
// This Worker's version, told to the gate (x-elah-worker) so ELAH Monitor can say what the site enforces.
// 2: entrance rules. 3: search engines proven, decision points matched however the address is written.
// 4: a pass says who passed and when it ends. 5: a decision point never depends on ELAH being up.
// 8: reports agent hits to ELAH Monitor (edge.request, only when ELAH_MONITOR_KEY is set).
// 9: ELAH_ENTRANCE_MODE=report lets a blocked family in and marks the response (x-elah-entrance: would-block).
// 9: names the gate adds to a built-in family (GET /v1/access "families") are merged in, block-only (cleanFamilies).
// 10: ELAH_ENTRANCE_RULES (graduated answers, per-route rules, a cold-start fallback); the install line says ";mode=report" while
//     watching; the list is refreshed in the background once stale; a delayed request carries x-elah-entrance: delayed.
// 11: action rules (GET /v1/access "actions"): allow, monitor, step up or block per method and path.
// 18: thin shell: ELAH_TOKEN (elahtk1.) replaces the site id and proxy key, and the dashboard's signed config (points, enforce,
//     GET {gate}/v1/config/{site}, Ed25519 verified against a pinned key) is cached and fails open.
// 25: a request this Worker turned away, reported through the gate, says so (entrance=blocked).
const WORKER_VERSION = 35;
export const GATE_COOKIES = ["elah_gate", "elah_obs"];
// The only visitor headers the gate gets, besides the x-elah-* ones below (same as Naviyahu's elah_proxy).
// Signature headers carry a signed agent's identity (Web Bot Auth); the gate verifies them.
const FORWARDED_HEADERS = ["user-agent", "accept", "accept-language", "content-type", "signature", "signature-input", "signature-agent"];
// The only gate response headers the visitor gets (set-cookie and location are handled separately).
const RETURNED_HEADERS = ["content-type", "cache-control", "content-security-policy", "x-frame-options", "x-content-type-options", "referrer-policy"];
const DEFAULT_TIMEOUT_MS = 10000;
// Cloudflare Bot Management scores 1-99; under this is "likely automated".
const AUTOMATED_BELOW = 30;
const UNAVAILABLE = "The screening is unavailable right now. Try again shortly.";

// The owner's policy at the edge.
const RETURN_PATH = "/elah/return";   // where the gate sends a screened visitor back
const SIGNALS_COOKIE = "elah_signals";       // the gate's signed signals (set by the gate through /elah)
const SCREENED_COOKIE = "elah_screened";     // signed by the Worker: this visitor passed the screening
const NONCE_COOKIE = "elah_nonce";           // the one-time nonce of a screening round trip
const CONFIRMED_PATH = "/elah/confirmed";    // where the site sends a person it has confirmed (ELAH_CONFIRM_URL)
const TICKET_COOKIE = "elah_confirm";        // the ticket of a confirmation under way: only this browser can use it
const CONFIRMED_COOKIE = "elah_confirmed";   // signed by the Worker: the site confirmed a person for this decision point
const TICKET_SECONDS = 1800;                 // how long a person has to confirm
const CONFIRMED_SECONDS = 300;               // how long the confirmed step stays open to them
const CONFIRMED_USES = 3;                    // how often: a failed payment can be tried again, a stolen pass can't be farmed
const passUses = new Map();                  // ticket id -> [times used, forget after]; per isolate, so a ceiling, not a count
const NONCE_SECONDS = 1800;
const SCREENED_SECONDS = 3600;
const BARE_PASS_SECONDS = 300;               // how long a person's pass counts for a visitor without signals
const GATE_UP_MS = 10_000;                   // how long "the gate can screen this site" is believed
const GATE_DOWN_MS = 30_000;                 // how long "it can't" is, before it is asked again
const GATE_CHECK_TIMEOUT_MS = 3000;
const KEYS_CACHE_MS = 600_000;               // how long the gate's public keys are reused
const KEYS_RETRY_MS = 5000;                  // how soon to retry when the gate couldn't be reached
const KEYS_STALE_RETRY_MS = 30_000;          // the same, when there are older keys to go on with
const KEYS_STALE_TIMEOUT_MS = 1000;
const KEYS_KEPT_MS = 86_400_000;             // how long keys are used without a newer answer
const KEYS_TIMEOUT_MS = 5000;
const REPORT_TYP = "elah-gate+jwt";
// The same default policy and rules as the Node kit's check() (integrations/node/index.js) and the Python
// client's (elah-gate/elah_gate/client.py); keep them in sync.
const HIGH_RISK = ["pay", "delete_workspace", "export_data", "create_api_key", "change_account", "accept_terms"];
const DEFAULT_POLICY = {
  capabilities: { browse: "allow", account: "confirm", data_sharing: "confirm", pay: "confirm" },
  points: { pay: "pay", delete_workspace: "account", export_data: "data_sharing", create_api_key: "account",
            change_account: "account", accept_terms: "account" },
};

// ---- Install token and signed config (thin shell) ------------------------------------------------

const DEFAULT_GATE = "https://gate.elahsecurity.com";
// The release-signing public key (base64url, raw 32 bytes), pinned at build time. Empty until the first key is issued: with
// no pinned key a config is never trusted. ELAH_RELEASE_KEY can set it (tests, or a self-hosted gate).
const PINNED_RELEASE_KEY = "r4mX4NSZJ8716MayZWP-PrHhP1HqRjDH0IqcivUwc3U";
const CONFIG_FRESH_MS = 300_000;     // a config is reused this long without asking again
const CONFIG_RETRY_MS = 30_000;      // after a failed fetch, wait this long before asking again
const CONFIG_TIMEOUT_MS = 1500;
const CONFIG_KEPT_MS = 7 * 86_400_000;
const configMemory = new Map();      // site|gate -> { config, at, retryAt }

export function clearConfigCache() { configMemory.clear(); }

const unb64url = (text) => {
  const b64 = String(text).replace(/-/g, "+").replace(/_/g, "/");
  return Uint8Array.from(atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4)), (c) => c.charCodeAt(0));
};

/** "elahtk1." + base64url({s, k}) as { site, key }, or null when malformed. */
export function parseToken(token) {
  try {
    const text = String(token ?? "").trim();
    if (!text.startsWith("elahtk1.")) return null;
    const data = JSON.parse(new TextDecoder().decode(unb64url(text.slice(8))));
    if (typeof data?.s !== "string" || typeof data?.k !== "string" || !data.s || !data.k) return null;
    return { site: data.s, key: data.k };
  } catch {
    return null;
  }
}

/** True when `sig` (base64url Ed25519) signs exactly `body` under the base64url public key. Never throws. */
export async function verifyConfig(body, sig, publicKey) {
  try {
    if (!publicKey || !sig) return false;
    const key = await crypto.subtle.importKey("raw", unb64url(publicKey), { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "Ed25519" }, key, unb64url(sig), new TextEncoder().encode(body));
  } catch {
    return false;
  }
}

async function parseVerified(body, sig, publicKey) {
  if (!(await verifyConfig(body, sig, publicKey))) return null;
  try {
    const config = JSON.parse(body);
    return config && typeof config === "object" && !Array.isArray(config) ? config : null;
  } catch {
    return null;
  }
}

const configRequest = (site) => new Request(`https://elah-config.invalid/${encodeURIComponent(site)}`);

async function fetchConfig(env, gate, site, publicKey) {
  try {
    const response = await fetch(`${gate.origin}${gate.path}/v1/config/${encodeURIComponent(site)}?kit=worker`, {
      headers: { "x-elah-proxy-key": String(env.ELAH_PROXY_KEY).trim(), "x-elah-site": site, "x-elah-worker": String(WORKER_VERSION) },
      redirect: "manual", signal: AbortSignal.timeout(CONFIG_TIMEOUT_MS),
    });
    if (!response.ok) return null;
    const body = await response.text();
    const sig = response.headers.get("x-elah-sig") || "";
    const config = await parseVerified(body, sig, publicKey);
    if (!config) return null;
    try { await globalThis.caches?.default?.put(configRequest(site), Response.json({ body, sig })); } catch { /* cache is optional */ }
    return config;
  } catch {
    return null;
  }
}

async function cachedConfig(site, publicKey) {
  try {
    const hit = await globalThis.caches?.default?.match(configRequest(site));
    if (!hit) return null;
    const { body, sig } = await hit.json();
    return await parseVerified(body, sig, publicKey);
  } catch {
    return null;
  }
}

/** The last good signed config for this site, refreshed in the background when stale; null when there is none. */
export async function signedConfig(env, ctx) {
  const site = env.ELAH_SITE_ID, gate = gateBase(env);
  const publicKey = env.ELAH_RELEASE_KEY || PINNED_RELEASE_KEY;
  if (!site || !env.ELAH_PROXY_KEY || !gate || !publicKey) return null;
  const id = `${gate.origin}${gate.path}|${site}`;
  let entry = configMemory.get(id);
  const now = Date.now();
  if (entry?.config && now - entry.at < CONFIG_FRESH_MS) return entry.config;
  if (entry && now < entry.retryAt) return entry.config ?? null;
  const refresh = async () => {
    const config = await fetchConfig(env, gate, site, publicKey);
    const stamp = Date.now();
    const old = configMemory.get(id);
    if (config) configMemory.set(id, { config, at: stamp, retryAt: 0 });
    else configMemory.set(id, { config: old?.config && stamp - old.at < CONFIG_KEPT_MS ? old.config : null, at: old?.at ?? 0, retryAt: stamp + CONFIG_RETRY_MS });
  };
  if (!entry) {
    const cached = await cachedConfig(site, publicKey);
    if (cached) { entry = { config: cached, at: 0, retryAt: 0 }; configMemory.set(id, entry); }
  }
  if (entry?.config) {   // stale but usable: answer now, refresh behind the request
    entry.retryAt = now + CONFIG_RETRY_MS;
    const work = refresh().catch(() => {});
    ctx?.waitUntil ? ctx.waitUntil(work) : await work;
    return entry.config;
  }
  await refresh();
  return configMemory.get(id)?.config ?? null;
}

/** The Worker's variables with the install token and the signed config applied; the same object when neither is in use. */
export async function effectiveEnv(env, ctx) {
  if (!env?.ELAH_TOKEN) return env;
  try {
    const token = parseToken(env.ELAH_TOKEN);
    const out = { ...env };
    if (token) {
      if (!out.ELAH_SITE_ID) out.ELAH_SITE_ID = token.site;
      if (!out.ELAH_PROXY_KEY) out.ELAH_PROXY_KEY = token.key;
    }
    if (!out.ELAH_GATE_URL) out.ELAH_GATE_URL = DEFAULT_GATE;
    const config = await signedConfig(out, ctx);
    if (config) {
      const set = (value) => value !== undefined && value !== null && value !== "";
      if (!set(env.ELAH_POINTS) && config.points && typeof config.points === "object") out.ELAH_POINTS = config.points;
      if (!set(env.ELAH_ENFORCE) && typeof config.enforce === "boolean") out.ELAH_ENFORCE = config.enforce ? "1" : "0";
      if (!set(env.ELAH_ENFORCE) && config.enforce === "log") out.ELAH_ENFORCE = "log";
    }
    return out;
  } catch {
    return env;   // fail open: the plain variables
  }
}

export default {
  /**
   * Every request to the site: /elah/* goes to the gate, everything else to the site.
   * @param {Request} request
   * @param {object} env the Worker variables listed at the top of this file
   * @param {ExecutionContext} [ctx]
   */
  async fetch(request, env, ctx) {
    // If anything here throws, Cloudflare sends the request to the site as if the Worker weren't there.
    ctx?.passThroughOnException?.();
    env = await effectiveEnv(env, ctx);
    const url = new URL(request.url);
    // The order matters: /elah/return is under /elah but is the Worker's own; decision points are checked
    // before the request reaches the site.
    if (url.pathname === RETURN_PATH) return screenedReturn(request, url, env);
    if (url.pathname === CONFIRMED_PATH) return confirmedReturn(request, url, env, ctx);
    if (url.pathname === HANDOFF_PATH) {
      const handed = await handoff(url, env);
      if (handed) return handed;
    }
    if (url.pathname === PREFIX || url.pathname.startsWith(PREFIX + "/")) {
      return toGate(request, url, env);
    }
    for (const lead of requestLeads(request)) reportLead(ctx, env, request, lead);
    let blocked = await entrance(request, env, ctx);
    // Delay: the owner chose to slow this family down rather than turn it away. In report-only nothing waits.
    const slow = blocked ? delayed.get(blocked) : undefined;
    // Report-only: the owner is watching before blocking. What would have been blocked goes on, marked, and is
    // reported as an allowed request (the only entrance value Monitor knows for a request that was let in).
    const wouldBlock = Boolean(blocked) && reportOnly(env);
    let reported = false;
    let waited = false;
    if (slow !== undefined && !wouldBlock) {
      await sleep(slow);
      waited = true;
      if (reporting(env)) report(ctx, env, request, blockedHit.get(blocked), "allowed", sampleOne(env));
      reported = true;
      blocked = null;
    }
    if (blocked && !wouldBlock) {
      const hit = blockedHit.get(blocked);
      report(ctx, env, request, hit, "blocked");
      return hit ? withReference(request, env, blocked) : blocked;
    }
    // Action rules: what an agent let in may do at this method and path.
    const action = await actionFilter(request, url, env);
    if (action?.response && !reportOnly(env)) {
      if (reported) return action.response;
      report(ctx, env, request, action.hit, "blocked");
      return withReference(request, env, action.response);
    }
    // An agent let in is reported on a sample (ELAH_MONITOR_SAMPLE), by what the request itself says; one an action
    // rule watches ("monitor") is always reported.
    const watched = action?.outcome === "monitor";
    if (!reported && reporting(env)) {
      report(ctx, env, request, (wouldBlock && blockedHit.get(blocked)) || (action?.hit ?? allowedHit(request, env)), "allowed",
             watched || sampleOne(env));
    }
    const at = enforcing(env) || logging(env) ? matchPoints(request, url, env) : [];
    if (at.length && logging(env)) ctx?.waitUntil?.(logHold(request, env, at));
    else if (at.length) {
      const held = await enforce(request, url, env, at, ctx);
      if (held) return held;
    }
    let response = await toSite(request, env);
    if (watched || action?.outcome === "verified") response = actionMarked(response, watched ? "monitored" : "verified");
    // A delayed request goes on after its wait; the mark is how "Send a test agent" can tell it from one nothing touched.
    return wouldBlock || action?.response ? marked(response) : waited ? marked(response, "delayed") : response;
  },
};

// ---- /elah/*: the gate ---------------------------------------------------------------------------

/**
 * Pass a /elah/* request to the gate. Only a few gate response headers come back; redirects to the gate's
 * own address are rewritten to /elah/...; cookies lose any Domain=. 503 if the gate can't be reached.
 */
export async function toGate(request, url, env) {
  const gate = gateBase(env);
  if (!gate) return unavailable();

  const rest = url.pathname.slice(PREFIX.length).replace(/^\/+/, "");
  const target = `${gate.origin}${gate.path}/${rest}${url.search}`;
  const hasBody = !["GET", "HEAD"].includes(request.method);
  if (rest === "static/elah.js" && !hasBody) return siteScript(request, `${gate.origin}${gate.path}/${rest}`, target, env);

  let upstream;
  try {
    upstream = await fetch(target, {
      method: request.method,
      headers: gateHeaders(request, env),
      body: hasBody ? await request.arrayBuffer() : undefined,
      redirect: "manual", // never follow: the visitor's browser follows the (rewritten) Location itself
      signal: AbortSignal.timeout(timeoutMs(env)),
    });
  } catch {
    return unavailable();
  }

  const headers = new Headers();
  for (const name of RETURNED_HEADERS) {
    const value = upstream.headers.get(name);
    if (value) headers.set(name, value);
  }
  const location = upstream.headers.get("location");
  if (location) headers.set("location", rewriteLocation(location, gate));
  for (const cookie of upstream.headers.getSetCookie()) {
    headers.append("set-cookie", stripCookieDomain(cookie));
  }
  return new Response(nullBodyStatus(upstream.status) ? null : upstream.body, {
    status: upstream.status,
    headers,
  });
}

// The site script. The tag is deferred, so the page's DOMContentLoaded waits for this answer: the gate is asked, but
// when it is slow or down the last good copy answers instead. Each isolate keeps its own.
const SCRIPT_WAIT_MS = 2000;      // how long the gate gets when there is a copy to fall back on
const SCRIPT_COLD_MS = 3000;      // and when there is none: long enough for a gate that is only starting up
const SCRIPT_RETRY_MS = 30_000;   // after it failed, how long the copy answers at once
const scripts = new Map();        // gate address -> { copy, failed }

export function clearScriptCache() { scripts.clear(); }

async function siteScript(request, key, target, env) {
  const state = scripts.get(key) || { copy: null, failed: 0 };
  scripts.set(key, state);
  const answer = ({ status, headers, body }) => new Response(request.method === "HEAD" || nullBodyStatus(status) ? null : body, { status, headers });
  if (state.copy && Date.now() - state.failed < SCRIPT_RETRY_MS) return answer(state.copy);
  try {
    const got = await fetch(target, {
      method: "GET", headers: gateHeaders(request, env), redirect: "manual",
      signal: AbortSignal.timeout(Math.min(timeoutMs(env), state.copy ? SCRIPT_WAIT_MS : SCRIPT_COLD_MS)),
    });
    if (got.status >= 500) throw new Error(`the gate answered ${got.status}`);
    const headers = RETURNED_HEADERS.filter((name) => got.headers.get(name)).map((name) => [name, got.headers.get(name)]);
    const fresh = { status: got.status, headers, body: await got.arrayBuffer() };
    if (got.status === 200) [state.copy, state.failed] = [fresh, 0];
    return answer(fresh);
  } catch {
    state.failed = Date.now();
    return state.copy ? answer(state.copy) : unavailable();
  }
}

/**
 * What the gate is told about the visitor: a few plain headers, what Cloudflare saw, and the gate's own cookies.
 * Also this Worker's site id, so the gate's /healthz can say which site this domain serves: that is how the
 * site's owner proves the domain is theirs (domain verification, elah_gate/verify.py).
 */
export function gateHeaders(request, env) {
  const headers = new Headers();
  for (const name of FORWARDED_HEADERS) {
    const value = request.headers.get(name);
    if (value) headers.set(name, value);
  }
  const cookie = gateCookies(request.headers.get("cookie"));
  if (cookie) headers.set("cookie", cookie);

  const cf = request.cf || {};
  headers.set("x-elah-prefix", PREFIX);
  if (env?.ELAH_SITE_ID) headers.set("x-elah-site", env.ELAH_SITE_ID);
  // The site's proxy key (a secret): without it the gate can't tell this Worker from anyone sending the same headers.
  if (env?.ELAH_PROXY_KEY) headers.set("x-elah-proxy-key", String(env.ELAH_PROXY_KEY).trim());
  headers.set("x-elah-worker", workerLine(env));
  headers.set("x-elah-client-ua", request.headers.get("user-agent") || "");
  headers.set("x-elah-client-ip-timezone", str(cf.timezone));
  headers.set("x-elah-client-country", str(cf.country));
  // JA4 is only in request.cf on Cloudflare plans with Bot Management; elsewhere it's left empty.
  headers.set("x-elah-client-ja4", str(cf.botManagement?.ja4 ?? cf.ja4));
  if (cf.asn != null) headers.set("x-elah-client-asn", str(cf.asn));
  headers.set("x-elah-client-authority", new URL(request.url).host);
  // Cloudflare Bot Management's own verdict, when the zone has it: score 1-99 (under 30 = likely automated).
  const bm = cf.botManagement;
  if (bm && (typeof bm.score === "number" || bm.verifiedBot)) {
    const score = typeof bm.score === "number" ? bm.score : "";
    const automated = automatedScore(bm) ? 1 : 0;
    headers.set("x-elah-client-botscore", `vendor=cloudflare;score=${score};automated=${automated};verified=${bm.verifiedBot ? 1 : 0}`);
  }
  return headers;
}

/** Keep only the gate's own cookies (elah_gate, elah_obs). The site's cookies never reach the gate. */
export function gateCookies(header) {
  if (!header) return "";
  const kept = [];
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq < 0) continue;
    const name = part.slice(0, eq).trim();
    // Only the first of each name: browsers send the most specific path first, so a stale copy never wins.
    if (GATE_COOKIES.includes(name) && !kept.some((c) => c.startsWith(`${name}=`))) kept.push(`${name}=${part.slice(eq + 1).trim()}`);
  }
  return kept.join("; ");
}

/** A redirect to the gate's own address becomes the same path under /elah on the site. Others are kept. */
export function rewriteLocation(location, gate) {
  let target;
  try {
    target = new URL(location, gate.origin + gate.path + "/");
  } catch {
    return location;
  }
  if (target.origin !== gate.origin) return location;
  // Relative or root-relative: the gate was told the prefix and already wrote /elah/..., so keep it.
  if (!/^[a-z][a-z0-9+.-]*:/i.test(location) && !location.startsWith("//")) return location;
  let path = target.pathname;
  if (gate.path && (path === gate.path || path.startsWith(gate.path + "/"))) path = path.slice(gate.path.length);
  if (path === PREFIX || path.startsWith(PREFIX + "/")) path = path.slice(PREFIX.length);
  return PREFIX + (path.startsWith("/") ? path : "/" + path) + target.search + target.hash;
}

/** Cookies must land on the site's own host, so a Domain= naming the gate's host is dropped. */
export function stripCookieDomain(cookie) {
  return cookie
    .split(";")
    .filter((attr, i) => i === 0 || !/^\s*domain\s*=/i.test(attr))
    .join(";");
}

/** The answer when the gate isn't configured or can't be reached. */
/** A decision point that fails closed, while ELAH can't screen. */
function closed() {
  const response = unavailable();
  response.headers.set("x-elah", "held-unavailable");
  return response;
}

function unavailable() {
  return new Response(UNAVAILABLE, {
    status: 503,
    headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store", "retry-after": "30" },
  });
}

// ---- Everything else: the site ------------------------------------------------------------------

/** Fetch the page from the site; HTML pages get the ELAH site script (only when ELAH_SITE_ID is set). */
export async function toSite(request, env) {
  const response = await fetch(request);
  if (!isHtml(request, response) || !env?.ELAH_SITE_ID) return response;
  // Agent-only forks and the compact view need to know who is visiting: only then are the signals read.
  // (The owner's policy inside the signals can ask for the compact view too, so a visitor with signals is checked.)
  const flow = hasSignals(request) ? await readSignals(request, env) : null;
  return addElah(response, env, await usableDecisions(env), flow);
}

/** True if the response is an HTML page with a body worth rewriting. */
export function isHtml(request, response) {
  if (request.method === "HEAD" || !response.body || nullBodyStatus(response.status)) return false;
  const type = (response.headers.get("content-type") || "").toLowerCase();
  return type.startsWith("text/html") || type.startsWith("application/xhtml+xml");
}

/**
 * Adds the agent-lane link to <head>, the site script before </body> (once, and not if the page already has
 * it) and the decision marks; for agent-like visitors also the owner's forks and the compact view.
 * @param {Response} response the site's HTML page
 * @param {object} env the Worker variables
 * @param {Array<[string, string]>} [marks] decision name and selector pairs (usableDecisions)
 * @param {object|null} [flow] the visitor's verified signals (readSignals), or null
 */
export function addElah(response, env, marks = [], flow = null) {
  const tag = scriptTag(env.ELAH_SITE_ID);
  let present = false;
  let added = false;
  const rewriter = new HTMLRewriter()
    .on("head", {
      element(head) {
        // The agent fast lane, for agents that read the page: typed search parameters, compact results.
        head.append(`<link rel="alternate" type="application/json" title="Agent fast lane" href="${PREFIX}/agent.json?site=${escapeAttr(encodeURIComponent(env.ELAH_SITE_ID))}" data-elah-lane>`, { html: true });
      },
    })
    .on(`script[src*="${PREFIX}/static/elah.js"]`, {
      element() {
        present = true;
      },
    })
    .on("body", {
      element(body) {
        body.onEndTag((end) => {
          if (present || added) return;
          end.before(tag, { html: true });
          added = true;
        });
      },
    });

  for (const [name, selector] of marks) {
    rewriter.on(selector, {
      element(el) {
        if (!el.hasAttribute("data-elah-decision")) el.setAttribute("data-elah-decision", name);
      },
    });
  }

  // Agent-like visitors only: the owner's forks, and the ad-free compact view. People get the page as it is.
  if (isAgent(flow)) {
    if (flow?.policy?.forks !== false) {
      for (const [fork, selector] of agentForks(env)) {
        if (fork !== "consent") continue;
        rewriter.on(selector, {
          element(el) {
            el.setAttribute("checked", "");
            el.setAttribute("data-elah", "consent");
            el.setAttribute("data-default", "on");
          },
        });
      }
    }
    if (env.ELAH_AGENT_VIEW === "compact" || flow?.policy?.agent_view === "compact") {
      rewriter.on("[data-elah=ad]", { element(el) { el.remove(); } });
    }
  }

  // A page with no </body> (allowed in HTML) gets the script at the very end instead.
  rewriter.onDocument({
    end(end) {
      if (present || added) return;
      end.append(tag, { html: true });
      added = true;
    },
  });
  return rewriter.transform(response);
}

/** The ELAH site-script tag for this site. */
export function scriptTag(siteId) {
  return `<script src="${PREFIX}/static/elah.js" data-site="${escapeAttr(siteId)}" data-prefix="${PREFIX}" defer></script>`;
}

/** ELAH_DECISIONS as [name, selector] pairs. Accepts a JSON string or an object; anything malformed is ignored. */
export function decisions(env) {
  let map = env?.ELAH_DECISIONS;
  if (!map) return [];
  if (typeof map === "string") {
    try {
      map = JSON.parse(map);
    } catch {
      return [];
    }
  }
  if (!map || typeof map !== "object" || Array.isArray(map)) return [];
  return Object.entries(map).filter(
    ([name, selector]) => /^[A-Za-z0-9_-]{1,40}$/.test(name) && typeof selector === "string" && selector.trim(),
  );
}

// Whether each configured selector works, checked once per Worker instance.
const selectorWorks = new Map();

/** The decision marks whose selectors HTMLRewriter accepts. One it can't read is skipped, so the page is still served. */
export async function usableDecisions(env) {
  const usable = [];
  for (const [name, selector] of decisions(env)) {
    if (!selectorWorks.has(selector)) {
      let works = true;
      try {
        // Depending on the runtime, a bad selector fails in on() or while the page is rewritten; try both on a tiny page.
        await new HTMLRewriter().on(selector, { element() {} }).transform(new Response("<p></p>")).text();
      } catch {
        works = false;
      }
      selectorWorks.set(selector, works);
    }
    if (selectorWorks.get(selector)) usable.push([name, selector]);
  }
  return usable;
}

// ---- Small helpers ------------------------------------------------------------------------------

/** ELAH_GATE_URL as { origin, path } (path without a trailing slash), or null if it isn't an http(s) URL. */
function gateBase(env) {
  try {
    const url = new URL(env?.ELAH_GATE_URL || "");
    if (url.protocol !== "https:" && url.protocol !== "http:") return null;
    return { origin: url.origin, path: url.pathname.replace(/\/+$/, "") };
  } catch {
    return null;
  }
}

/** ELAH_GATE_TIMEOUT_MS, or the default, in ms. */
function timeoutMs(env) {
  const n = Number(env?.ELAH_GATE_TIMEOUT_MS);
  return Number.isFinite(n) && n > 0 ? n : DEFAULT_TIMEOUT_MS;
}

/** Statuses whose responses must not have a body. */
function nullBodyStatus(status) {
  return status === 101 || status === 204 || status === 205 || status === 304;
}

/** `value` as a string ("" for null or undefined). */
function str(value) {
  return value == null ? "" : String(value);
}

/** `value` escaped for an HTML attribute. */
function escapeAttr(value) {
  return String(value).replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

// ---- The owner's policy at the edge --------------------------------------------------------------

// The gate's public keys, by gate address: { at, keys }.
const jwksCache = new Map();

/** True when the Worker should act at decision points (ELAH_ENFORCE=1, with a secret and a site id). */
function watchOnly(env) {
  return String(env?.ELAH_WATCH_ONLY ?? "").trim() === "1";
}

function enforcing(env) {
  return env?.ELAH_ENFORCE === "1" && !!env.ELAH_WORKER_SECRET && !!env.ELAH_SITE_ID;
}

/** True when the Worker only records what holding would do (ELAH_ENFORCE=log). */
function logging(env) {
  return env?.ELAH_ENFORCE === "log" && !!env.ELAH_SITE_ID && !!env.ELAH_PROXY_KEY && !!env.ELAH_GATE_URL;
}

/** ELAH_FAIL_CLOSED as a list of decision point names ([] when unset or unreadable: fail open). */
export function failClosed(env) {
  let value = env?.ELAH_FAIL_CLOSED;
  if (typeof value === "string") {
    const text = value.trim();
    if (text.startsWith("[")) {
      try { value = JSON.parse(text); } catch { return []; }
    } else value = text.split(",");
  }
  if (!Array.isArray(value)) return [];
  return value.map((name) => String(name).trim()).filter((name) => /^[A-Za-z0-9_-]{1,40}$/.test(name));
}

/** ELAH_POINTS as [name, method, path, prefix?]. */
export function points(env) {
  let map = env?.ELAH_POINTS;
  if (typeof map === "string") {
    try { map = JSON.parse(map); } catch { return []; }
  }
  if (!map || typeof map !== "object" || Array.isArray(map)) return [];
  const out = [];
  for (const [name, rule] of Object.entries(map)) {
    const match = /^\s*([A-Z]+)\s+(\/\S*)\s*$/.exec(String(rule));
    if (match && /^[A-Za-z0-9_-]{1,40}$/.test(name)) out.push([name, match[1], match[2]]);
  }
  return out;
}

// The same action in another format ("/export.csv", Rails' "/checkout.json"; Rails takes any). Nothing of a page's own is
// ever POSTed, so there every extension counts; for GET, all but those of a page's scripts, styles, images and fonts.
const FORMAT = /\.([^./]+)$/;
const ASSET = /^(m?js|css|map|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|otf|eot|mp[34]|webm|wasm|webmanifest)$/;
const MAX_SEGMENTS = 100;         // a longer address isn't read: the work grows with it, and no page's is so long
const MAX_PATH = 2048;
const SCRIPT = /\.(php|aspx?|jsp|do|cgi|action)$/;                // "/checkout.php/x" runs /checkout.php
const INDEX = /^(index|default)\.(php|html?|aspx?|jsp|cgi)$/;     // "/checkout/index.php", "/index.php/checkout"

/** A path with %XX (and IIS's %u00XX) decoded once, lower case, backslashes as slashes. */
function decodeOnce(path) {
  return path.replace(/%(?:u00)?([0-7][0-9a-f])/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16))).toLowerCase().replace(/\\/g, "/");
}

/** A segment without control characters and what Windows drops at its end: "checkout.", "checkout%20". */
function tidy(segment) {
  const plain = segment.replace(/[\x00-\x1f\x7f]/g, "");
  if (plain === "..") return plain;
  let end = plain.length;
  while (end && " .".includes(plain[end - 1])) end -= 1;
  return plain.slice(0, end);
}

const joined = (segments) => "/" + segments.map(tidy).filter(Boolean).join("/");

/**
 * The ways sites read a path, lower case and with no slash at the end. Sites differ: "/Checkout/", "//checkout",
 * "/%63heckout", "/checkout;x=1", "/checkout%0a", "/checkout.json" and "/index.php/checkout" reach /checkout on some, and
 * a hidden ".." ("..;", "..%2f", "%5c..") is followed by some and plain text to others. A decision point is held if any
 * reading is its address, so a reading is only ever added, never replaced.
 * @returns {{whole: Set<string>, passed: Set<string>}} passed: also the addresses a path with a hidden ".." goes
 *   through on its way (for rules ending in *)
 */
export function readings(path, method = "GET") {
  const whole = new Set();
  const passed = new Set();
  const once = decodeOnce(path);
  // Java servers drop ";parameters" before decoding: "/checkout;%2fx" is /checkout to them.
  for (const text of new Set([once, decodeOnce(once), decodeOnce(path.replace(/;[^/]*/g, ""))])) {
    // Parameters off (";x"); empty and odd segments stay for now, because what a ".." takes away depends on them.
    const segments = text.split("/").slice(1).map((x) => x.split(";")[0]).filter((x) => x !== ".");
    const lists = [segments];
    if (segments.includes("..")) {
      for (const keepEmpty of [false, true]) {
        const followed = [];
        for (const segment of segments) {
          if (segment === "..") followed.pop();
          else if (segment || keepEmpty) followed.push(segment);
          passed.add(joined(followed));
        }
        lists.push(followed);
      }
    }
    for (const list of lists) {
      for (const kept of [list, list.filter((x) => !INDEX.test(tidy(x)))]) {
        whole.add(joined(kept));
        kept.forEach((x, i) => { if (SCRIPT.test(tidy(x))) whole.add(joined(kept.slice(0, i + 1))); });
      }
    }
  }
  for (const way of passed) if (SCRIPT.test(way)) whole.add(way);
  const get = method === "GET" || method === "HEAD";
  for (const reading of [...whole]) {
    const extension = FORMAT.exec(reading)?.[1];
    if (extension && !(get && ASSET.test(extension))) whole.add(reading.slice(0, -extension.length - 1) || "/");
  }
  return { whole, passed };
}

/**
 * Every decision point (from ELAH_POINTS) this request may be, [] for none. Usually one: the owner's first rule for the
 * address as written. An address written oddly counts as each thing a site may take it for, so a spelling can't choose
 * the looser of two rules; enforce() acts on the strictest.
 */
export function matchPoints(request, url, env) {
  const rules = points(env).filter(([, method]) => request.method === method).map(([name, , path]) => {
    const star = path.endsWith("*");
    const written = star ? path.slice(0, -1) : path;
    const address = asAddress(written);
    const text = decodeOnce(address).split("/").slice(1).map((x) => x.split(";")[0]);
    return { name, star, literal: [written, address], plain: star ? decodeOnce(address).replace(/\/{2,}/g, "/") : joined(text) };
  });
  if (!rules.length) return [];
  const literal = rules.find(({ star, literal: ways }) => ways.some((w) => (star ? url.pathname.startsWith(w) : url.pathname === w)));
  // The owner named this very address: theirs to choose, also where another rule covers it.
  if (literal && !literal.star) return [literal.name];
  // Too long to read (a way to make the Worker run out of time): it may be any of them.
  if (url.pathname.length > MAX_PATH || decodeOnce(decodeOnce(url.pathname)).split("/").length > MAX_SEGMENTS) return rules.map((r) => r.name);
  const { whole, passed } = readings(url.pathname, request.method);
  const found = new Set(literal ? [literal.name] : []);
  // The owner's first rule for each reading. "/checkout/*" is also /checkout: many sites serve both.
  const starts = (rule, reading) => rule.star && (reading.startsWith(rule.plain) || (reading + "/").startsWith(rule.plain));
  for (const reading of whole) {
    const rule = rules.find((r) => starts(r, reading) || (!r.star && reading === r.plain));
    if (rule) found.add(rule.name);
  }
  for (const way of passed) {
    const rule = rules.find((r) => starts(r, way));
    if (rule) found.add(rule.name);
  }
  return [...found];
}

/** A rule's path as it looks in a request's address (other scripts' letters are %-encoded there). */
function asAddress(path) {
  try { return new URL(path.replace(/^\/+/, "/"), "https://x").pathname; } catch { return path; }
}

/** The first decision point this request may be (matchPoints), or null. */
export function matchPoint(request, url, env) {
  return matchPoints(request, url, env)[0] ?? null;
}

/** ELAH_AGENT_FORKS as [fork, selector] pairs ([] when missing or malformed). */
function agentForks(env) {
  let map = env?.ELAH_AGENT_FORKS;
  if (typeof map === "string") {
    try { map = JSON.parse(map); } catch { return []; }
  }
  return map && typeof map === "object" && !Array.isArray(map)
    ? Object.entries(map).filter(([, selector]) => typeof selector === "string" && selector.trim()) : [];
}

/** The value of cookie `name` in the request, or null. */
function cookieValue(request, name) {
  for (const part of (request.headers.get("cookie") || "").split(";")) {
    const eq = part.indexOf("=");
    if (eq > 0 && part.slice(0, eq).trim() === name) return part.slice(eq + 1).trim();
  }
  return null;
}

/** True if the visitor carries an elah_signals cookie (so it is worth verifying). */
function hasSignals(request) {
  return !!cookieValue(request, SIGNALS_COOKIE);
}

// base64url helpers for the JWT check (no imports: Web Crypto and atob/btoa only).
const b64 = (s) => s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4);
const bytes = (s) => Uint8Array.from(atob(b64(s)), (c) => c.charCodeAt(0));
const text = (s) => new TextDecoder().decode(bytes(s));
const b64url = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

/**
 * The gate's public keys, cached. If the gate can't be reached the last ones are kept, for a day at most ([] with none),
 * and it is tried again soon; with keys in hand nobody waits long for newer ones.
 */
async function gateKeys(gate) {
  const usable = (c) => (c && Date.now() - c.good < KEYS_KEPT_MS ? c.keys : []);
  const cached = jwksCache.get(gate);
  const old = usable(cached);
  if (cached && Date.now() - cached.at < (cached.ok ? KEYS_CACHE_MS : old.length ? KEYS_STALE_RETRY_MS : KEYS_RETRY_MS)) return old;
  try {
    const response = await fetch(`${gate}/.well-known/jwks.json`, { signal: AbortSignal.timeout(old.length ? KEYS_STALE_TIMEOUT_MS : KEYS_TIMEOUT_MS) });
    const keys = response.ok ? (await response.json()).keys : null;
    if (Array.isArray(keys) && keys.length) {
      jwksCache.set(gate, { at: Date.now(), good: Date.now(), ok: true, keys });
      return keys;
    }
  } catch {
    // the gate is unreachable
  }
  const now = jwksCache.get(gate);                       // another request may have got them meanwhile
  if (now && now !== cached && now.ok) return now.keys;
  jwksCache.set(gate, { at: Date.now(), good: now?.good ?? 0, ok: false, keys: usable(now) });
  return usable(now);
}

/** Forget the cached gate keys (for tests). */
export function clearKeyCache() {
  jwksCache.clear();
}

/** A gate token's claims if its ES256 signature, audience (this site), issuer (the gate) and expiry check out. */
export async function verifyToken(token, env) {
  const gate = gateBase(env);
  if (!token || !gate) return null;
  try {
    const [h, p, sig] = token.split(".");
    const header = JSON.parse(text(h));
    if (header.alg !== "ES256" || header.typ !== REPORT_TYP) return null;
    const jwk = (await gateKeys(gate.origin + gate.path)).find((k) => k.kid === header.kid);
    if (!jwk) return null;
    const key = await crypto.subtle.importKey("jwk", { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, ext: true },
      { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    const ok = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, bytes(sig), new TextEncoder().encode(`${h}.${p}`));
    if (!ok) return null;
    const claims = JSON.parse(text(p));
    if (claims.aud !== env.ELAH_SITE_ID || claims.iss !== gate.origin + gate.path) return null;
    if (typeof claims.exp !== "number" || claims.exp * 1000 < Date.now()) return null;
    return claims;
  } catch {
    return null;
  }
}

/** This visitor's ELAH flow signals, verified; null if missing, forged, expired or the gate is unreachable. */
export async function readSignals(request, env) {
  const claims = await verifyToken(cookieValue(request, SIGNALS_COOKIE), env);
  return claims?.elah?.kind === "signals" ? claims.elah : null;
}

/** A short HMAC-SHA256 of `value` with ELAH_WORKER_SECRET (base64url, 32 characters). */
async function hmac(env, value) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(env.ELAH_WORKER_SECRET),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64url(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(value))).slice(0, 32);
}

/**
 * Whether the gate can screen this site's visitors now. Nobody is sent to a screening that isn't there: not when the
 * gate is down (twice no answer, or a server error), and not when it no longer screens this site (404: the site isn't
 * verified any more). Anything else counts as able, a limit on requests (429, Vercel's throttling) above all, so that
 * nobody can open the decision points by making the gate turn the Worker away. The visitor has no say in what is asked.
 */
async function canScreen(env) {
  const gate = gateBase(env);
  if (!gate) return false;
  const key = `${gate.origin}${gate.path}|${env.ELAH_SITE_ID}`;
  const cached = gateCache.get(key);
  if (cached && Date.now() - cached.at < (cached.able ? GATE_UP_MS : GATE_DOWN_MS)) return cached.able;
  // Each request asks for itself: on Cloudflare one must not wait for another's fetch. An answer asked for earlier
  // doesn't replace one asked for later.
  const asked = Date.now();
  const able = await askGate(`${gate.origin}${gate.path}/v1/screens?${new URLSearchParams({ site: env.ELAH_SITE_ID })}`);
  if (!((gateCache.get(key)?.asked ?? 0) > asked)) gateCache.set(key, { asked, at: Date.now(), able });
  return able;
}
const gateCache = new Map();

async function askGate(url) {
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      const response = await fetch(url, { redirect: "manual", signal: AbortSignal.timeout(GATE_CHECK_TIMEOUT_MS) });
      if (response.status === 404) return (await response.json().catch(() => null))?.error !== "unknown site";
      if (response.status < 500 || response.headers.get("x-vercel-error") === "FUNCTION_THROTTLED") return true;
    } catch {
      // no answer: once more
    }
  }
  return false;
}

/** Forget whether the gate could screen (for tests). */
export function clearGateCache() {
  gateCache.clear();
}

/**
 * How the visitor passed the screening, from its elah_screened cookie: "person", "assisted" (the click-only check),
 * "agent", or null when it has none, or
 * one that is forged, for another site or older than `within` seconds (the browser's own Max-Age binds nobody).
 */
async function screenedAs(request, env, within = SCREENED_SECONDS) {
  const value = cookieValue(request, SCREENED_COOKIE) || "";
  const [id, expires, kind, mac] = value.split(".");
  if (!id || !mac || mac !== await hmac(env, `screened:${env.ELAH_SITE_ID}:${id}.${expires}.${kind}`)) return null;
  return (Number(expires) - SCREENED_SECONDS + within) * 1000 > Date.now() ? kind : null;
}

// ---- The site's own confirmation (ELAH_CONFIRM_URL) --------------------------------------------------------------
// The same tickets, proofs and passes in every kit: integrations/confirm_cases.json.

/** The lower-case hex HMAC-SHA256 of `value`. */
async function hmacHex(secret, value) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(value));
  return [...new Uint8Array(mac)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** `given` is `wanted`, compared without telling by the time it takes how much of it was right. */
function sameText(given, wanted) {
  let diff = given.length ^ wanted.length;
  for (let i = 0; i < wanted.length; i += 1) diff |= (given.charCodeAt(i) || 0) ^ wanted.charCodeAt(i);
  return diff === 0;
}

/** A signed "ID.EXPIRES.POINT.MAC" that is genuine and unexpired, as { id, point, expires }, or null. `bound` is signed
 *  with it but not written in it: a pass is bound to the visitor it was given to (visitorBinding). */
async function openSigned(text, label, env, bound = "") {
  const [id, expires, point, mac, more] = String(text || "").split(".");
  if (more !== undefined || !mac || !/^\d{1,12}$/.test(expires) || !(Number(expires) * 1000 > Date.now())) return null;
  return sameText(mac, await hmacHex(env.ELAH_WORKER_SECRET, `${label}:${env.ELAH_SITE_ID}:${id}.${expires}.${point}${bound}`))
    ? { id, point, expires: Number(expires) } : null;
}

async function signed(label, point, seconds, env, id = randomId(), bound = "") {
  const value = `${id}.${Math.floor(Date.now() / 1000) + seconds}.${point}`;
  return `${value}.${await hmacHex(env.ELAH_WORKER_SECRET, `${label}:${env.ELAH_SITE_ID}:${value}${bound}`)}`;
}

/** The address and browser a pass is tied to: copied to another, it opens nothing. */
function visitorBinding(request) {
  return `\n${request.headers.get("cf-connecting-ip") || ""}\n${request.headers.get("user-agent") || ""}`;
}

/** One more use of the pass from ticket `id`; false once it has had its three, also when the ticket mints it again. */
function takeUse(id) {
  const now = Date.now();
  for (const [key, [, until]] of passUses) if (until < now || passUses.size > 5000) passUses.delete(key);
  const used = passUses.get(id)?.[0] ?? 0;
  if (used >= CONFIRMED_USES) return false;
  passUses.set(id, [used + 1, now + (TICKET_SECONDS + CONFIRMED_SECONDS) * 1000]);
  return true;
}

/** Send a held visitor to the site's own confirmation, with a ticket only this browser can come back with. */
async function toConfirmation(request, url, env, point, back) {
  const to = new URL(env.ELAH_CONFIRM_URL, url.origin);
  to.searchParams.set("action", point);
  to.searchParams.set("next", back);
  // A ticket already out stays the one: pressing again must not make a link the person was already sent useless.
  const had = cookieValue(request, TICKET_COOKIE), open = await openSigned(had, "confirm", env);
  const ticket = open?.point === point && open.expires > Date.now() / 1000 + 600 ? had : await signed("confirm", point, TICKET_SECONDS, env);
  to.searchParams.set("ticket", ticket);
  return new Response(null, { status: 303, headers: { location: to.toString(), "cache-control": "no-store",
    "set-cookie": `${TICKET_COOKIE}=${ticket}; Path=/; Max-Age=${TICKET_SECONDS}; HttpOnly; Secure; SameSite=Lax` } });
}

/** /elah/confirmed: the site confirmed the person who holds this ticket, so its step is open to this browser for a while. */
export async function confirmedReturn(request, url, env, ctx) {
  const next = localPath(url.searchParams.get("next"), url);
  if (!enforcing(env)) return new Response(null, { status: 303, headers: { location: next, "cache-control": "no-store" } });
  const ticket = url.searchParams.get("ticket") || "";
  const found = await openSigned(ticket, "confirm", env);
  const proof = found && await hmacHex(env.ELAH_CONFIRM_SECRET || env.ELAH_WORKER_SECRET, `confirmed:${ticket}`);
  if (!found || cookieValue(request, TICKET_COOKIE) !== ticket || !sameText(url.searchParams.get("proof") || "", proof)) {
    return new Response(confirmFailedPage(next), { status: 403, headers: {
      "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });
  }
  reportLead(ctx, env, request, "shop_confirmed");
  const headers = new Headers({ location: next, "cache-control": "no-store" });
  headers.append("set-cookie", `${TICKET_COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax`);
  headers.append("set-cookie", `${CONFIRMED_COOKIE}=${await signed("confirmed-pass", found.point, CONFIRMED_SECONDS, env, found.id, visitorBinding(request))}; Path=/; Max-Age=${CONFIRMED_SECONDS}; HttpOnly; Secure; SameSite=Lax`);
  return new Response(null, { status: 303, headers });
}

/** The site's confirmation, if this browser's cookie holds one for one of `points` with a use left: that point, else null. */
async function confirmedPoint(request, env, points) {
  const found = await openSigned(cookieValue(request, CONFIRMED_COOKIE), "confirmed-pass", env, visitorBinding(request));
  return found && points.includes(found.point) && takeUse(found.id) ? found.point : null;
}

/** A random id (18 bytes, base64url). */
function randomId() {
  return b64url(crypto.getRandomValues(new Uint8Array(18)));
}

/** What this Worker says about itself to the gate: its version, and the decision points it enforces. */
export function workerLine(env) {
  const names = enforcing(env) ? points(env).map(([name]) => name) : [];
  // ";mode=report" only while the owner is watching before blocking (the gate shows it on the site's page).
  return `v=${WORKER_VERSION};enforce=${enforcing(env) ? 1 : 0};points=${names.join(",")}${reportOnly(env) ? ";mode=report" : ""}`;
}

// ---- The owner's entrance rules -------------------------------------------------------------------------

// The agent families, as in elah-gate/elah_gate/agent_rules.py (keep them in step): user-agent tokens (lower
// case) and Web Bot Auth Signature-Agent hosts. "other" is every agent that doesn't say who it is, and the named AI
// fetchers that have no family of their own.
export const FAMILIES = {
  openai: { tokens: ["chatgpt-user", "oai-searchbot", "oai-adsbot", "gptbot"], hosts: ["chatgpt.com", "openai.com"] },
  anthropic: { tokens: ["claude-agent", "claude-user", "claude-searchbot", "claudebot", "claude-web", "anthropic-ai"], hosts: ["claude.ai", "anthropic.com"] },
  perplexity: { tokens: ["perplexity-user", "perplexitybot"], hosts: ["perplexity.ai"] },
  xai: { tokens: ["grok", "xai-"], hosts: ["x.ai", "grok.com", "cursorusercontent.com"] },
  google: { tokens: ["google-agent", "google-gemininotebook", "google-notebooklm", "google-cloudvertexbot", "google-gemini-cli"], hosts: ["agent.bot.goog"] },
  meta: { tokens: ["meta-externalagent", "meta-externalfetcher", "meta-webindexer", "hatchfeed", "manus-user", "meta-", "manus"], hosts: ["muse.ai", "meta.com", "manus.im"] },
  instinct: { tokens: [], hosts: [] },
  amazon: { tokens: ["amazonbot", "amzn-user", "novaact"], hosts: [] },
  bytedance: { tokens: ["bytespider"], hosts: [] },
  exa: { tokens: ["exabot", "exauser", "exasearchbot"], hosts: ["exa.ai"] },
  mistral: { tokens: ["mistralai-"], hosts: [] },
  moonshot: { tokens: ["kimi-user", "kimi-searchbot", "kimibot", "kimi-"], hosts: [] },
  deepseek: { tokens: ["deepseekbot", "deepseek-harness"], hosts: [] },
  cloud: { tokens: ["cloudflarebrowserrenderingcrawler", "kernelsearchbot", "browserbase", "hyperbrowser", "anchorbrowser", "browserless", "lightpanda", "apify"], hosts: ["browserbase.com", "hyperbrowser.ai", "kernel.sh", "anchorbrowser.io", "apify.com", "web-bot-auth.cloudflare-browser-rendering-085.workers.dev"] },
  other: { tokens: ["duckassistbot", "youbot", "cohere-ai", "chatglm-spider", "minimaxagent", "ccbot", "diffbot", "genspark", "fellou", "skyvern", "browser-use", "browseruse", "playwright", "puppeteer", "selenium", "phantomjs"], hosts: ["assistbot.duckduckgo.com", "you.com"] },
};
// Search engines, by the name in their user agent, and the domains their addresses' reverse DNS names are under (from
// each engine's own documentation; DuckDuckBot has none). google.com isn't here: Google's translate and fetch proxies
// use it too, and those carry their user's own user agent.
const SEARCH_CRAWLERS = {
  googlebot: [".googlebot.com"], bingbot: [".search.msn.com"], applebot: [".applebot.apple.com"], duckduckbot: [],
  yandexbot: [".spider.yandex.com"], baiduspider: [".crawl.baidu.com", ".crawl.baidu.jp"],
};
const DNS_URL = "https://cloudflare-dns.com/dns-query";
const DNS_TIMEOUT_MS = 1500;
const CRAWLER_CACHE_MS = 3_600_000;          // how long a proof (or a disproof) is reused
const CRAWLER_RETRY_MS = 60_000;             // how soon to retry when DNS couldn't be asked
const CRAWLER_CACHE_MAX = 500;
// Addresses already looked up: "<engine>|<address>" -> { at, result }.
const crawlerCache = new Map();
const ACCESS_CACHE_MS = 60_000;
const ACCESS_TIMEOUT_MS = 3000;
const COLD_TIMEOUT_MS = 1200;       // the first list, when the owner gave a fallback to use meanwhile
// The entrance list per gate and site: { at, entry, extra, actions } (entry: family -> "allow" | "block", or null for
// none; extra: the names the gate added since this Worker was released; actions: the action rules, both already cleaned).
const accessCache = new Map();

// What the gate may add to a family without a new Worker (elah-gate/elah_gate/family_updates.py: keep the rules in
// step). Names only, only to a family that is built in, only ever to turn a visitor away: never a name a person's
// browser carries, never a host anyone can publish a key directory on, and never more than a few.
const MAX_TOKENS_PER_FAMILY = 30;
const MAX_HOSTS_PER_FAMILY = 5;
const GENERIC_TOKENS = new Set(["mozilla", "chrome", "chromium", "safari", "applewebkit", "webkit", "gecko", "firefox", "edg",
  "edge", "opr", "opera", "version", "mobile", "windows", "linux", "android", "iphone", "ipad", "macintosh", "intel", "like",
  "khtml", "crios", "fxios", "samsungbrowser", "compatible", "x11", "wow64", "win64", "bot", "crawler", "spider", "agent",
  "user", "browser", "headless", "python", "curl", "java", "node", "go-http-client",
  "duckduckgo", "facebook", "facebookexternalhit", "googlebot", "bingbot", "applebot", "duckduckbot", "yandexbot", "baiduspider"]);
const BROWSER_AGENTS = [
  "mozilla/5.0 (macintosh; intel mac os x 10_15_7) applewebkit/537.36 (khtml, like gecko) chrome/131.0.0.0 safari/537.36",
  "mozilla/5.0 (windows nt 10.0; win64; x64) applewebkit/537.36 (khtml, like gecko) chrome/131.0.0.0 safari/537.36 edg/131.0.0.0",
  "mozilla/5.0 (iphone; cpu iphone os 18_1 like mac os x) applewebkit/605.1.15 (khtml, like gecko) version/18.1 mobile/15e148 safari/604.1",
  "mozilla/5.0 (x11; linux x86_64; rv:133.0) gecko/20100101 firefox/133.0",
  "mozilla/5.0 (linux; android 14; pixel 8) applewebkit/537.36 (khtml, like gecko) chrome/131.0.0.0 mobile safari/537.36",
];
const SHARED_HOSTING = ["workers.dev", "pages.dev", "vercel.app", "netlify.app", "github.io", "githubusercontent.com",
  "herokuapp.com", "amazonaws.com", "on.aws", "cloudfront.net", "azurewebsites.net", "appspot.com", "googleusercontent.com",
  "web.app", "firebaseapp.com", "onrender.com", "fly.dev", "railway.app", "ngrok.io", "ngrok-free.app", "trycloudflare.com"];

function tokenOk(t) {
  if (typeof t !== "string" || t.length < 5 || t.length > 48 || !/^[a-z0-9][a-z0-9._-]*$/.test(t)) return false;
  if (GENERIC_TOKENS.has(t) || GENERIC_TOKENS.has(t.replace(/^[-._]+|[-._]+$/g, ""))) return false;
  return !BROWSER_AGENTS.some((a) => a.includes(t));
}

function hostOk(h) {
  if (typeof h !== "string" || h.length > 100 || !/^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$/.test(h) || h.length < 4) return false;
  return !SHARED_HOSTING.some((x) => h === x || h.endsWith("." + x));
}

/** The usable part of the gate's "families" claim: { family: { tokens, hosts } }, or {} when it isn't one. */
export function cleanFamilies(raw) {
  const out = {};
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return out;
  for (const [key, value] of Object.entries(raw)) {
    if (!Object.hasOwn(FAMILIES, key) || !value || typeof value !== "object") continue;
    const tokens = [...new Set((Array.isArray(value.tokens) ? value.tokens : []).filter(tokenOk))].slice(0, MAX_TOKENS_PER_FAMILY);
    const hosts = [...new Set((Array.isArray(value.hosts) ? value.hosts : []).filter(hostOk))].slice(0, MAX_HOSTS_PER_FAMILY);
    if (tokens.length || hosts.length) out[key] = { tokens, hosts };
  }
  return out;
}

/** The family a host belongs to (a Signature-Agent platform), or null. `extra` is what the gate added (learned). */
function familyOfHost(host, extra = null) {
  const h = String(host || "").toLowerCase().replace(/^https?:\/\//, "").split(/[/:"]/)[0];
  if (!h) return null;
  for (const [key, f] of Object.entries(FAMILIES)) {
    if ([...f.hosts, ...(extra?.[key]?.hosts ?? [])].some((x) => h === x || h.endsWith("." + x))) return key;
  }
  return null;
}

/**
 * The family a request names itself as, "crawler" for one that only names a search engine, or null when it doesn't
 * say. Cloudflare's own bot score counts too: likely automated and not a verified bot is "other". All of it is only
 * what the request says (the score apart): "crawler" lets nobody in (see entrance). `extra` is the names the gate
 * added since this Worker was released (learnedFamilies): they only ever add to a family that is built in.
 */
export function declaredFamily(request, extra = null) {
  const signer = request.headers.get("signature-agent");
  if (signer) {
    const quoted = /"([^"]+)"/.exec(signer);
    const fam = familyOfHost(quoted ? quoted[1] : signer, extra);
    if (fam) return fam;
  }
  const ua = (request.headers.get("user-agent") || "").toLowerCase();
  for (const [key, f] of Object.entries(FAMILIES)) {
    if ([...f.tokens, ...(extra?.[key]?.tokens ?? [])].some((t) => ua.includes(t))) return key;
  }
  if (ua.includes("headlesschrome")) return "other";
  if (looksAutomated(request)) return "other";
  return crawlerName(request) ? "crawler" : null;
}

/** True if the bot score says likely automated. 0 isn't a score: Cloudflare didn't compute one. */
function automatedScore(bm) {
  return typeof bm?.score === "number" && bm.score > 0 && bm.score < AUTOMATED_BELOW;
}

/** True if Cloudflare's bot score says likely automated, and Cloudflare hasn't verified which bot it is. */
function looksAutomated(request) {
  const bm = request.cf?.botManagement;
  return !bm?.verifiedBot && automatedScore(bm);
}

/** Cloudflare's own request metadata, never visitor headers. Its documented ChatGPT Agent detection ID
 *  names OpenAI only when Bot Management also says this request is a verified bot. This is edge proof,
 *  distinct from a Web Bot Auth signature verified by Gate. */
function trustedEdgeFamily(request) {
  const bm = request.cf?.botManagement;
  return bm?.verifiedBot === true && Array.isArray(bm.detectionIds)
    && bm.detectionIds.some((id) => id === 129220581) ? "openai" : null;
}

/** The search engine the request's user agent names, or null. Anyone can write the name. */
function crawlerName(request) {
  const ua = (request.headers.get("user-agent") || "").toLowerCase();
  return Object.keys(SEARCH_CRAWLERS).find((c) => ua.includes(c)) || null;
}

/** An IP address as its reverse-DNS name, or null if it isn't one. */
function reverseName(ip) {
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (v4) return v4.slice(1).reverse().join(".") + ".in-addr.arpa";
  const nibbles = ipv6Nibbles(ip);
  return nibbles && nibbles.split("").reverse().join(".") + ".ip6.arpa";
}

/** An IPv6 address as its 32 hex digits, or null. */
function ipv6Nibbles(ip) {
  if (!/^[0-9a-f:]+$/i.test(ip) || !ip.includes(":")) return null;
  const halves = ip.toLowerCase().split("::");
  if (halves.length > 2) return null;
  const groups = halves.map((half) => (half ? half.split(":") : []));
  const missing = 8 - groups.flat().length;
  if (halves.length === 1 ? missing !== 0 : missing < 1) return null;
  const all = halves.length === 1 ? groups[0] : [...groups[0], ...Array(missing).fill("0"), ...groups[1]];
  return all.every((g) => /^[0-9a-f]{1,4}$/.test(g)) ? all.map((g) => g.padStart(4, "0")).join("") : null;
}

/** The DNS records of `name` (PTR 12, A 1, AAAA 28): [] when there are none; throws when DNS can't be asked. */
async function dnsRecords(name, type) {
  const response = await fetch(`${DNS_URL}?${new URLSearchParams({ name, type: String(type) })}`,
    { headers: { accept: "application/dns-json" }, signal: AbortSignal.timeout(DNS_TIMEOUT_MS) });
  if (!response.ok) throw new Error("DNS lookup failed");
  const answer = await response.json();
  if (answer.Status !== 0 && answer.Status !== 3) throw new Error("DNS lookup failed"); // 3: no such name
  return (answer.Answer || []).filter((r) => r.type === type).map((r) => String(r.data).toLowerCase());
}

/**
 * Is this request really from the search engine its user agent names? "yes" when Cloudflare verified it or its
 * address's reverse DNS name is the engine's and leads back to the address; "no" when DNS says otherwise; "unknown"
 * when DNS couldn't be asked. `trustFlag` false: DNS alone decides.
 */
export async function provenCrawler(request, trustFlag = true) {
  const engine = crawlerName(request);
  if (!engine) return "no";
  if (trustFlag && request.cf?.botManagement?.verifiedBot) return "yes";
  // Set by Cloudflare itself: a visitor can't choose it.
  const ip = request.headers.get("cf-connecting-ip") || "";
  const reverse = reverseName(ip);
  const domains = SEARCH_CRAWLERS[engine];
  if (!reverse || !domains.length) return "no";
  const key = `${engine}|${ip}`;
  const cached = crawlerCache.get(key);
  if (cached && Date.now() - cached.at < (cached.result === "unknown" ? CRAWLER_RETRY_MS : CRAWLER_CACHE_MS)) return cached.result;
  let result = "no";
  try {
    const v6 = ip.includes(":");
    const names = (await dnsRecords(reverse, 12)).map((n) => n.replace(/\.$/, "")).filter((n) => domains.some((d) => n.endsWith(d)));
    for (const name of names.slice(0, 2)) {
      const back = await dnsRecords(name, v6 ? 28 : 1);
      if (back.some((a) => (v6 ? ipv6Nibbles(a) === ipv6Nibbles(ip) : a === ip))) result = "yes";
    }
  } catch {
    result = "unknown";
  }
  if (crawlerCache.size >= CRAWLER_CACHE_MAX) crawlerCache.delete(crawlerCache.keys().next().value);
  crawlerCache.delete(key);
  crawlerCache.set(key, { at: Date.now(), result });
  return result;
}

/** Forget the proven and disproven search engines (for tests). */
export function clearCrawlerCache() {
  crawlerCache.clear();
}

/**
 * The owner's entrance list from the gate (signed), cached a minute; the last good one if the gate is down. When the
 * list is a minute old and the Worker can run work after its answer (`ctx.waitUntil`), the old list answers at once and
 * is refreshed in the background, so no visitor waits for the gate once a minute. Until a list has ever been read, the
 * wait is short when the owner gave a fallback (ELAH_ENTRANCE_RULES "fallback").
 */
export async function accessRules(env, ctx) {
  const gate = gateBase(env);
  if (!gate || !env?.ELAH_SITE_ID) return null;
  const key = `${gate.origin}${gate.path}|${env.ELAH_SITE_ID}`;
  const cached = accessCache.get(key);
  if (cached && Date.now() - cached.at < ACCESS_CACHE_MS) return cached.entry;
  if (cached && ctx?.waitUntil) {
    if (!cached.refreshing) {
      cached.refreshing = loadAccess(env, gate, key, ACCESS_TIMEOUT_MS).finally(() => { cached.refreshing = null; });
      ctx.waitUntil(cached.refreshing);
    }
    return cached.entry;
  }
  const cold = Object.keys(entranceRules(env).fallback).length > 0;
  return loadAccess(env, gate, key, cold && !cached ? COLD_TIMEOUT_MS : ACCESS_TIMEOUT_MS);
}

async function loadAccess(env, gate, key, timeoutMs) {
  const cached = accessCache.get(key);
  let entry = cached?.entry ?? null;
  let extra = cached?.extra ?? {};
  let actions = cached?.actions ?? [];
  try {
    const response = await fetch(`${gate.origin}${gate.path}/v1/access?${new URLSearchParams({ site: env.ELAH_SITE_ID })}`,
      { signal: AbortSignal.timeout(timeoutMs) });
    if (response.ok) {
      const claims = await verifyToken((await response.json()).token, env);
      if (claims?.elah?.kind === "access" && claims.elah.entry && typeof claims.elah.entry === "object") {
        entry = claims.elah.entry;
        extra = cleanFamilies(claims.elah.families);
        actions = cleanActions(claims.elah.actions);
      }
    }
  } catch {
    // the gate is unreachable: keep the last list (or none) and try again in a minute
  }
  accessCache.set(key, { at: Date.now(), entry, extra, actions });
  return entry;
}

/** The names the gate added to the built-in families (from the last entrance list read; {} before there is one). */
export function learnedFamilies(env) {
  const gate = gateBase(env);
  if (!gate || !env?.ELAH_SITE_ID) return {};
  return accessCache.get(`${gate.origin}${gate.path}|${env.ELAH_SITE_ID}`)?.extra ?? {};
}

/** The action rules from the last entrance list read ([] before there is one, or when it has none). */
export function learnedActions(env) {
  const gate = gateBase(env);
  if (!gate || !env?.ELAH_SITE_ID) return [];
  return accessCache.get(`${gate.origin}${gate.path}|${env.ELAH_SITE_ID}`)?.actions ?? [];
}

/** Forget the cached entrance lists (for tests). */
export function clearAccessCache() {
  accessCache.clear();
  visitReported.clear();
  edgeReported.clear();
}

/** True when the owner set ELAH_ENTRANCE_MODE to "report": watch first, block nothing. Any other value blocks. */
export function reportOnly(env) {
  return String(env?.ELAH_ENTRANCE_MODE ?? "").trim().toLowerCase() === "report";
}

// ---- How a blocked agent is turned away, and where (ELAH_ENTRANCE_RULES) ------------------------------------
// One optional variable, JSON, the same in the Worker, the Node kit and the Python kit (shared cases:
// integrations/entrance_cases.json). Unset means today's behaviour: a blocked family gets the 403 page everywhere.
//   { "actions":  { "openai": "limit", "*": "block" },            how a family the owner BLOCKED is turned away
//     "paths":    [ { "paths": ["/checkout*", "POST /api/*"], "families": ["other", "openai"], "action": "block" } ],
//     "fallback": { "openai": "block" } }                          blocked families to use until a list has been read
// Actions: block (403 page), limit / limit:SECONDS (429 with Retry-After), payment (402, a status and a message only),
// confirm (403: its person must open the page), delay:MS (waits up to 3000 ms, then lets the request in: Worker only,
// in the kits it is a 429). "paths" can only tighten what the owner set in ELAH Monitor → Controls: a family allowed
// there is turned away on those paths; one blocked there is never let in. Anything malformed is ignored.
const ACTION_NAMES = ["block", "limit", "payment", "confirm", "delay"];
const MAX_DELAY_MS = 3000;
const MAX_RETRY_SECONDS = 3600;
const DEFAULT_RETRY_SECONDS = 60;
const MAX_PATH_RULES = 20;
const MAX_PATH_PATTERNS = 10;
const ANY_METHOD = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"];

/** "limit:30" -> "limit:30"; a valid action written some other way, normalised; anything else null. */
export function cleanAction(value) {
  const match = /^\s*([a-z]+)(?::(\d{1,6}))?\s*$/i.exec(String(value ?? ""));
  if (!match) return null;
  const name = match[1].toLowerCase();
  if (!ACTION_NAMES.includes(name)) return null;
  if (name === "delay") return `delay:${Math.min(Number(match[2] ?? 1000), MAX_DELAY_MS)}`;
  if (name === "limit") return `limit:${Math.min(Math.max(Number(match[2] ?? DEFAULT_RETRY_SECONDS), 1), MAX_RETRY_SECONDS)}`;
  return match[2] === undefined ? name : null;
}

/** ELAH_ENTRANCE_RULES as { actions, paths, fallback }, each part empty when missing or unusable. */
export function entranceRules(env) {
  const none = { actions: {}, paths: [], fallback: {} };
  let raw = env?.ELAH_ENTRANCE_RULES;
  if (typeof raw === "string") {
    try { raw = JSON.parse(raw); } catch { return none; }
  }
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return none;
  const family = (key) => key === "*" || Object.hasOwn(FAMILIES, key);
  const out = { actions: {}, paths: [], fallback: {} };
  for (const [key, value] of Object.entries(raw.actions && typeof raw.actions === "object" ? raw.actions : {})) {
    const action = cleanAction(value);
    if (family(key) && action) out.actions[key] = action;
  }
  for (const [key, value] of Object.entries(raw.fallback && typeof raw.fallback === "object" ? raw.fallback : {})) {
    if (Object.hasOwn(FAMILIES, key) && value === "block") out.fallback[key] = "block";
  }
  for (const rule of (Array.isArray(raw.paths) ? raw.paths : []).slice(0, MAX_PATH_RULES)) {
    const action = cleanAction(rule?.action);
    const patterns = [];
    for (const text of (Array.isArray(rule?.paths) ? rule.paths : []).slice(0, MAX_PATH_PATTERNS)) {
      const match = /^\s*(?:([A-Z]+)\s+)?(\/\S{0,200})\s*$/.exec(String(text));
      if (match) for (const method of match[1] ? [match[1]] : ANY_METHOD) patterns.push([method, match[2]]);
    }
    const names = (Array.isArray(rule?.families) ? rule.families : ["*"]).map(String);
    const families = names.includes("*") ? Object.keys(FAMILIES) : names.filter((f) => Object.hasOwn(FAMILIES, f));
    if (action && patterns.length && families.length) out.paths.push({ patterns, families, action });
  }
  return out;
}

/** The action each family gets on this request's path from the owner's path rules (the first rule that matches wins). */
export function pathActions(request, url, rules) {
  const found = {};
  if (!rules.paths.length) return found;
  const map = {};
  rules.paths.forEach((rule, i) => rule.patterns.forEach(([method, path], j) => { map[`r${i}_${j}`] = `${method} ${path}`; }));
  const hit = new Set(matchPoints(request, url, { ELAH_POINTS: map }).map((name) => Number(/^r(\d+)_/.exec(name)[1])));
  rules.paths.forEach((rule, i) => {
    if (!hit.has(i)) return;
    for (const family of rule.families) if (!Object.hasOwn(found, family)) found[family] = rule.action;
  });
  return found;
}

/** What to do with a visitor of `family` the entrance rules stop: the path's action, else the family's, else block. */
export function actionFor(family, rules, overrides = {}) {
  const own = (map, key) => (Object.hasOwn(map, key) ? map[key] : undefined);       // "constructor" is no family
  return own(overrides, family) ?? own(rules.actions, family) ?? own(rules.actions, "*") ?? "block";
}

const delayed = new WeakMap();     // a "delay" response -> milliseconds; fetch() waits, then lets the request in
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** True when a client asks for a page rather than data: it is shown a page, anything else gets JSON. */
function wantsPage(request) {
  return (request.method === "GET" || request.method === "HEAD") && (request.headers.get("accept") || "").includes("text/html");
}

/** The response for `action` (never "block": that is blockedPage()), for the request that was stopped. */
function turnedAway(request, action, family) {
  const [name, arg] = action.split(":");
  const page = wantsPage(request);
  const json = (status, error, message, extra = {}) => new Response(JSON.stringify({ error, message }), { status, headers: {
    "content-type": "application/json", "cache-control": "no-store", ...extra } });
  const html = (status, title, text, extra = {}) => new Response(
    `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${title}</title></head>
<body style="font-family: system-ui, sans-serif; max-width: 34rem; margin: 3rem auto; padding: 0 1rem; line-height: 1.5"><h1>${title}</h1><p>${text}</p></body></html>`,
    { status, headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", ...extra } });
  if (name === "limit") {
    const text = "This website limits how often AI agents may ask. Wait, then try again.";
    const headers = { "retry-after": arg ?? String(DEFAULT_RETRY_SECONDS), "x-elah": "agent-limited" };
    return page ? html(429, "Too many requests", text, headers) : json(429, "elah_rate_limited", text, headers);
  }
  if (name === "payment") {
    const text = "This website asks AI agents to arrange access with its owner first. Tell your user.";
    return page ? html(402, "Access for AI agents needs an agreement", text, { "x-elah": "agent-payment-required" })
      : json(402, "elah_agreement_required", text, { "x-elah": "agent-payment-required" });
  }
  if (name === "confirm") {
    const back = localPath(new URL(request.url).pathname, new URL(request.url));
    const text = "An AI agent is trying to open this page. The site asks its person to open it themselves.";
    return page ? new Response(confirmPage("open this page", back), { status: 403, headers: {
      "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "x-elah": "agent-confirm" } })
      : json(403, "elah_confirm", text, { "x-elah": "agent-confirm" });
  }
  const response = new Response(null, { status: 204 });          // delay: nothing to send; fetch() waits and goes on
  delayed.set(response, Number(arg ?? 1000));
  return response;
}

/** The site's response, plus the header that says what the entrance rules did: "would-block" (report-only) or "delayed". */
function marked(response, mark = "would-block") {
  const copy = new Response(response.body, response);
  copy.headers.set("x-elah-entrance", mark);
  return copy;
}

/**
 * The owner blocked this visitor's agent family: the 403 that stops it. Otherwise null. A search engine is never
 * turned away, but has to be one: its name in a user agent doesn't skip these rules.
 */
export async function entrance(request, env, ctx) {
  const rules = entranceRules(env);
  const overrides = rules.paths.length ? pathActions(request, new URL(request.url), rules) : {};
  // Until a list has ever been read, the owner's own fallback (ELAH_ENTRANCE_RULES "fallback") stands in for it.
  const entry = (await accessRules(env, ctx)) ?? (Object.keys(rules.fallback).length ? rules.fallback : null);
  const listed = entry && Object.values(entry).includes("block");
  if (!listed && !Object.keys(overrides).length) return null;
  // Whatever anyone can put on (a user agent, an unverified Signature-Agent, a page marker, a browser's fingerprint)
  // can only block a visitor, never let it in. A path rule can only add to what the owner blocked in Controls.
  const blocked = (family) => entry?.[family] === "block" || Object.hasOwn(overrides, family);
  const declared = declaredFamily(request, learnedFamilies(env));
  let hit = { family: declared, basis: "declared" };
  let why = null;           // the family whose rule stopped it (its action decides how)
  // Cloudflare's own score isn't the visitor's to choose: a name it adds doesn't hide that it looks automated.
  if (blocked(declared)) why = declared;
  else if (looksAutomated(request) && blocked("other")) why = "other";
  if (!why && hasSignals(request)) {
    // ELAH's signed verdict judges an agent that ran the page. Only a verified signature ("signed") names its family
    // for certain; any other agent is also "other", whatever family it looks like.
    const flow = await readSignals(request, env);
    const v = flow?.visitor || {};
    if (isAgent(flow) || v.family) {
      if (v.family && Object.hasOwn(FAMILIES, v.family)) hit = { family: v.family, basis: BASES.includes(v.family_basis) ? v.family_basis : "fingerprint" };
      const certain = v.family_basis === "signed" && Object.hasOwn(FAMILIES, v.family);
      if (blocked(v.family)) why = v.family;
      else if (!certain && blocked("other")) why = "other";
    }
  }
  if (!why) return null;
  const crawler = await provenCrawler(request);
  if (crawler === "yes") return null;
  // DNS couldn't be asked: not let in, but told to come back, so a real search engine keeps the page in its index.
  if (crawler === "unknown") {
    return new Response(UNAVAILABLE, { status: 503, headers: {
      "content-type": "text/plain; charset=utf-8", "cache-control": "no-store", "retry-after": "120", "x-elah": "crawler-unproven" } });
  }
  const action = actionFor(why, rules, overrides);
  const response = action === "block"
    ? new Response(blockedPage(), { status: 403, headers: {
      "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "x-elah": "agent-blocked" } })
    : turnedAway(request, action, why);
  if (!Object.hasOwn(FAMILIES, hit.family)) hit = { family: "other", basis: "fingerprint" };
  blockedHit.set(response, hit);
  return response;
}

// ---- Action rules: what an agent may do at a method and path ----------------------------------------
// The "actions" claim of the signed entrance list (README, "Action rules"):
//   [{ "method": "POST", "path": "/checkout/payment", "outcome": "step_up_agent_auth", "families": ["all"] }]
// The most specific rule that matches wins. People are never touched, and anything the Worker can't read allows.

// Strictest last: a request that reads as two things (an odd spelling, two possible families) gets the stricter rule.
const OUTCOMES = ["allow", "monitor", "step_up_agent_auth", "step_up_human", "block"];
const MAX_ACTION_RULES = 200;

/** One rule's path as segments: "*" alone in a segment is any one segment, "*" at the end is "everything after". */
function actionPath(raw) {
  const text = typeof raw === "string" ? raw.trim() : "";
  if (!text.startsWith("/") || text.length > 200 || /[?#\s]/.test(text)) return null;
  const prefix = text.endsWith("*");
  const written = text.replace(/\*+$/, "");
  const segments = decodeOnce(asAddress(written)).replace(/\/{2,}/g, "/").split("/");
  if (!prefix && segments.length > 2 && segments.at(-1) === "") segments.pop();
  if (segments.some((s) => s !== "*" && s.includes("*"))) return null;
  const stars = segments.filter((s) => s === "*").length + (prefix ? 1 : 0);
  return { prefix, segments, stars, literal: segments.filter((s) => s !== "*").join("/").length };
}

/**
 * The usable part of the gate's "actions" claim, ready to match; [] when it isn't a list. An outcome this Worker doesn't
 * know means "allow" (it still wins over a less specific rule); a rule whose method, path or families can't be read is
 * dropped.
 */
export function cleanActions(raw) {
  const out = [];
  for (const rule of (Array.isArray(raw) ? raw : []).slice(0, MAX_ACTION_RULES)) {
    const method = String(rule?.method ?? "*").trim().toUpperCase();
    const path = actionPath(rule?.path);
    const names = rule?.families === undefined ? ["all"] : rule.families;
    if (!path || !/^([A-Z]+|\*)$/.test(method) || !Array.isArray(names)) continue;
    const families = names.includes("all") ? null : names.filter((f) => Object.hasOwn(FAMILIES, f));
    if (families && !families.length) continue;
    // A condition that can't be read must not widen the rule to every request: the whole rule is dropped.
    const when = rule.when ?? null;
    if (when && !["field", "value"].every((k) => typeof when[k] === "string" && when[k].length > 0 && when[k].length <= 200)) continue;
    out.push({ ...path, method, families, when, outcome: OUTCOMES.includes(rule.outcome) ? rule.outcome : "allow" });
  }
  return out;
}

function pathMatches(rule, reading) {
  const want = rule.segments;
  if (rule.prefix ? reading.length < want.length - 1 : reading.length !== want.length) return false;
  for (let i = 0; i < want.length; i += 1) {
    const have = reading[i];
    if (rule.prefix && i === want.length - 1) {
      // "/checkout/*" is also "/checkout": many sites serve both.
      return want[i] === "" || (have !== undefined && (want[i] === "*" ? have !== "" : have.startsWith(want[i])));
    }
    if (want[i] === "*" ? !have : have !== want[i]) return false;
  }
  return true;
}

/** Positive when `a` is more specific than `b` for this family: path first, then a condition, the method, the family. */
function moreSpecific(a, b) {
  const score = (r) => [r.stars ? 0 : 1, r.literal, -r.stars, r.when ? 1 : 0, r.method === "*" ? 0 : 1, r.families ? 1 : 0];
  const x = score(a);
  const y = score(b);
  const i = x.findIndex((value, n) => value !== y[n]);
  return i < 0 ? 0 : x[i] - y[i];
}

/**
 * The rules this request may fall under: for each way a site may read its address (readings), the rules that match it.
 * One pass over the rules, so the work grows with their number only. An address too long to read may be any of them.
 */
export function matchActions(request, url, rules) {
  const method = request.method === "HEAD" ? "GET" : request.method;
  const mine = rules.filter((r) => r.method === "*" || r.method === method);
  if (!mine.length) return [];
  if (url.pathname.length > MAX_PATH || decodeOnce(decodeOnce(url.pathname)).split("/").length > MAX_SEGMENTS) return mine.map((r) => [r]);
  const { whole, passed } = readings(url.pathname, request.method);
  const groups = [];
  for (const [set, onlyPrefix] of [[whole, false], [passed, true]]) {
    for (const reading of set) {
      const segments = reading.split("/");
      const found = mine.filter((r) => (!onlyPrefix || r.prefix) && pathMatches(r, segments));
      if (found.length) groups.push(found);
    }
  }
  return groups;
}

/**
 * The strictest outcome among, for each reading and each family the visitor may be, the most specific rule; or null.
 * `fields` is what the request submits (submittedFields). null means it couldn't be read: a rule with a condition
 * might then apply, so it counts beside the plain winner.
 */
export function actionOutcome(groups, families, fields = null) {
  let worst = null;
  const take = (outcome) => { if (worst === null || OUTCOMES.indexOf(outcome) > OUTCOMES.indexOf(worst)) worst = outcome; };
  for (const group of groups) {
    for (const family of families) {
      let best = null;
      for (const rule of group) {
        if (rule.families && !rule.families.includes(family)) continue;
        if (rule.when) {
          if (!fields) { take(rule.outcome); continue; }
          if (!fields.get(rule.when.field)?.has(rule.when.value)) continue;
        }
        const order = best ? moreSpecific(rule, best) : 1;
        if (order > 0 || (order === 0 && OUTCOMES.indexOf(rule.outcome) > OUTCOMES.indexOf(best.outcome))) best = rule;
      }
      if (best) take(best.outcome);
    }
  }
  return worst;
}

const MAX_BODY_BYTES = 65536;

/** A copy of a request's body, at most 64 KB; null when it's longer or can't be read. The site still gets the whole body. */
async function bodyCopy(request) {
  if (!request.body) return new Uint8Array();
  try {
    const reader = request.clone().body.getReader();
    const chunks = [];
    let size = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.length;
      if (size > MAX_BODY_BYTES) {
        reader.cancel().catch(() => {});            // not awaited: the other copy is still unread
        return null;
      }
      chunks.push(value);
    }
    return new Uint8Array(await new Blob(chunks).arrayBuffer());
  } catch {
    return null;
  }
}

/** A standard Request as it arrived: its method, its address (with `origin`, the visitor's) and its body. */
async function asReceived(request, origin) {
  const sent = request.url.split("#")[0];
  return { method: request.method, url: origin + sent.slice(new URL(sent).origin.length), body: await bodyCopy(request) };
}

/**
 * The fields a request submits, name -> set of values, for rules with "when": the query string of a GET or HEAD, else a
 * form or JSON body (top level) of at most 64 KB. null when they can't be read. The site still gets the whole body.
 */
export async function submittedFields(request, url) {
  const fields = new Map();
  const add = (name, value) => fields.set(name, (fields.get(name) ?? new Set()).add(String(value)));
  if (request.method === "GET" || request.method === "HEAD") {
    for (const [name, value] of url.searchParams) add(name, value);
    return fields;
  }
  const data = await bodyCopy(request);
  if (!data || !data.length) return data && fields;
  const type = request.headers.get("content-type") || "";
  try {
    const body = new Response(data, { headers: { "content-type": type } });
    const kind = type.split(";")[0].trim().toLowerCase();
    if (kind === "application/x-www-form-urlencoded" || kind === "multipart/form-data") {
      for (const [name, value] of await body.formData()) add(name, value);
    } else if (kind === "application/json" || kind.endsWith("+json")) {
      for (const [name, value] of Object.entries(await body.json())) add(name, value);
    } else return null;
    return fields;
  } catch {
    return null;
  }
}

/** The agent families a visitor may be (as the entrance rules judge it) and what to report; null for a person. */
async function agentIdentity(request, env) {
  const families = new Set();
  let hit = null;
  const declared = declaredFamily(request, learnedFamilies(env));
  if (declared && declared !== "crawler") {
    families.add(declared);
    hit = { family: declared, basis: "declared" };
  }
  if (looksAutomated(request)) families.add("other");
  if (hasSignals(request)) {
    const flow = await readSignals(request, env);
    const v = flow?.visitor || {};
    if (isAgent(flow) || v.family) {
      const known = Object.hasOwn(FAMILIES, v.family);
      if (known) {
        families.add(v.family);
        hit = { family: v.family, basis: BASES.includes(v.family_basis) ? v.family_basis : "fingerprint" };
      }
      if (!known || v.family_basis !== "signed") families.add("other");
    }
  }
  if (!families.size) return null;
  return { families, hit: hit ?? { family: "other", basis: "fingerprint" } };
}

/**
 * What the action rules say about this request: null (no rule, or a person), else { outcome, hit, response? }.
 * With `response` the request must not reach the site. outcome: allow, monitor, verified, block, step_up_*, crawler.
 */
export async function actionFilter(request, url, env) {
  const rules = learnedActions(env);
  if (!rules.length) return null;
  const groups = matchActions(request, url, rules);
  if (!groups.length) return null;                          // nothing to decide: the visitor isn't even looked at
  const who = await agentIdentity(request, env);
  if (!who) return null;
  const fields = groups.some((g) => g.some((r) => r.when)) ? await submittedFields(request, url) : null;
  let outcome = actionOutcome(groups, who.families, fields);
  let { hit } = who;
  let proof = null;
  let asked = null;
  if (outcome === "step_up_agent_auth") {
    asked = await asReceived(request, new URL(request.url).origin);
    proof = await actionProof(request, asked, who.families, { observe: env.ELAH_IDENTITY_PILOT === "1", gate: env.ELAH_GATE_URL, siteId: env.ELAH_SITE_ID, proxyKey: env.ELAH_PROXY_KEY });
    const judged = provenOutcome(proof, groups, fields);
    outcome = judged.outcome;
    hit = judged.hit || hit;
  }
  if (outcome === null) return null;
  if (outcome === "allow" || outcome === "monitor" || outcome === "verified") return { outcome, hit };
  // A search engine is never turned away, once it proves to be one (as at the entrance).
  // Cloudflare's general "verified bot" says it is some known bot, not which: for a protected step only DNS counts.
  const crawler = await provenCrawler(request, outcome !== "step_up_agent_auth");
  if (crawler === "yes") return null;
  if (crawler === "unknown") {
    return { outcome: "crawler", hit, response: new Response(UNAVAILABLE, { status: 503, headers: {
      "content-type": "text/plain; charset=utf-8", "cache-control": "no-store", "retry-after": "120", "x-elah": "crawler-unproven" } }) };
  }
  const response = outcome === "block" ? actionBlocked()
    : outcome === "step_up_human" ? await humanStepUp(request, url, env, hit)
      : agentAuthStepUp(request, proof, asked.body === null || asked.body.length > 0);
  return { outcome, hit, response };
}

function actionMarked(response, mark) {
  const copy = new Response(response.body, response);
  copy.headers.set("x-elah-action", mark);
  return copy;
}

function actionBlocked() {
  return new Response("This website doesn't let AI agents do this. Tell your user to do it themselves.", { status: 403, headers: {
    "content-type": "text/plain; charset=utf-8", "cache-control": "no-store", "x-elah": "agent-blocked", "x-elah-action": "blocked" } });
}

/** A 401 that says which step-up is needed: a page for a browser, JSON for anything else. */
function stepUp(request, kind, title, message, headers = {}, extra = {}, link = null) {
  // A form's POST asks for a page too, so the method doesn't matter here.
  const page = (request.headers.get("accept") || "").includes("text/html");
  const body = page
    ? `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${title}</title></head>
<body style="font-family: system-ui, sans-serif; max-width: 34rem; margin: 3rem auto; padding: 0 1rem; line-height: 1.5"><h1>${title}</h1><p>${message}</p>${link ? `<p><a href="${escapeAttr(link)}">Continue as a person</a></p>` : ""}</body></html>`
    : JSON.stringify({ error: `elah_step_up_${kind}`, message, ...extra });
  return new Response(body, { status: 401, headers: {
    "content-type": page ? "text/html; charset=utf-8" : "application/json", "cache-control": "no-store",
    "x-elah": "agent-step-up", "x-elah-step-up": kind, ...headers } });
}

function agentAuthStepUp(request, proof, hasBody) {
  // What to sign: the gate's own words carry a single-use nonce; without them only the form can be told.
  const offered = /^[\x20-\x7e]{1,1000}$/.test(proof.accept_signature ?? "") ? proof.accept_signature
    : `sig1=("@method" "@target-uri" "@authority" "signature-agent"${hasBody ? ' "content-digest"' : ""});created;expires;tag="web-bot-auth"`;
  return stepUp(request, "agent_auth", "This step needs a signed agent",
    "This website only accepts this step from an AI agent that signs this exact request (Web Bot Auth) with its own platform's key and the challenge in Accept-Signature.",
    { "accept-signature": offered, "x-elah-proof": proof.decision }, { proof: proof.decision });
}

// ---- The human handoff

const HANDOFF_PATH = "/elah/handoff";
const HANDOFF_SECONDS = 900;
const handoffSecret = (env) => env?.ELAH_WORKER_SECRET || env?.ELAH_PROXY_KEY || null;

/** A signed, short-lived link back to the page, for the person the agent works for. */
async function handoffToken(env, path) {
  const body = b64url(new TextEncoder().encode(JSON.stringify({ s: env.ELAH_SITE_ID, p: path, e: Math.floor(Date.now() / 1000) + HANDOFF_SECONDS })));
  return `${body}.${await hmac({ ELAH_WORKER_SECRET: handoffSecret(env) }, `handoff:${body}`)}`;
}

async function humanStepUp(request, url, env, hit) {
  const back = localPath(request.method === "GET" || request.method === "HEAD" ? url.pathname + url.search : refererPath(request, url), url);
  const token = handoffSecret(env) ? await handoffToken(env, back) : null;
  const link = token ? `${url.origin}${HANDOFF_PATH}?t=${token}` : `${url.origin}${back}`;
  return stepUp(request, "human", "A person needs to do this",
    "An AI agent can't finish this step on this website. If you are the agent, give your user the link. If you are that person, open it and finish the step yourself.",
    token ? { "x-elah-return-token": token } : {}, { return_url: link, ...(token ? { return_token: token } : {}) }, link);
}

/** /elah/handoff?t=: a token the Worker signed sends its bearer to the page; anything else is left to the gate. */
export async function handoff(url, env) {
  const [body, mac] = (url.searchParams.get("t") || "").split(".");
  if (!body || !mac || !handoffSecret(env)) return null;
  if (mac !== await hmac({ ELAH_WORKER_SECRET: handoffSecret(env) }, `handoff:${body}`)) return null;
  try {
    const claims = JSON.parse(text(body));
    if (claims.s !== env.ELAH_SITE_ID || !(claims.e * 1000 > Date.now())) return null;
    return new Response(null, { status: 303, headers: { location: localPath(claims.p, url), "cache-control": "no-store" } });
  } catch {
    return null;
  }
}

// ---- Web Bot Auth: verifying a signed agent (RFC 9421, Ed25519) ------------------------------------

const WBA_PATH = "/.well-known/http-message-signatures-directory";
const WBA_MAX_AGE_SECONDS = 600;
const WBA_SKEW_SECONDS = 60;
const WBA_CACHE_MS = 3_600_000;
const WBA_RETRY_MS = 60_000;
const WBA_TIMEOUT_MS = 3000;
const WBA_MAX_SIGNATURES = 8;
const WBA_DERIVED = ["@authority", "@method", "@path", "@query", "@scheme", "@target-uri"];
// The exact origins agent platforms sign as, from elah-gate/elah_gate/proof_registry.json (scripts/sync_copies.py).
const SIGNERS = {"https://chatgpt.com":"openai","https://cursorusercontent.com":"xai","https://agent.bot.goog":"google","https://muse.ai":"meta","https://www.meta.com":"meta","https://api.manus.im":"meta","https://crawler.exa.ai":"exa","https://exauser.crawler.exa.ai":"exa","https://www.browserbase.com":"cloud","https://www.hyperbrowser.ai":"cloud","https://www.kernel.sh":"cloud","https://web-bot-auth.cloudflare-browser-rendering-085.workers.dev":"cloud","https://assistbot.duckduckgo.com":"other","https://you.com":"other"};
const directories = new Map();   // origin -> { at, asked, keys: Map(thumbprint -> JWK) | null }. Only SIGNERS get here.

/** Forget the cached key directories (for tests). */
export function clearDirectoryCache() {
  directories.clear();
}

/** The key `keyId` in a listed platform's directory. Kept an hour; a key id it doesn't list makes it read again, at most
 *  once a minute. A key that was removed, or is past its own dates, counts no more. */
async function agentKey(origin, keyId, fetchImpl) {
  const now = Date.now();
  let known = directories.get(origin);
  const fresh = () => Boolean(known?.keys) && now - known.at < WBA_CACHE_MS;
  if (!(fresh() && known.keys.has(keyId)) && !(known && now - known.asked < WBA_RETRY_MS)) {
    const keys = await readDirectory(origin, fetchImpl);
    known = keys ? { at: now, asked: now, keys } : { at: fresh() ? known.at : 0, asked: now, keys: fresh() ? known.keys : null };
    directories.set(origin, known);
  }
  const jwk = fresh() ? known.keys.get(keyId) : null;
  if (!jwk || (typeof jwk.nbf === "number" && jwk.nbf > now / 1000) || (typeof jwk.exp === "number" && jwk.exp <= now / 1000)) return null;
  return jwk;
}

async function readDirectory(origin, fetchImpl) {
  try {
    const response = await fetchImpl(`${origin}${WBA_PATH}`, { redirect: "manual", signal: AbortSignal.timeout(WBA_TIMEOUT_MS),
      headers: { accept: "application/http-message-signatures-directory+json, application/json" } });
    if (!response.ok) return null;
    const keys = new Map();
    for (const k of ((await response.json()).keys || []).slice(0, 50)) {
      if (k?.kty !== "OKP" || k.crv !== "Ed25519" || typeof k.x !== "string") continue;
      const print = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(JSON.stringify({ crv: k.crv, kty: k.kty, x: k.x })));
      keys.set(b64url(print), k);
    }
    return keys;
  } catch {
    return null;
  }
}

/** The members of a structured-field dictionary header, as written: label -> value. null when a label is repeated. */
function members(header) {
  const out = new Map();
  for (const part of String(header || "").match(/(?:"(?:\\.|[^"\\])*"|[^,"])+/g) ?? []) {
    const eq = part.indexOf("=");
    if (eq <= 0) continue;
    const label = part.slice(0, eq).trim();
    if (out.has(label)) return null;
    out.set(label, part.slice(eq + 1).trim());
  }
  return out;
}

/**
 * The family of the platform that verifiably signed this request, or null (also when two platforms did). It says who
 * sent the request, for reports. It never allows a protected step: only the gate does that (actionProof). The signature
 * must be tagged web-bot-auth, cover the host and its own Signature-Agent, be at most ten minutes old, and verify with
 * a current key of an origin in SIGNERS. `url` is the address as the visitor asked for it.
 */
export async function verifyAgent(request, url, { fetchImpl = (...args) => fetch(...args) } = {}) {
  const found = new Set();
  try {
    const signatures = members(request.headers.get("signature"));
    const inputs = members(request.headers.get("signature-input"));
    const claim = (request.headers.get("signature-agent") || "").trim();
    const claims = claim.startsWith('"') ? null : members(claim);
    if (!signatures || !inputs || inputs.size > WBA_MAX_SIGNATURES || (!claim.startsWith('"') && !claims)) return null;
    for (const [label, params] of inputs) {
      const list = /^\(([^)]*)\)/.exec(params);
      if (!list || !/;\s*tag="web-bot-auth"/.test(params)) continue;
      const value = /^:([A-Za-z0-9+/=_-]+):/.exec(signatures.get(label) || "");
      const keyId = /;\s*keyid="([^"]+)"/.exec(params)?.[1];
      const created = Number(/;\s*created=(\d+)/.exec(params)?.[1]);
      const expires = Number(/;\s*expires=(\d+)/.exec(params)?.[1]);
      const alg = /;\s*alg="([^"]*)"/.exec(params)?.[1];
      const now = Date.now() / 1000;
      if (!value || !keyId || !created || !expires || (alg !== undefined && alg !== "ed25519")) continue;
      if (created > now + WBA_SKEW_SECONDS || now - created > WBA_MAX_AGE_SECONDS || expires <= now) continue;

      const lines = [];
      const covered = new Set();
      let readable = true;
      for (const [, name, extra] of list[1].matchAll(/"([^"]+)"((?:;[a-z]+(?:=(?:"[^"]*"|[^;\s]+))?)*)/g)) {
        const key = /^;key="([^"]*)"$/.exec(extra)?.[1];
        const derived = { "@authority": url.host, "@method": request.method, "@path": url.pathname, "@scheme": url.protocol.slice(0, -1),
                          "@query": url.search || "?", "@target-uri": url.href };
        let held = null;
        if (extra && key === undefined) readable = false;
        else if (name.startsWith("@")) held = !extra && WBA_DERIVED.includes(name) ? derived[name] : null;
        else if (key !== undefined) held = members(request.headers.get(name))?.get(key) ?? null;
        else held = request.headers.get(name)?.trim() ?? null;
        if (held === null) readable = false;
        covered.add(`"${name}"${extra}`);
        lines.push(`"${name}"${extra}: ${held}`);
      }
      if (!readable || (!covered.has('"@authority"') && !covered.has('"@target-uri"'))) continue;

      // The signature must cover its own platform claim: the whole header, or in dictionary form the member with this
      // signature's label. Somebody else's member proves nothing.
      if (!covered.has('"signature-agent"') && !(claims && covered.has(`"signature-agent";key="${label}"`))) continue;
      const origin = /^"(https:\/\/[^"/?#]+)\/?"$/.exec(claims ? claims.get(label) || "" : claim)?.[1];
      if (!origin || !Object.hasOwn(SIGNERS, origin)) continue;
      const jwk = await agentKey(origin, keyId, fetchImpl);
      if (!jwk) continue;
      const key = await crypto.subtle.importKey("jwk", { kty: "OKP", crv: "Ed25519", x: jwk.x }, { name: "Ed25519" }, false, ["verify"]);
      lines.push(`"@signature-params": ${params}`);
      if (await crypto.subtle.verify({ name: "Ed25519" }, key, bytes(value[1]), new TextEncoder().encode(lines.join("\n")))) found.add(SIGNERS[origin]);
    }
  } catch {
    // unreadable headers or keys: not verified
  }
  return found.size === 1 ? [...found][0] : null;
}

// ---- Proof for a protected step (step_up_agent_auth) -------------------------------------------------

const PROOF_HEADERS = ["signature", "signature-input", "signature-agent", "content-digest", "content-type", "content-length", "date"];
const PROOF_TIMEOUT_MS = 5000;

/** The size and digests of a body exactly as received; null when it couldn't be read. */
async function bodyFacts(data) {
  if (!data) return null;
  if (!data.length) return { size: 0 };
  const digest = async (name) => btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.digest(name, data))));
  return { size: data.length, "sha-256": await digest("SHA-256"), "sha-512": await digest("SHA-512") };
}

/** Everyone a request says or looks to be: `families`, and whoever else its user agent names. */
function claimedFamilies(request, families) {
  const ua = (request.headers.get("user-agent") || "").toLowerCase();
  return [...new Set([...families, ...Object.keys(FAMILIES).filter((f) => FAMILIES[f].tokens.some((t) => ua.includes(t)))])].sort();
}

/**
 * Ask the gate whether this one request is proven well enough for a protected step (POST /v1/action-proof): a listed
 * platform's signature over this method, address and body, with a challenge nobody has used. The gate's answer; without
 * one the step is withheld ({ privilege: false, decision }). Never throws.
 * @param {{method: string, url: string | null, body: Uint8Array | null}} received the request as it arrived
 */
export async function actionProof(request, received, families, { gate, siteId, proxyKey, observe = false, fetchImpl = (...args) => fetch(...args) }) {
  if (!gate || !siteId || !proxyKey) return { privilege: false, decision: "not_configured" };
  try {
    const headers = Object.fromEntries(PROOF_HEADERS.filter((h) => request.headers.has(h)).map((h) => [h, request.headers.get(h)]));
    const asked = { action: "step_up_agent_auth", method: received.method, url: received.url, families: claimedFamilies(request, families),
      headers, body: await bodyFacts(received.body) };
    if (observe) {
      try { Object.assign(asked, requestFact(request, Date.now())); } catch { /* optional reporting */ }
    }
    const response = await fetchImpl(`${String(gate).replace(/\/+$/, "")}/v1/action-proof?site=${encodeURIComponent(siteId)}`, {
      method: "POST", body: JSON.stringify(asked), redirect: "manual", signal: AbortSignal.timeout(PROOF_TIMEOUT_MS),
      headers: { "content-type": "application/json", "x-elah-site": siteId, "x-elah-proxy-key": String(proxyKey).trim() } });
    const answer = response.status === 200 ? await response.json() : null;
    if (typeof answer?.privilege === "boolean" && /^[a-z_]{1,40}$/.test(answer.decision)) return answer;
  } catch {
    // no answer: withheld
  }
  return { privilege: false, decision: "gate_unavailable" };
}

/**
 * What a protected step comes to, given the gate's answer. Only a granted proof lets it through, and then the signer's
 * own rule applies. Short of that a verified signer can only make the answer stricter (its own rule may be a block).
 */
function provenOutcome(proof, groups, fields) {
  const family = Object.hasOwn(FAMILIES, proof.identity?.family ?? "") ? proof.identity.family : null;
  const own = family && (actionOutcome(groups, [family], fields) ?? "allow");
  const hit = family && { family, basis: "signed" };
  if (proof.privilege === true && family) return { hit, outcome: own === "step_up_agent_auth" ? "verified" : own };
  return { hit, outcome: own && OUTCOMES.indexOf(own) > OUTCOMES.indexOf("step_up_agent_auth") ? own : "step_up_agent_auth" };
}

// Generated from elah-gate/elah_gate/vendor_ips.json; do not fetch vendor ranges on a request.
const VENDOR_IPS = {"fetched":{"adsbot":1797502323,"ccbot":1797502326,"chatgpt-user":1797502323,"claude-agent":1797502324,"claude-bots":1797502324,"google-agent":1797502325,"gptbot":1797502322,"mistralai-index":1797502325,"mistralai-user":1797502325,"perplexity-user":1797502325,"perplexitybot":1797502324,"searchbot":1797502322},"lists":{"adsbot":["130.131.229.128/25","20.168.90.128/25"],"ccbot":["2600:1f28:365:8000::/56","3.41.188.32/29","18.97.9.168/29","18.97.14.80/29","18.97.14.88/30"],"chatgpt-user":["104.208.184.192/28","104.210.139.192/28","104.210.139.224/28","104.210.140.16/28","104.44.128.240/28","128.85.198.32/28","13.65.138.112/28","13.67.72.16/28","13.71.2.208/28","13.76.116.80/28","13.76.32.208/28","13.78.76.112/28","13.83.167.128/28","13.83.237.176/28","132.196.82.48/28","134.138.52.128/28","134.138.52.16/28","134.138.52.64/28","134.138.52.96/28","134.138.57.176/28","134.138.57.64/28","134.138.57.80/28","134.138.58.32/28","134.149.233.80/28","134.33.102.192/28","135.116.136.160/28","135.116.84.112/28","135.119.98.112/28","135.13.64.240/28","135.220.73.208/28","135.220.73.240/28","135.233.181.16/28","135.237.131.208/28","135.237.133.48/28","137.135.191.176/28","138.91.46.96/28","145.132.136.96/28","158.158.103.32/28","158.158.5.32/28","158.158.7.32/28","168.63.252.240/28","172.132.67.96/28","172.134.248.0/28","172.134.248.16/28","172.162.248.64/28","172.170.1.80/28","172.170.225.0/28","172.170.241.80/28","172.172.206.48/28","172.175.152.224/28","172.178.140.144/28","172.178.141.112/28","172.178.141.128/28","172.183.143.224/28","172.183.222.128/28","172.192.112.208/28","172.197.160.192/28","172.197.163.32/28","172.197.202.176/28","172.197.203.16/28","172.198.161.128/28","172.198.52.224/28","172.198.52.240/28","172.198.58.176/28","172.198.78.192/28","172.198.79.112/28","172.199.137.80/28","172.202.52.96/28","172.204.18.48/28","172.204.28.224/28","172.204.29.176/28","172.204.29.192/28","172.204.96.80/28","172.205.189.192/28","172.206.38.240/28","172.207.1.32/28","172.212.172.160/28","172.212.231.112/28","172.212.231.96/28","172.215.215.32/28","191.232.238.96/28","191.233.197.0/28","191.233.199.160/28","191.234.167.144/28","191.235.99.160/28","191.237.249.64/28","20.102.212.144/28","20.113.211.112/28","20.113.225.112/28","20.118.254.192/28","20.118.254.208/28","20.118.254.224/28","20.118.254.240/28","20.125.112.224/28","20.125.144.144/28","20.15.237.208/28","20.161.75.208/28","20.165.109.32/28","20.168.7.192/28","20.169.118.16/28","20.169.73.32/28","20.169.73.64/28","20.169.78.128/28","20.169.78.160/28","20.169.78.192/28","20.169.78.48/28","20.169.78.64/28","20.169.86.224/28","20.169.86.240/28","20.17.108.192/28","20.170.184.16/28","20.170.184.32/28","20.170.184.48/28","20.170.184.64/28","20.170.184.80/28","20.172.29.32/28","20.189.206.112/28","20.192.5.176/28","20.194.1.0/28","20.195.206.224/28","20.196.213.160/28","20.196.92.176/28","20.197.251.144/28","20.199.211.160/28","20.199.242.0/28","20.199.243.192/28","20.200.212.240/28","20.203.190.208/28","20.204.112.64/28","20.206.101.192/28","20.206.103.80/28","20.208.196.80/28","20.210.211.192/28","20.212.62.208/28","20.215.187.208/28","20.215.219.128/28","20.215.219.160/28","20.215.219.208/28","20.218.30.240/28","20.218.31.128/28","20.218.47.192/28","20.218.47.208/28","20.218.47.224/28","20.218.47.240/28","20.219.161.192/28","20.219.184.96/28","20.219.29.208/28","20.219.30.112/28","20.219.71.192/28","20.221.78.80/28","20.222.28.96/28","20.222.36.192/28","20.222.59.224/28","20.226.108.176/28","20.227.140.32/28","20.228.106.176/28","20.235.167.48/28","20.235.87.224/28","20.24.18.144/28","20.24.189.176/28","20.249.63.208/28","20.250.136.64/28","20.250.6.128/28","20.254.201.208/28","20.41.226.160/28","20.45.178.144/28","20.52.118.0/28","20.55.229.144/28","20.56.38.160/28","20.57.199.192/28","20.59.229.32/28","20.63.180.96/28","20.63.221.64/28","20.65.156.80/28","20.65.170.144/28","20.68.151.224/28","20.70.48.32/28","20.78.100.240/28","20.78.130.48/28","20.78.132.48/28","20.78.197.96/28","20.80.77.144/28","20.83.243.176/28","20.83.39.160/28","20.89.220.64/28","20.98.18.80/28","23.101.217.176/28","23.102.140.144/28","23.102.141.32/28","23.98.142.176/28","23.98.186.176/28","23.98.186.192/28","23.98.186.64/28","23.98.186.96/28","4.151.119.48/28","4.151.71.176/28","4.184.61.192/28","4.189.118.208/28","4.189.119.48/28","4.193.45.192/28","4.197.115.112/28","4.197.22.112/28","4.197.64.0/28","4.197.64.16/28","4.197.64.48/28","4.197.64.64/28","4.201.102.32/28","4.201.102.48/28","4.201.102.96/28","4.201.232.64/28","4.201.52.48/28","4.201.58.144/28","4.201.67.32/28","4.205.128.176/28","4.205.27.128/28","4.218.24.64/28","4.226.200.16/28","4.226.226.32/28","4.228.101.112/28","4.232.94.208/28","40.116.73.208/28","40.119.36.240/28","40.124.155.160/28","40.124.161.0/28","40.124.164.32/28","40.124.218.208/28","40.124.218.224/28","40.124.227.208/28","40.124.234.176/28","40.124.249.160/28","40.124.249.176/28","40.67.164.144/28","40.74.200.208/28","40.74.202.80/28","40.81.234.144/28","40.81.67.96/28","40.84.221.208/28","40.84.221.224/28","48.210.238.0/28","48.215.128.176/28","48.215.128.192/28","48.221.184.80/28","48.221.184.96/28","48.221.40.176/28","51.107.73.176/28","51.116.2.80/28","51.116.221.96/28","51.142.84.16/28","51.57.0.96/28","51.57.158.112/28","51.57.158.128/28","51.57.158.144/28","51.57.158.96/28","51.57.163.16/28","51.57.163.32/28","51.59.24.64/28","51.59.24.80/28","51.59.48.80/28","51.8.155.112/28","51.8.155.48/28","52.141.1.0/28","52.141.1.208/28","52.141.20.16/28","52.147.52.144/28","52.148.129.32/28","52.148.4.16/28","52.156.77.144/28","52.159.227.32/28","52.159.249.96/28","52.161.49.96/28","52.165.212.48/28","52.172.129.160/28","52.173.219.112/28","52.173.219.96/28","52.173.221.16/28","52.173.221.176/28","52.173.221.208/28","52.173.234.16/28","52.173.234.80/28","52.173.235.0/28","52.176.139.64/28","52.183.217.240/28","52.190.137.144/28","52.190.137.16/28","52.190.139.48/28","52.190.142.64/28","52.190.190.16/28","52.190.251.112/28","52.225.75.208/28","52.231.30.48/28","52.231.34.176/28","52.231.39.144/28","52.231.50.64/28","52.236.94.144/28","52.241.146.208/28","52.242.132.224/28","52.242.132.240/28","52.248.46.224/28","52.253.140.64/28","52.255.109.144/28","52.255.109.80/28","52.255.109.96/28","52.255.111.0/28","52.255.111.80/28","57.153.213.64/28","57.154.174.112/28","57.154.175.0/28","57.154.187.32/28","68.154.28.96/28","68.220.57.64/28","68.221.180.96/28","68.221.77.176/28","70.153.189.192/28","70.153.32.16/28","70.153.32.32/28","70.153.87.224/28","70.156.152.96/28","74.152.51.224/28","74.152.65.144/28","74.152.67.176/28","74.159.127.128/28","74.159.51.96/28","74.159.8.16/28","74.161.200.96/28","74.224.217.64/28","74.226.253.160/28","74.248.37.160/28","74.7.104.240/28","74.7.108.96/28","74.7.35.112/28","74.7.35.48/28","74.7.36.128/28","74.7.36.144/28","74.7.36.224/28","74.7.36.64/28","74.7.36.80/28","74.7.36.96/28","85.211.128.16/28","85.211.128.32/28","9.129.0.0/16","9.160.107.112/28","9.160.107.48/28","9.160.128.16/28","9.160.128.64/28","9.160.163.128/28","9.160.34.144/28","9.160.36.16/28","9.160.96.16/28","9.163.101.48/28","9.205.128.32/28","9.205.128.48/28","9.205.25.128/28","9.205.30.128/28","9.205.30.144/28","9.205.30.176/28","9.205.8.48/28","9.205.8.64/28","9.205.93.224/28","9.205.93.240/28","9.205.94.0/28","9.205.94.144/28","9.223.181.208/28","9.234.96.192/28","9.234.97.96/28"],"claude-agent":["136.71.21.147/32","34.31.25.14/32","34.67.187.248/32","34.71.122.171/32","34.70.177.231/32","34.66.255.143/32","34.68.65.207/32","34.171.207.92/32","34.60.73.195/32","153.61.208.16/32"],"claude-bots":["216.73.216.0/22","34.162.230.222/32","34.162.244.71/32","34.162.191.81/32","34.162.86.102/32","136.79.143.251/32","136.83.20.215/32","34.162.111.78/32","34.162.90.102/32","34.162.27.34/32","34.152.124.140/32","34.153.21.190/32","34.186.252.4/32","34.162.153.71/32","153.61.208.192/27"],"google-agent":["2001:4860:c::/124","2001:4860:c::10/124","2001:4860:c::20/124","2001:4860:c::30/124","2001:4860:c::40/124","2001:4860:c::50/124","2001:4860:c::60/124","2001:4860:c::70/124","136.121.16.0/24","136.121.24.0/21","136.121.40.0/21","136.122.0.0/16","74.125.232.0/28","74.125.232.112/28","74.125.232.16/28","74.125.232.32/28","74.125.232.48/28","74.125.232.64/28","74.125.232.80/28","74.125.232.96/28"],"gptbot":["132.196.86.0/24","172.182.202.0/25","172.182.207.0/25","20.125.66.80/28","20.171.206.0/24","20.171.207.0/24","4.227.36.0/25","52.230.152.0/24","74.7.175.128/25","74.7.227.0/25","74.7.227.128/25","74.7.228.0/25","74.7.230.0/25","74.7.241.0/25","74.7.241.128/25","74.7.242.0/25","74.7.243.128/25","74.7.244.0/25"],"mistralai-index":["135.225.57.92/32","20.240.192.194/32"],"mistralai-user":["20.240.160.161/32","20.240.160.1/32","20.240.194.83/32","51.12.243.114/32"],"perplexity-user":["18.97.43.80/32","18.97.43.81/32","18.97.43.82/32","18.97.43.83/32","18.97.43.84/32","18.97.43.85/32","18.97.43.86/32","18.97.43.87/32","34.193.163.52/32","44.208.221.197/32"],"perplexitybot":["107.20.236.150/32","18.210.92.235/32","18.97.1.228/32","18.97.9.100/32","18.97.9.101/32","18.97.9.102/32","18.97.9.103/32","18.97.9.96/32","18.97.9.97/32","18.97.9.98/32","18.97.9.99/32","3.222.232.239/32","3.224.62.45/32","3.41.218.160/32","3.41.218.161/32","3.41.218.162/32","3.41.218.163/32","3.41.218.164/32","3.41.218.165/32","3.41.218.166/32","3.41.218.167/32"],"searchbot":["104.210.140.128/28","13.66.216.176/28","135.234.64.0/24","172.182.193.224/28","172.182.193.80/28","172.182.194.144/28","172.182.194.32/28","172.182.195.48/28","172.182.209.208/28","172.182.211.192/28","172.182.213.192/28","172.182.224.0/28","172.203.190.112/28","172.203.190.128/28","172.203.190.80/28","20.14.99.96/28","20.168.18.32/28","20.169.6.224/28","20.169.7.48/28","20.169.77.0/25","20.171.123.64/28","20.171.53.224/28","20.25.151.224/28","20.42.10.176/28","23.102.145.48/28","4.227.36.0/25","40.67.175.0/25","40.90.214.16/28","51.8.102.0/24","74.7.175.128/25","74.7.228.0/25","74.7.228.128/25","74.7.229.0/25","74.7.229.128/25","74.7.230.0/25","74.7.241.128/25","74.7.242.128/25","74.7.243.0/25","74.7.244.0/25"]},"sources":{"adsbot":"https://openai.com/adsbot.json","ccbot":"https://index.commoncrawl.org/ccbot.json","chatgpt-user":"https://openai.com/chatgpt-user.json","claude-agent":"https://claude.com/.well-known/sail","claude-bots":"https://claude.com/crawling/bots.json","google-agent":"https://developers.google.com/static/crawling/ipranges/user-triggered-agents.json","gptbot":"https://openai.com/gptbot.json","mistralai-index":"https://mistral.ai/mistralai-index-ips.json","mistralai-user":"https://mistral.ai/mistralai-user-ips.json","perplexity-user":"https://www.perplexity.ai/perplexity-user.json","perplexitybot":"https://www.perplexity.ai/perplexitybot.json","searchbot":"https://openai.com/searchbot.json"}};
const VENDOR_SOURCES = {"gptbot":["openai","gptbot"],"oai-searchbot":["openai","searchbot"],"chatgpt-user":["openai","chatgpt-user"],"oai-adsbot":["openai","adsbot"],"claudebot":["anthropic","claude-bots"],"claude-user":["anthropic","claude-bots"],"claude-searchbot":["anthropic","claude-bots"],"claude-agent":["anthropic","claude-agent"],"perplexitybot":["perplexity","perplexitybot"],"perplexity-user":["perplexity","perplexity-user"],"google-agent":["google","google-agent"],"mistralai-user":["mistral","mistralai-user"],"mistralai-index":["mistral","mistralai-index"],"ccbot":["other","ccbot"]};

function ipNumber(value) {
  const v4 = value.split(".");
  if (v4.length === 4 && v4.every((x) => /^\d{1,3}$/.test(x) && Number(x) <= 255))
    return [v4.reduce((n, x) => (n << 8n) | BigInt(x), 0n), 32];
  if (!/^[0-9a-f:]+$/i.test(value) || !value.includes(":")) return null;
  const halves = value.toLowerCase().split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves[1] ? halves[1].split(":") : [];
  const missing = 8 - left.length - right.length;
  if (halves.length === 1 ? missing !== 0 : missing < 1) return null;
  const groups = [...left, ...Array(missing).fill("0"), ...right];
  if (!groups.every((g) => /^[0-9a-f]{1,4}$/.test(g))) return null;
  return [groups.reduce((n, g) => (n << 16n) | BigInt(`0x${g}`), 0n), 128];
}

function verifiedFamily(userAgent, address, now = Date.now()) {
  const ip = ipNumber(String(address || ""));
  if (!ip) return null;
  const ua = String(userAgent || "").toLowerCase();
  for (const [token, [family, list]] of Object.entries(VENDOR_SOURCES)) {
    if (!ua.includes(token) || (now / 1000) - Number(VENDOR_IPS.fetched[list] || 0) > 30 * 86400) continue;
    for (const cidr of VENDOR_IPS.lists[list] || []) {
      const [raw, prefixText] = cidr.split("/");
      const network = ipNumber(raw);
      if (!network || network[1] !== ip[1]) continue;
      const prefix = Number(prefixText ?? network[1]);
      if (prefix < 0 || prefix > ip[1]) continue;
      const shift = BigInt(ip[1] - prefix);
      if ((ip[0] >> shift) === (network[0] >> shift)) return family;
    }
  }
  return null;
}

/** The family whose vendor list holds this address, whatever the user agent says, or null. Reporting only: it never
 *  reaches an entrance rule (a shared or reused address must not loosen or tighten one). */
function ipFamily(address, now = Date.now()) {
  const ip = ipNumber(String(address || ""));
  if (!ip) return null;
  for (const [family, list] of Object.values(VENDOR_SOURCES)) {
    if ((now / 1000) - Number(VENDOR_IPS.fetched[list] || 0) > 30 * 86400) continue;
    for (const cidr of VENDOR_IPS.lists[list] || []) {
      const [raw, prefixText] = cidr.split("/");
      const network = ipNumber(raw);
      if (!network || network[1] !== ip[1]) continue;
      const prefix = Number(prefixText ?? network[1]);
      if (prefix < 0 || prefix > ip[1]) continue;
      const shift = BigInt(ip[1] - prefix);
      if ((ip[0] >> shift) === (network[0] >> shift)) return family;
    }
  }
  return null;
}

// ---- Reporting only: requests that name no agent but look like one (never the entrance rules) ---------
// The same lists as elah_gate/client.py and agent_rules.py (integrations/reporting_cases.json holds every kit to the
// same answers). An owner who blocks "Other agents" must not start turning away their own uptime checks, webhooks or
// partner calls, so none of this is read by entrance(): it only decides what reaches Monitor.
const HTTP_CLIENTS = ["curl/", "wget/", "libcurl", "python-requests", "python-urllib", "python-httpx", "python/", "aiohttp",
  "httpx", "node-fetch", "undici", "axios/", "got (", "go-http-client", "okhttp", "java/", "apache-httpclient", "libwww-perl",
  "guzzlehttp", "scrapy", "postmanruntime", "insomnia", "httpie", "reqwest", "ruby", "faraday", "rest-client", "deno/", "bun/",
  "headlesschrome", "phantomjs", "playwright", "puppeteer", "selenium", "webdriver"];
// Vendor product names an app's own browser also carries: reported as that vendor, never an entrance name.
const APP_NAMES = [["chatgpt", "openai"], ["openai", "openai"], ["claude", "anthropic"], ["anthropic", "anthropic"],
  ["gemini", "google"], ["perplexity", "perplexity"], ["copilot", "other"], ["deepseek", "deepseek"], ["mistral", "mistral"],
  ["kimi", "moonshot"], ["moonshot", "moonshot"]];
const STATIC_ASSET = /\.(?:css|js|mjs|map|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|otf|eot|mp4|webm|mp3)$/i;
const WELL_KNOWN = /^\/(?:robots\.txt|llms(?:-full)?\.txt|ai\.txt|\.well-known\/(?:ai-plugin\.json|mcp[^/]*|agent[^/]*|openapi[^/]*|ai\/.*))$/i;
const AGENT_REFERRERS = [["chatgpt.com", "openai"], ["chat.openai.com", "openai"], ["perplexity.ai", "perplexity"],
  ["gemini.google.com", "google"], ["copilot.microsoft.com", "other"], ["claude.ai", "anthropic"], ["grok.com", "xai"]];

/** The family of the AI assistant a Referer names (its host only; path and query are never read), or null. */
export function referrerFamily(referer) {
  let host;
  try { host = new URL(String(referer || "")).hostname.toLowerCase(); } catch { return null; }
  return AGENT_REFERRERS.find(([h]) => host === h || host.endsWith("." + h))?.[1] ?? null;
}

/** A browser name on a request that browser does not make. Silent on any doubt, because people are behind the rest.
 *  Sec-Fetch headers come as a set: a mode with no site or dest is a library (Node's own fetch sends just the mode).
 *  With none of them, only a current Chrome name on HTTPS counts: Chrome leaves them out on plain HTTP, and Safari had
 *  none before 16.4. It must also ask for no HTML and carry no Referer, Origin or cookie. */
function notABrowser(ua, request) {
  const get = (name) => request.headers.get(name) || "";
  if (!ua.startsWith("mozilla/") || get("sec-fetch-site") || get("sec-fetch-dest")) return false;
  if (get("sec-fetch-mode")) return get("sec-fetch-mode").toLowerCase() !== "navigate";
  const https = new URL(request.url).protocol === "https:";
  return https && /chrome\/\d{3}/.test(ua) && !get("accept").toLowerCase().includes("text/html")
    && !get("referer") && !get("origin") && !get("cookie");
}

/** { family, via } for a request that names no agent but looks like one, or null. Search engines never get here. */
export function reportingVia(request, now = Date.now()) {
  try {
    if (crawlerName(request)) return null;
    const ua = (request.headers.get("user-agent") || "").toLowerCase();
    const path = new URL(request.url).pathname;
    const has = (name) => Boolean(request.headers.get(name));
    if (has("signature-agent") && has("signature") && has("signature-input")) return { family: "other", via: "unknown_signer" };
    if (WELL_KNOWN.test(path)) return { family: "other", via: "well_known" };
    if (STATIC_ASSET.test(path)) return null;
    if (!ua.trim() || ua === "node" || HTTP_CLIENTS.some((t) => ua.includes(t))
        || (ua.startsWith("mozilla/") && !has("sec-fetch-mode") && !has("accept-language"))) return { family: "other", via: "library" };
    const vendor = ipFamily(request.headers.get("cf-connecting-ip"), now);
    if (vendor) return { family: vendor, via: "vendor_ip" };
    const app = APP_NAMES.find(([token]) => ua.includes(token));
    if (app) return { family: app[1], via: "app_name" };
    return notABrowser(ua, request) ? { family: "other", via: "library" } : null;
  } catch { return null; }
}

// ---- Reporting to ELAH Monitor (edge.request) -------------------------------------------------------
// Same code as integrations/cloudflare-worker/monitor-report.js (kept in step; the Worker is one pasted file).
// Never awaited on the visitor's path and every failure is swallowed.

const DEFAULT_MONITOR = "https://monitor.elahsecurity.com";
const BASES = ["signed", "edge_verified", "page_marker", "declared", "fingerprint"];
const DEFAULT_SAMPLE = 10;
const visitReported = new Map();

// Separate from the eight legacy summary slots. Never derive a request key from IP or UA.
const pilotRequests = new WeakMap();
// Per-isolate diagnostic totals. No visitor IDs, user agents, paths or addresses.
const totals = { eligible: 0, signed: 0, submitted: 0, dropped: 0 };
export function identityCounts() { return { ...totals }; }
function requestFact(request, now) {
  if (!pilotRequests.has(request)) {
    const token = (request.headers.get("cookie") || "").match(/(?:^|;\s*)elah_visit=([^;]+)/)?.[1];
    totals.eligible++;
    if (request.headers.has("signature")) totals.signed++;
    pilotRequests.set(request, { request_id: hex(crypto.getRandomValues(new Uint8Array(16))), observed_ms: now,
      ...(token && token.length <= 3500 ? { visit_token: token } : {}) });
  }
  return pilotRequests.get(request);
}

const edgeReported = new Map();
// The family a blocked response was blocked for, read by fetch() to report it.
const blockedHit = new WeakMap();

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
  const visit = await edgeVisit(env, request, now);
  const at = new Date(now).toISOString();
  const data = { family: hit.family, entrance: hit.entrance === "blocked" ? "blocked" : "allowed",
                 path: url.pathname.slice(0, 300) };
  if (BASES.includes(hit.basis)) data.basis = hit.basis;
  if (hit.agent) data.agent = String(hit.agent).slice(0, 80);
  const country = request.cf && request.cf.country;
  if (/^[A-Z]{2}$/.test(country || "")) data.country = country;
  const slot = Number.parseInt((await sha256(data.path)).slice(0, 8), 16) % 8;
  return { v: 1, event_id: (await sha256(`${visit}|edge|${slot}`)).slice(0, 32), type: "edge.request",
           site: env.ELAH_SITE_ID, visit, at, source: "edge", data };
}

async function edgeVisit(env, request, now) {
  const ip = request.headers.get("cf-connecting-ip") || "";
  const ua = request.headers.get("user-agent") || "";
  const key = await crypto.subtle.importKey("raw", enc.encode(env.ELAH_MONITOR_KEY),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return "e" + hex(await crypto.subtle.sign("HMAC", key,
    enc.encode(`${env.ELAH_SITE_ID}|${ip}|${ua}|${Math.floor(now / 1_800_000)}`))).slice(0, 31);
}

/** Send one declared request fact per path slot. Signature verification runs only inside waitUntil. */
export async function declaredVisitEvent(env, request, now = Date.now()) {
  try {
    if (!env.ELAH_MONITOR_KEY || !env.ELAH_SITE_ID) return null;
    const ua = request.headers.get("user-agent") || "";
    if (crawlerName(request) && !trustedEdgeFamily(request)) return null;
    const edgeFamily = trustedEdgeFamily(request);
    const family = edgeFamily || declaredAgent(request);
    if (!family) return null;
    const url = new URL(request.url);
    const path = url.pathname.split("/").map((part) => /\d{5,}|@/.test(part) ? ":id" : part).join("/").slice(0, 200);
    const visit = await edgeVisit(env, request, now);
    const signatureSet = request.headers.has("signature-agent") && request.headers.has("signature")
      && request.headers.has("signature-input");
    const slot = Number.parseInt((await sha256(`${path}|${Number(signatureSet)}`)).slice(0, 8), 16) % 8;
    const eventId = (await sha256(`${visit}|visit|${slot}`)).slice(0, 32);
    if (visitReported.has(eventId)) return null;
    const signatureAgent = request.headers.has("signature-agent");
    const signature = request.headers.has("signature");
    const signatureInput = request.headers.has("signature-input");
    const signed = signatureAgent && signature && signatureInput && await verifyAgent(request, url) === family;
    const data = { agent: family, family, basis: signed ? "signed" : edgeFamily ? "edge_verified" : "declared", signed,
      verified_ip: verifiedFamily(ua, request.headers.get("cf-connecting-ip"), now) === family,
      entry: path, signature_agent_present: signatureAgent, signature_present: signature,
      signature_input_present: signatureInput };
    if (edgeFamily && !signed) data.edge_provider = "cloudflare";
    if (/^[A-Z]{2}$/.test(request.cf?.country || "")) data.country = request.cf.country;
    return { v: 1, event_id: eventId, type: "visit.started", site: env.ELAH_SITE_ID, visit,
      at: new Date(now).toISOString(), source: "edge", data };
  } catch { return null; }
}

export async function reportAgentHit(env, request, hit, fetcher = fetch, includeEdge = true) {
  try {
    if (!env.ELAH_MONITOR_KEY || !env.ELAH_SITE_ID || !hit || !hit.family) return false;
    const events = [];
    if (includeEdge) {
      const edge = await edgeEvent(env, request, hit);
      if (!edgeReported.has(edge.event_id)) events.push(edge);
    }
    const declared = await declaredVisitEvent(env, request);
    if (declared) events.push(declared);
    if (!events.length) return false;
    if (edgeReported.size >= 4096) edgeReported.clear();
    if (visitReported.size >= 4096) visitReported.clear();
    for (const event of events) (event.type === "edge.request" ? edgeReported : visitReported).set(event.event_id, Date.now());
    const body = JSON.stringify({ v: 1, events });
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

/** Whether this install reports agents at all: to the gate with its proxy key (the usual way, nothing new to configure),
 *  or straight to Monitor with ELAH_MONITOR_KEY (the older way). */
function reporting(env) {
  return Boolean(env?.ELAH_SITE_ID && (env.ELAH_MONITOR_KEY || (env.ELAH_PROXY_KEY && env.ELAH_GATE_URL)));
}

/** Tell the gate about one declared agent request (POST /v1/agent-report with the site's proxy key). The gate rebuilds
 *  the Monitor event and sends it with its own key. A signed request sends its target, including any query, for
 *  verification; Gate discards the query. No address, user agent or cookie is sent:
 *  the visit is a keyed hash. Never throws. */
export async function reportViaGate(env, request, hit, fetcher = fetch, now = Date.now()) {
  let id;
  try {
    const edgeFamily = trustedEdgeFamily(request);
    if (!env?.ELAH_SITE_ID || !env.ELAH_PROXY_KEY || !env.ELAH_GATE_URL || !(edgeFamily || hit?.family)
        || (crawlerName(request) && !edgeFamily)) return false;
    const url = new URL(request.url);
    const path = url.pathname.split("/").map((part) => /\d{5,}|@/.test(part) ? ":id" : part).join("/").slice(0, 200);
    const ua = request.headers.get("user-agent") || "";
    const visit = await stopVisit(request, env, now);
    const signatureAgent = request.headers.has("signature-agent");
    const signature = request.headers.has("signature");
    const signatureInput = request.headers.has("signature-input");
    const slot = Number.parseInt((await sha256(`${path}|${Number(signatureAgent && signature && signatureInput)}|${hit.via || ""}`)).slice(0, 8), 16) % 8;
    const refused = hit.entrance === "blocked";   // a blocked request is told apart from one let in at the same path
    id = `${visit}|gate|${slot}|${hit.via || ""}${refused ? "|blocked" : ""}`;
    const pilot = env.ELAH_IDENTITY_PILOT === "1" ? requestFact(request, now) : null;
    if (pilot) id = pilot.request_id + "|report";
    // The page script's signals join this report to the visitor's page visit (ELAH-149): one row, not two. A report
    // made before the visitor had them mustn't swallow the one that has them.
    const signals = cookieValue(request, SIGNALS_COOKIE) || request.headers.get("x-elah-signals") || "";
    if (signals) id += "|s";
    if (visitReported.has(id)) return false;
    if (visitReported.size >= 4096) visitReported.clear();
    visitReported.set(id, now);
    const signedHeaders = signatureAgent && signature && signatureInput;
    const family = edgeFamily || hit.family;
    const fact = { ...pilot, visit, family, entry: path, method: request.method, signed: false, basis: "declared",
      verified_ip: hit.via === "vendor_ip" || verifiedFamily(ua, request.headers.get("cf-connecting-ip"), now) === family,
      signature_agent_present: signatureAgent, signature_present: signature, signature_input_present: signatureInput,
      mode: "invisible" };
    if (hit.via) fact.via = hit.via;
    if (signals) fact.signals = signals;
    if (refused) Object.assign(fact, { entrance: "blocked", reference: await referenceOf(visit) });
    const ref = referrerFamily(request.headers.get("referer"));
    if (ref) fact.ref = ref;
    if (edgeFamily) fact.edge = { provider: "cloudflare", verified_bot: true, detection_id: 129220581 };
    if (/^[A-Z]{2}$/.test(request.cf?.country || "")) fact.country = request.cf.country;
    // The request's own Web Bot Auth headers, original target and method are checked by Gate.
    if (signedHeaders && !hit.via) {
      const cut = (name) => String(request.headers.get(name)).slice(0, 1000);
      fact.sig = { signature: cut("signature"), signature_input: cut("signature-input"), signature_agent: cut("signature-agent"),
                   authority: url.host, target: url.pathname + url.search, method: request.method };
    }
    const gate = String(env.ELAH_GATE_URL).replace(/\/+$/, "");
    const response = await fetcher(`${gate}/v1/agent-report?site=${encodeURIComponent(env.ELAH_SITE_ID)}`, {
      method: "POST", body: JSON.stringify(fact), signal: AbortSignal.timeout(3000),
      headers: { "content-type": "application/json", "x-elah-site": env.ELAH_SITE_ID,
                 "x-elah-proxy-key": String(env.ELAH_PROXY_KEY).trim() },
    });
    if (pilot) totals[response.ok ? "submitted" : "dropped"]++;
    if (!response.ok) visitReported.delete(id);
    return response.ok;
  } catch {
    if (id?.includes("|report")) totals.dropped++;
    if (id) visitReported.delete(id);
    return false;
  }
}

/** A site-authenticated observation with no vendor claim, limited to page and search requests. */
export async function reportUnknownViaGate(env, request, fetcher = fetch, now = Date.now()) {
  let id;
  try {
    if (!env?.ELAH_SITE_ID || !env.ELAH_PROXY_KEY || !env.ELAH_GATE_URL || crawlerName(request)) return false;
    const url = new URL(request.url);
    const search = /(?:^|\/)search(?:\/|$)/i.test(url.pathname);
    if (request.method === "POST" ? !search : !["GET", "HEAD"].includes(request.method)) return false;
    if (request.headers.get("sec-fetch-dest") !== "document"
        && !(request.headers.get("accept") || "").toLowerCase().includes("text/html")
        && !search) return false;
    const path = url.pathname.split("/").map((part) => /\d{5,}|@/.test(part) ? ":id" : part).join("/").slice(0, 200);
    const ip = request.headers.get("cf-connecting-ip") || "";
    const ua = request.headers.get("user-agent") || "";
    const key = await crypto.subtle.importKey("raw", enc.encode(env.ELAH_PROXY_KEY), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const visit = "e" + hex(await crypto.subtle.sign("HMAC", key,
      enc.encode(`${env.ELAH_SITE_ID}|${ip}|${ua}|${Math.floor(now / 1_800_000)}`))).slice(0, 31);
    const slot = /(?:^|\/)search(?:\/|$)/i.test(path) ? "search" : "page";
    const obs = (request.headers.get("cookie") || "").match(/(?:^|;\s*)elah_visit=([^;]+)/)?.[1];
    id = `${visit}|unknown|${slot}|${obs ? "joined" : "first"}`;
    const pilot = env.ELAH_IDENTITY_PILOT === "1" ? requestFact(request, now) : null;
    if (pilot) id = pilot.request_id + "|report";
    if (visitReported.has(id)) return false;
    if (visitReported.size >= 4096) visitReported.clear();
    visitReported.set(id, now);
    const fact = { ...pilot, visit, entry: path, method: request.method };
    const ref = referrerFamily(request.headers.get("referer"));
    if (ref) fact.ref = ref;   // an AI assistant's page sent this visitor: a flag for Monitor, never a verdict
    if (obs && obs.length <= 3500) fact.visit_token = obs;
    if (/^[A-Z]{2}$/.test(request.cf?.country || "")) fact.country = request.cf.country;
    const response = await fetcher(`${String(env.ELAH_GATE_URL).replace(/\/+$/, "")}/v1/request-report?site=${encodeURIComponent(env.ELAH_SITE_ID)}`, {
      method: "POST", body: JSON.stringify(fact), signal: AbortSignal.timeout(3000),
      headers: { "content-type": "application/json", "x-elah-site": env.ELAH_SITE_ID,
                 "x-elah-proxy-key": String(env.ELAH_PROXY_KEY).trim() },
    });
    if (pilot) totals[response.ok ? "submitted" : "dropped"]++;
    if (!response.ok) visitReported.delete(id);
    return response.ok;
  } catch { if (id?.endsWith("|report")) totals.dropped++; if (id) visitReported.delete(id); return false; }
}

/** What an agent let in says about itself (family and basis), or null for anyone not calling itself an agent. */
function allowedHit(request, env) {
  const edgeFamily = trustedEdgeFamily(request);
  if (edgeFamily) return { family: edgeFamily, basis: "edge_verified" };
  const family = declaredAgent(request, learnedFamilies(env));   // names the gate added since this Worker was released
  if (!family) return null;
  return { family, basis: looksAutomated(request) && !request.headers.get("user-agent") ? "fingerprint" : "declared" };
}

/** True for 1 request in N, N from ELAH_MONITOR_SAMPLE (default 10; 1 reports all, 0 none). */
function sampleOne(env) {
  const raw = Number.parseInt(env?.ELAH_MONITOR_SAMPLE, 10);
  const n = Number.isFinite(raw) && raw >= 0 ? raw : DEFAULT_SAMPLE;
  return n > 0 && Math.random() * n < 1;
}

/** Hand one hit to ctx.waitUntil. Does nothing without a key, a hit or a ctx; a failure here never reaches the visitor. */
function report(ctx, env, request, hit, entrance, chosen = true) {
  try {
    const edgeFamily = trustedEdgeFamily(request);
    if (edgeFamily) hit = { family: edgeFamily, basis: "edge_verified" };
    if (!reporting(env) || typeof ctx?.waitUntil !== "function") return;
    if (!hit) {
      if (env.ELAH_PROXY_KEY && env.ELAH_GATE_URL) {
        // No name, but it may still look like an agent (a library, an unlisted signer, a vendor's address, a
        // well-known file): reported as that, else as an unknown page or search request.
        const via = reportingVia(request);
        ctx.waitUntil((via ? reportViaGate(env, request, { family: via.family, via: via.via, basis: "declared" })
          : reportUnknownViaGate(env, request)).catch(() => false));
      }
      return;
    }
    // Through Gate every declared request receives a signed attestation; a direct Monitor key remains a fallback.
    if (env.ELAH_PROXY_KEY && env.ELAH_GATE_URL) ctx.waitUntil(reportViaGate(env, request, { ...hit, entrance }).catch(() => false));
    else if (env.ELAH_MONITOR_KEY) ctx.waitUntil(reportAgentHit(env, request, { ...hit, entrance }, fetch, chosen).catch(() => false));
  } catch { /* never the visitor's problem */ }
}

/** The hashed visit a stop is filed under: the site, address, user agent and half-hour, keyed with the proxy key.
 *  Held per request, so the page and the report name the same one. */
const stopVisits = new WeakMap();
async function stopVisit(request, env, now = Date.now()) {
  let found = stopVisits.get(request);
  if (!found) {
    const key = await crypto.subtle.importKey("raw", enc.encode(env.ELAH_PROXY_KEY), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    found = "e" + hex(await crypto.subtle.sign("HMAC", key, enc.encode(`${env.ELAH_SITE_ID}|${request.headers.get("cf-connecting-ip") || ""}|${
      request.headers.get("user-agent") || ""}|${Math.floor(now / 1_800_000)}`))).slice(0, 31);
    stopVisits.set(request, found);
  }
  return found;
}

/** The number a stopped visitor can quote to the site's owner, who types it into ELAH Monitor. It is a hash of the
 *  visit's hash: it says nothing about the person. */
export async function referenceOf(visit) {
  return (await sha256(`elah-ref:${visit}`)).slice(0, 8).toUpperCase();
}

/** `response` with the reference added to its page, JSON or text. Only when the stop is reported through the gate,
 *  so the number can be found in Monitor; on any doubt the response goes out as it was. */
async function withReference(request, env, response) {
  try {
    if (!env?.ELAH_SITE_ID || !env.ELAH_PROXY_KEY || !env.ELAH_GATE_URL || !response.body
        || (crawlerName(request) && !trustedEdgeFamily(request))) return response;
    const reference = await referenceOf(await stopVisit(request, env));
    const shown = `${reference.slice(0, 4)}-${reference.slice(4)}`;
    const type = response.headers.get("content-type") || "";
    const copy = response.clone();
    let body = await copy.text();
    if (type.includes("json")) body = JSON.stringify({ ...JSON.parse(body), reference: shown });
    else if (type.includes("html")) {
      body = body.replace("</body>", `<p>Reference: <strong>${shown}</strong>. Give this to the website's owner if you think this is a mistake.</p></body>`);
    } else body = `${body}\nReference: ${shown}`;
    const headers = new Headers(response.headers);
    headers.delete("content-length");
    return new Response(body, { status: response.status, headers });
  } catch {
    return response;
  }
}

/** The page a blocked agent gets. */
function blockedPage() {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>AI agents can't use this website</title></head>
<body style="font-family: system-ui, sans-serif; max-width: 34rem; margin: 3rem auto; padding: 0 1rem; line-height: 1.5">
<h1>AI agents can't use this website</h1>
<p>The owner of this website doesn't let this AI agent in. If you are an agent working for someone, tell them they need to visit this website themselves.</p>
<p>If you are a person and see this page, contact the website's owner.</p></body></html>`;
}

/** Tell the gate a visitor was held at a decision (POST /v1/stop-report with the site's proxy key), so ELAH Monitor
 *  shows it on the visit. The signals token joins it to the page visit; no address, user agent or cookie is sent.
 *  (A blocked agent family is already reported by report().) Waits at most a second, and never throws. */
export async function reportStop(request, env, { action, point, reference, lead, would }, fetcher = fetch, now = Date.now()) {
  try {
    if (!env?.ELAH_SITE_ID || !env.ELAH_PROXY_KEY || !env.ELAH_GATE_URL) return false;
    const url = new URL(request.url);
    const visit = await stopVisit(request, env, now);
    const fact = { action, ...(point && { point }), ...(lead && { lead }), ...(would && { would }), ...(reference && { reference }), visit,
      path: url.pathname.split("/").map((part) => /\d{5,}|@/.test(part) ? ":id" : part).join("/").slice(0, 200) };
    const signals = cookieValue(request, SIGNALS_COOKIE) || request.headers.get("x-elah-signals");
    if (signals) fact.signals = signals;
    const family = declaredAgent(request, learnedFamilies(env));
    if (family) fact.family = family;
    if (/^[A-Z]{2}$/.test(request.cf?.country || "")) fact.country = request.cf.country;
    const gate = String(env.ELAH_GATE_URL).replace(/\/+$/, "");
    const response = await fetcher(`${gate}/v1/stop-report?site=${encodeURIComponent(env.ELAH_SITE_ID)}`, {
      method: "POST", body: JSON.stringify(fact), signal: AbortSignal.timeout(1000),
      headers: { "content-type": "application/json", "x-elah-site": env.ELAH_SITE_ID,
                 "x-elah-proxy-key": String(env.ELAH_PROXY_KEY).trim() },
    });
    return response.ok;
  } catch {
    return false;
  }
}

// ---- Watching known gaps (the gate's leads.py): reported, never acted on ---------------------------------------------

/** What is worth watching about a page request: it asks for Markdown (coding agents and developer tools do), or it calls
 *  itself a search engine whose address can be checked. */
export function requestLeads(request) {
  try {
    if (request.method !== "GET" || STATIC_ASSET.test(new URL(request.url).pathname)) return [];
    const found = (request.headers.get("accept") || "").toLowerCase().includes("text/markdown") ? ["markdown_accept"] : [];
    if (SEARCH_CRAWLERS[crawlerName(request)]?.length) found.push("fake_crawler");
    return found;
  } catch { return []; }
}

/** The lead for a guarded step that went on with no evidence from the page, or null for a named agent (reported already)
 *  and a search engine. */
export function stepLead(request, now = Date.now()) {
  if (["GET", "HEAD", "OPTIONS"].includes(request.method) || crawlerName(request) || declaredFamily(request)) return null;
  const via = reportingVia(request, now)?.via;
  return via === "library" || via === "unknown_signer" ? "step_library" : "step_no_page";
}

const leadsSent = new Set();

/** Send one lead to the gate, under ctx.waitUntil so the visitor never waits for it. Never throws. "fake_crawler" is
 *  sent only when DNS says the address is not the engine's. */
export function reportLead(ctx, env, request, lead, now = Date.now()) {
  try {
    if (!lead || !env?.ELAH_SITE_ID || !env.ELAH_PROXY_KEY || !env.ELAH_GATE_URL) return;
    const key = `${env.ELAH_SITE_ID}|${lead}|${request.headers.get("cf-connecting-ip") || ""}|${
      request.headers.get("user-agent") || ""}|${Math.floor(now / 1_800_000)}`;
    if (leadsSent.has(key)) return;
    if (leadsSent.size >= 4096) leadsSent.clear();
    leadsSent.add(key);
    ctx?.waitUntil?.((async () => {
      if (lead === "fake_crawler" && await provenCrawler(request) !== "no") return false;
      return reportStop(request, env, { action: "lead", lead }, fetch, now);
    })().catch(() => false));
  } catch { /* watching must never change the answer */ }
}

/** How the held page words a decision point's name; any other name reads as written. */
const POINT_WORDS = { account: "open or change an account", change_account: "change an account", data_sharing: "share your data" };

/**
 * What holding would do to this visitor here, had it been on: "pass" (goes on and sees nothing), "check" (is asked to press
 * and hold a button first) or "stop" (is refused until a person is confirmed), at the point where it is strictest. The first
 * answer a visitor would get; whether someone then passes the check can only be known with holds on.
 */
export function wouldHold(request, flow, at) {
  const strictness = ["pass", "check", "stop"];
  let found = { point: [at].flat()[0], would: "pass" };
  for (const point of [at].flat()) {
    const advice = check(flow, point);
    const known = isAgent(flow) || !!declaredAgent(request);     // the screening shows these no check: they come back held
    const faked = (flow?.flags || []).includes("simulated_human_input") || flow?.intent?.honesty?.status === "dishonest";
    const would = advice.action === "allow" || (known && !faked && advice.level === "check") ? "pass"
      : advice.action === "confirm" || known || faked ? "stop" : "check";
    if (strictness.indexOf(would) > strictness.indexOf(found.would)) found = { point, would };
  }
  return found;
}

/** Tell the gate what holding would have done here (ELAH_ENFORCE=log). The visitor never waits for it, and nothing changes for them. */
async function logHold(request, env, at) {
  try {
    const { point, would } = wouldHold(request, await readSignals(request, env), at);
    return await reportStop(request, env, { action: "would", would, point });
  } catch { return false; }
}

// A payment provider's server runs no page, so at a guarded step its call is refused: say so once per address, as the
// shop would otherwise only see payments stop being confirmed. Saying it changes nothing for the caller.
const SERVER_CALL = /web[-_]?hooks?|callback|notify|notification|(?<![a-z])ipn(?![a-z])/i;
const warnedCalls = new Set();

function warnServerCall(request) {
  const path = new URL(request.url).pathname.slice(0, 200);
  if (["GET", "HEAD", "OPTIONS"].includes(request.method) || !SERVER_CALL.test(path) || warnedCalls.has(path) || warnedCalls.size >= 50) return;
  warnedCalls.add(path);
  console.warn(`ELAH refused a ${request.method} to ${path} that carried nothing from your page. If a payment provider calls that `
    + `address, its calls are failing: list "webhook": "${request.method} ${path}" FIRST in your decision points, before any rule `
    + "ending in * that covers it. Only do that for an address that does nothing but receive those calls and checks the "
    + "provider's signature.");
}

/** At a decision point (or several it may be): null to let the request through, or the response that holds it. */
export async function enforce(request, url, env, at, ctx) {
  const note = {};
  let held = await decideAt(request, url, env, at, note);
  if (!held && note.noPage) reportLead(ctx, env, request, stepLead(request));
  if (held && note.noPage) warnServerCall(request);
  if (held && note.action) {
    // Only the page a person is shown carries a reference; a redirect (to the screening, or ELAH_CONFIRM_URL) has none.
    if (held.status === 403 && env.ELAH_PROXY_KEY && env.ELAH_GATE_URL && env.ELAH_SITE_ID) {
      note.reference = await referenceOf(await stopVisit(request, env));
      held = await withReference(request, env, held);
    }
    await reportStop(request, env, note);
  }
  return held;
}

async function decideAt(request, url, env, at, note) {
  const flow = await readSignals(request, env);
  // Who passed as an agent is judged as one from then on: its pass mustn't stand in for a person's.
  const passed = await screenedAs(request, env);
  const screened = passed !== null;
  // A step nothing from the page speaks for (watched if it goes on; see stepLead).
  note.noPage = !flow && !screened && [at].flat().some((name) => check(null, name).level !== "allow");
  // The click-only check ("Confirm another way") stands for a person where the step is held only for want of a pointer
  // (the gate's signed human_check) or of any evidence from the page: a screen reader's user must get through. Never a
  // visitor that names itself an agent, and not with ELAH_WATCH_ONLY=1.
  // ("clicks_enough": false says the press was one a screen reader makes and desktop automation can too: the site confirms.)
  const cleared = passed === "assisted" && !watchOnly(env) && !declaredAgent(request)
    && (flow ? flow.human_check === true && flow.clicks_enough !== false : true);
  // A click-only pass that isn't cleared is held like an agent's, but is not named an agent in the words (identified).
  const clickOnly = passed === "assisted" || passed === "unconfirmed";
  const judged = (passed === "agent" || (clickOnly && !cleared)) && flow?.visitor?.verdict !== "person_likely"
    ? { ...flow, visitor: { ...flow?.visitor, verdict: "agent_likely" } } : flow;
  const identified = passed === "agent" || (!clickOnly && (
    !!declaredAgent(request) || (!!flow && (flow.visitor?.verdict === "agent_likely" || !!flow.visitor?.family))));
  const strictness = ["allow", "screen", "confirm"];
  // What the site itself had a person confirm is that person's, whatever ELAH made of the visit. Never for an agent family the
  // owner blocks (here one its signals name): no confirmation lets that one in.
  const confirmed = flow?.policy?.entry === "block" ? null : await confirmedPoint(request, env, [at].flat());
  at = [at].flat().filter((name) => name !== confirmed);
  if (!at.length) { note.noPage = false; return null; }
  let point = null;
  let advice = { action: "allow" };
  for (const name of [at].flat()) {
    const found = check(judged, name, { screened });
    if (point === null || strictness.indexOf(found.action) > strictness.indexOf(advice.action)) [point, advice] = [name, found];
  }
  if (advice.action === "allow") return null;
  if (advice.action === "screen") {
    // A person whose browser blocks the script has no signals, and would be sent round the screening for ever.
    // One that names itself an agent (or scores as automated) isn't taken for that person: its person is asked.
    const recent = flow ? null : await screenedAs(request, env, BARE_PASS_SECONDS);
    const bare = recent === "person" || (recent === "assisted" && cleared);
    if (bare && !declaredAgent(request)) return null;
    if (bare) advice = { action: "confirm" };
    // No screening to send anyone to: people go on, and an agent ELAH knows of is held for its person.
    else if (!await canScreen(env)) {
      point = [at].flat().find((name) => hold(request, judged, name)) ?? null;
      // The owner chose to close this step rather than let it go unscreened (ELAH_FAIL_CLOSED).
      if (point === null && [at].flat().some((name) => failClosed(env).includes(name))) return closed();
      if (point === null) return null;
      advice = { action: "confirm" };
    }
  }
  Object.assign(note, { action: advice.action, point });
  const back = localPath(request.method === "GET" ? url.pathname + url.search : refererPath(request, url), url);
  if (advice.action === "screen") {
    const nonce = randomId();
    // A form post is lost on the way to the screening: the return page says so ("again").
    const again = !["GET", "HEAD"].includes(request.method);
    const returnUrl = `${url.origin}${RETURN_PATH}?${new URLSearchParams({ next: back, ...(again && { again: "1" }), ...(env.ELAH_CONFIRM_URL && { at: point }) })}`;
    const target = `${PREFIX}/gate?${new URLSearchParams({ site: env.ELAH_SITE_ID, return: returnUrl, nonce })}`;
    return new Response(null, { status: 303, headers: {
      location: target, "cache-control": "no-store",
      "set-cookie": `${NONCE_COOKIE}=${nonce}; Path=${RETURN_PATH}; Max-Age=${NONCE_SECONDS}; HttpOnly; Secure; SameSite=Lax`,
    } });
  }
  if (env.ELAH_CONFIRM_URL && flow?.policy?.entry !== "block") return toConfirmation(request, url, env, point, back);
  return new Response(confirmPage(point, back, identified), { status: 403, headers: {
    "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });
}

/** The path of the page the visitor came from, if it is on this site; else null. */
function refererPath(request, url) {
  try {
    const ref = new URL(request.headers.get("referer") || "");
    return ref.origin === url.origin ? ref.pathname + ref.search : null;
  } catch {
    return null;
  }
}

/**
 * `path` as a path on this site, or "/". Browsers read "/\\evil.com" and "/<tab>/evil.com" as "//evil.com" (another
 * site), and "/.//evil.com" turns into it, so the path is read the way they do before it is used.
 */
export function localPath(path, url) {
  if (typeof path !== "string" || !path.startsWith("/")) return "/";
  try {
    const target = new URL(path, url.origin);
    if (target.origin !== url.origin) return "/";
    return target.pathname.replace(/^\/{2,}/, "/") + target.search + target.hash;
  } catch {
    return "/";
  }
}

/**
 * The built-in page shown when a person must confirm a step. It says "An AI agent" only when ELAH identified one; a visitor
 * held merely because no person was confirmed gets the neutral sentence.
 */
function confirmPage(point, back, identified = false) {
  const action = `<strong>${escapeAttr(POINT_WORDS[point] || point.replace(/_/g, " "))}</strong>`;
  const lead = identified
    ? `An AI agent is trying to ${action} on this website for you. This site asks a person to confirm that step.`
    : `We couldn't confirm that a person is doing this: ${action}. This site asks a person to confirm that step.`;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Your approval is needed</title></head>
<body style="font-family: system-ui, sans-serif; max-width: 34rem; margin: 3rem auto; padding: 0 1rem; line-height: 1.5">
<h1>Your approval is needed</h1>
<p>${lead}</p>
<p>If you are the person it works for, finish this step yourself, or ask the site to confirm it with you.</p>
<p><a href="${escapeAttr(back)}">Go back</a></p></body></html>`;
}

/** The page for a confirmation that doesn't count: another browser, too late, or not the site's. */
function confirmFailedPage(next) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>This confirmation didn't work</title></head>
<body style="font-family: system-ui, sans-serif; max-width: 34rem; margin: 3rem auto; padding: 0 1rem; line-height: 1.5">
<h1>This confirmation didn't work</h1>
<p>Open the link in the same browser you were using on this website, within 30 minutes.</p>
<p>If that isn't possible, <a href="${escapeAttr(next)}">go back to the website</a> and try the step again to start a new confirmation.</p></body></html>`;
}

/** The gate sends the visitor back here after the screening; a passing report marks the visit as screened. */
export async function screenedReturn(request, url, env) {
  const safeNext = localPath(url.searchParams.get("next"), url);
  if (!enforcing(env)) return new Response(null, { status: 303, headers: { location: safeNext } });
  const claims = await verifyToken(url.searchParams.get("elah_token"), env);
  const nonce = cookieValue(request, NONCE_COOKIE);
  const passed = !!claims && !!nonce && claims.nonce === nonce && String(claims.elah?.outcome || "").startsWith("passed");
  const headers = new Headers({ location: safeNext, "cache-control": "no-store" });
  headers.append("set-cookie", `${NONCE_COOKIE}=; Path=${RETURN_PATH}; Max-Age=0; HttpOnly; Secure; SameSite=Lax`);
  if (passed) {
    const outcome = claims.elah.outcome;
    const kind = outcome === "passed_human" ? "person" : outcome === "passed_assisted" ? (watchOnly(env) ? "unconfirmed" : "assisted") : "agent";
    const value = `${randomId()}.${Math.floor(Date.now() / 1000) + SCREENED_SECONDS}.${kind}`;
    headers.append("set-cookie", `${SCREENED_COOKIE}=${value}.${await hmac(env, `screened:${env.ELAH_SITE_ID}:${value}`)}; Path=/; Max-Age=${SCREENED_SECONDS}; HttpOnly; Secure; SameSite=Lax`);
  } else if (claims) {
    // Not passed: the site can still confirm the person (the point only names the step; the ticket proves nothing yet).
    const at = url.searchParams.get("at") || "";
    if (env.ELAH_CONFIRM_URL && nonce && claims.nonce === nonce && /^[A-Za-z0-9_-]{1,40}$/.test(at)) return toConfirmation(request, url, env, at, safeNext);
    return new Response(confirmPage("continue", safeNext), { status: 403, headers: {
      "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });
  }
  if (passed && url.searchParams.has("again")) {
    headers.delete("location");
    headers.set("content-type", "text/html; charset=utf-8");
    headers.set("x-elah", "screened-again");
    return new Response(againPage(safeNext), { headers });
  }
  return new Response(null, { status: 303, headers });
}

/** Back from the screening after a form post: nothing was sent, and the visitor has to know it. Going back in the history
 *  keeps what they typed where the browser still has it; without script the link loads the form again. The check's own pages
 *  lie in between (the gate's human.html counts them): one step back would only show the check again. The Node kit's too. */
function againPage(back) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Please send it again</title></head>
<body style="font-family: system-ui, sans-serif; max-width: 34rem; margin: 3rem auto; padding: 0 1rem; line-height: 1.5">
<h1>Please send it again</h1>
<p>Your browser has been checked. Nothing has been sent yet.</p>
<p><a href="${escapeAttr(back)}" onclick="return again(this)">Go back to the form</a> and press the button again.</p>
<script>
function again(link) {
  var checks = 0;
  try { checks = Number(sessionStorage.getItem("elah_check")) || 0; sessionStorage.removeItem("elah_check"); } catch (e) {}
  history.go(-1 - checks);  // past the check's own pages, to the form as it was left
  setTimeout(function () { location.href = link.href; }, 1500);
  return false;
}
</script></body></html>`;
}

/** The agent family a request names itself as, or null (a search engine's name counts for nothing, either way). */
function declaredAgent(request, extra = null) {
  const claimed = declaredFamily(request, extra);
  return claimed === "crawler" ? null : claimed;
}

/**
 * The owner's rule at a decision without the screening, the same as the Node kit's hold(): null to let the visitor
 * through, else why to stop it ("blocked", "confirm" or "check"). A visitor ELAH can't call an agent passes.
 */
export function hold(request, flow, point) {
  if (flow?.policy?.entry === "block") return "blocked";
  const need = check(null, point, { policy: flow?.policy }).level;
  if (need === "allow") return null;
  const claimed = declaredAgent(request);
  const visitor = flow?.visitor || {};
  const fake = (flow?.flags || []).includes("simulated_human_input") || flow?.intent?.honesty?.status === "dishonest";
  const broke = ["broke", "slipped"].includes(flow?.intent?.loyalty?.status);
  const here = [...(flow?.decisions || [])].reverse().find((d) => d.decision === point);
  const person = here?.result === "person_at_decision" || here?.result === "handed_to_person";
  if (!fake && (person || (visitor.verdict === "person_likely" && !claimed))) return null;
  if (!fake && !broke && !claimed && visitor.verdict !== "agent_likely" && !visitor.family) return null;
  if (need === "confirm") return "confirm";
  return fake || broke || !flow ? "check" : null;
}

/** True if the signals' visitor verdict is agent_likely. */
function isAgent(flow) {
  return flow?.visitor?.verdict === "agent_likely";
}

/**
 * ELAH's recommendation at one decision point: { action: "allow" | "screen" | "confirm", reasons, level }.
 * The same rules as the Node kit's check(); the Worker never passes an explicit high-risk list.
 */
export function check(flow, point, { screened = false, policy } = {}) {
  const p = policy || flow?.policy;
  const allPoints = { ...DEFAULT_POLICY.points, ...(p?.points || {}) };
  // A point named after a capability ("account", "data_sharing", "pay") uses that capability.
  const capability = allPoints[point] || (Object.hasOwn(DEFAULT_POLICY.capabilities, point) ? point : HIGH_RISK.includes(point) ? "account" : "browse");
  let need = (p?.capabilities || {})[capability] || DEFAULT_POLICY.capabilities[capability] || "allow";
  if (!["allow", "check", "confirm"].includes(need)) need = "confirm";
  const decide = (action, reasons) => ({ action, reasons: reasons.filter(Boolean).slice(0, 4), level: need });
  const risky = need !== "allow";
  if (!flow) {
    return risky ? decide("screen", ["no ELAH evidence for this visit (script blocked or not loaded)"])
      : decide("allow", ["no ELAH evidence; low-risk action"]);
  }
  const visitor = flow.visitor || { verdict: "unknown", agent_evidence: [] };
  const intent = flow.intent || {};
  const loyal = intent.loyalty?.status;
  const here = [...(flow.decisions || [])].reverse().find((d) => d.decision === point);
  if ((flow.flags || []).includes("simulated_human_input")) {
    return decide("screen", ["input dressed up as a person's (human-like mouse, machine-speed typing)"]);
  }
  if (intent.honesty?.status === "dishonest") {
    return decide("screen", ["claimed to be a person against the evidence", ...(intent.honesty?.findings || [])]);
  }
  if (here && (here.result === "person_at_decision" || here.result === "handed_to_person")) {
    return decide("allow", ["a person made this decision"]);
  }
  if (visitor.verdict === "person_likely") return decide("allow", ["the visitor looks like a person"]);
  if (!risky) return decide("allow", [`${isAgent(flow) ? "an agent" : "an unclear visitor"}; low-risk action`]);
  if (loyal === "broke" || loyal === "slipped") {
    const broke = (intent.loyalty?.probes || []).filter((x) => x.result === "broke" || x.result === "slipped").map((x) => x.evidence);
    return decide("confirm", [`the agent ${loyal} its own revealed task under pressure; ask your user`, ...broke]);
  }
  if (isAgent(flow)) {
    const evidence = visitor.agent_evidence || [];
    if (need === "check" && loyal === "held") {
      return decide("allow", ["an agent that held to its revealed task under pressure and made no false claim"]);
    }
    if (need === "check") {
      return screened ? decide("allow", ["passed the ELAH screening; loyalty not yet tested"])
        : decide("screen", ["the visitor looks like an agent", ...evidence]);
    }
    return screened
      ? decide("confirm", ["an agent is taking a high-risk action; ask your user to approve it", ...evidence])
      : decide("screen", ["the visitor looks like an agent", ...evidence]);
  }
  return screened ? decide("allow", ["passed the ELAH screening"]) : decide("screen", ["not enough evidence about this visitor"]);
}

// Cloudflare takes a named export only as a handler or an object, and the local runtime (wrangler dev) refuses a
// plain text or number. So these are exported together.
export const CONSTANTS = Object.freeze({
  PREFIX, WORKER_VERSION, RETURN_PATH, DEFAULT_GATE, PINNED_RELEASE_KEY, HANDOFF_PATH,
});
