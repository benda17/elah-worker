> **This is the public copy of ELAH's Cloudflare Worker**, published so Cloudflare's "Deploy to Workers" button can read it. Each release is a tag (`worker-vN`) holding exactly the file ELAH serves as `elah-worker-N.js`; compare its SHA-256 with `https://gate.elahsecurity.com/static/kit/elah-worker-N.js.sha256`. The Worker's tests live in ELAH's own repository, so the "Run the tests" section below doesn't apply here. Issues and questions: elahsecurity@gmail.com.

# ELAH for Cloudflare

Add ELAH to your website without touching its code. This is a small Cloudflare Worker: a piece of code that runs on Cloudflare, between your visitors and your website. It works for WordPress, PHP and hosted shops alike, as long as your site's traffic goes through Cloudflare.

## What it does

- **Serves ELAH from your own address.** Anything under `yourshop.com/elah/...` is fetched from ELAH, so visitors (and the AI agents acting for them) never leave your site.
- **Adds the ELAH site script to your pages.** One line goes at the bottom of every web page. It notices when software, not a person, is making the important clicks, such as "Pay" or "Book".
- **Optionally marks your decision buttons**, such as your checkout's "Pay" button, so ELAH knows which clicks matter most.
- **Never gets in the way.** Everything else reaches your site exactly as before. If ELAH is down, or no longer screens your site, your site keeps working, decision points included: people go on, agents ELAH knows of are still held there, and only the `/elah` addresses show "unavailable".

On its own it blocks no one: it turns away only the AI agent families you block in ELAH Monitor → Controls (any plan, Free included), and holds agents at decisions only if you turn that on (`ELAH_ENFORCE`). Otherwise ELAH reports what it saw, and your site decides what to do.

## Setup in 5 steps

You need a Cloudflare account with your website on it, with the orange cloud ("Proxied") switched on for your domain in **DNS**.

1. **Get your site ID from ELAH.** Tell ELAH your website's address and they'll give you an ID such as `yourshop`.
2. **Create the Worker.** In the Cloudflare dashboard, open **Workers & Pages → Create → Worker**, name it `elah`, and click **Deploy**.
3. **Paste the code.** Click **Edit code**, delete what's there, paste in the whole of [`src/index.js`](src/index.js), and click **Deploy**.
4. **Add your settings.** Under the Worker's **Settings → Variables and Secrets**, add two text variables:
   - `ELAH_GATE_URL` = `https://gate.elahsecurity.com`
   - `ELAH_SITE_ID` = the ID from step 1

   and one secret (press **Encrypt**): `ELAH_PROXY_KEY` = your proxy key (`elahpk_…`, on your site's page at gate.elahsecurity.com). It shows ELAH the requests really come through your Worker.
5. **Put it in front of your site.** Under **Settings → Domains & Routes → Add → Route**, enter `yourshop.com/*` (and `www.yourshop.com/*` if you use it) and pick your domain as the zone.

**Check it works:** open `https://yourshop.com/elah/static/elah.js`. You should see code. Then open any page of your site, view its source, and look for `elah.js` near the bottom.

**To switch it off,** delete the route from step 5. Your site goes straight back to how it was.

## Updating the Worker

When ELAH releases a new Worker, you don't have to re-paste 56 KB. Both ways below fetch a fixed release, never "the latest": nothing at gate.elahsecurity.com can change your Worker's code after you deploy it, and your variables and secrets stay as they are. After either one, open `https://yourshop.com/elah/healthz` and press **Verify** on your site's page. **ELAH Monitor → Controls** shows the Worker version your site runs.

- **Download the Worker (no command line).** Download [elah-worker.js](https://gate.elahsecurity.com/static/elah-worker.js) (this release, tag `worker-v16`, `elah-worker-16.js`) and paste it over the Worker's code, then Deploy. Replacing the code leaves the variables and secrets already on the Worker. Add your proxy key as a secret (`ELAH_PROXY_KEY`, press **Encrypt**) if the Worker is new.
- **`wrangler`, with a checksum (for developers).** `scripts/deploy-pinned.sh 16` downloads `elah-worker-16.js` and its SHA-256 from `https://gate.elahsecurity.com/static/kit/`, refuses to continue unless they match, and only then runs `wrangler deploy --keep-vars`. Add `--dry-run` to check without deploying. The source in this repository is pinned at tag `worker-v16`; compare its SHA-256 with the Gate-served checksum if you want proof the download was not altered.

Why no automatic updates: a Worker that fetched ELAH's code each time it ran would let one compromised release reach every customer's site at once. You decide when a new version goes live.

## Optional: mark your decision buttons

Without marks, ELAH treats buttons that pay, book, confirm, accept or agree as decisions. To be exact, add a third variable, `ELAH_DECISIONS`, naming each decision and the button it is (as a CSS selector; your web developer or ELAH can write this for you):

```json
{"pay": "form[action*=checkout] button[type=submit]", "give_details": "#place-order"}
```

Buttons your site has already marked with `data-elah-decision` are left as they are. A selector Cloudflare can't read is skipped, and the page is still served.

## What data it touches

- **The Worker keeps nothing.** It has no storage and writes no logs.
- **Your pages:** it reads each web page only as it passes through, to add the script line and the button marks. Other files (images, styles, downloads) are untouched.
- **What ELAH receives, on `/elah` and the agent-report route:** the visitor's browser name, their country and time zone as Cloudflare sees them, your site's address, a connection fingerprint and Cloudflare's bot score (only on Cloudflare plans with Bot Management), the signature headers that signed AI agents send to prove which platform they come from, and ELAH's own two cookies (`elah_gate`, `elah_obs`). Never your cookies, logins, or the visitor's IP address.
- **The site script reports names, counts and timings only:** which page was opened, the names of its links and form fields, and how a decision button was clicked (mouse movement, pauses, typing rhythm). **Never what anyone typed.** Anything in a page address that looks like an email, password or card number is blanked out.
- ELAH's screening page, if your site sends visitors there, asks AI agents to say what task they're doing. That's ELAH's own page; this Worker only passes it through.

## Good to know

- Your site must not use `/elah` for anything of its own; the Worker takes over that path.
- This is Worker version 16 (`WORKER_VERSION`); ELAH Monitor's Controls shows the version your site runs.
- **Reporting to ELAH Monitor (version 16, optional).** With `ELAH_GATE_URL`, `ELAH_SITE_ID` and `ELAH_PROXY_KEY` (already set), the Worker tells the Gate about each declared agent request (`POST /v1/agent-report`, never sampled: one per path slot per visitor, and the Gate caps each site). The Gate signs a short-lived attestation and forwards it with a bounded `visit.started` event to Monitor. A vendor is marked signed only when its Web Bot Auth signature covers the original GET/HEAD method and target, including the query. The query goes to Gate only for this verification; it is not stored or sent to Monitor. No Monitor key is needed on the Worker. If there is no proxy key, `ELAH_MONITOR_KEY` uses the older direct Monitor path; it sends `visit.started` for every declared request, while `edge.request` covers blocked requests and a sample of allowed requests (1 in 10; `ELAH_MONITOR_SAMPLE=1` for all, `0` for none). Requests group for 30 minutes and use at most eight slots per visitor. A vendor IP match is shown separately from a claimed name. Reports contain no raw IP, cookie, query string or full user agent, and run after the response (`ctx.waitUntil`). A Gate or Monitor outage never changes the visitor's response.
- **Verified vendor at the edge (version 16).** If Cloudflare Bot Management marks a request as a verified bot **and** supplies its [documented ChatGPT Agent detection ID](https://developers.openai.com/commerce/agent-access) (`129220581`), the Worker reports the family as OpenAI even when the browser uses a normal Chrome user agent. Gate signs a site-authenticated attestation with `basis=edge_verified`; Monitor shows **edge verified**, never **signed**. Gate still reserves **signed** for a Web Bot Auth signature it verifies itself. This only works when Cloudflare supplies those Bot Management fields; a bot score, claimed user agent, or bare detection ID cannot establish a vendor. The Worker sends no raw IP or request body in this report.
- The script is served from your own address, so a Content Security Policy that allows `'self'` already allows it.
- The ELAH cookies are set on your own domain and need HTTPS, which Cloudflare provides.

---

## For developers

| Variable | Required | Meaning |
|---|---|---|
| `ELAH_GATE_URL` | yes | The gate. Without it `/elah/*` answers 503 and pages are served as usual |
| `ELAH_SITE_ID` | yes | Goes into the script tag's `data-site`. Without it no tag is added |
| `ELAH_DECISIONS` | no | JSON object (or a `[vars]` table) of decision name → CSS selector. Names: letters, digits, `_`, `-` |
| `ELAH_GATE_TIMEOUT_MS` | no | Gate timeout; default 10000. On timeout `/elah/*` answers 503 |

How it maps onto the gate's install contract (`elah-gate/README.md`, `elah_proxy` in `testing-environment/hotel-booking/app.py`):

- `/elah/<rest>` → `ELAH_GATE_URL/<rest>?<query>`, with `x-elah-prefix: /elah`, `x-elah-client-ua` (the visitor's `User-Agent`), `x-elah-client-country` (`request.cf.country`), `x-elah-client-ip-timezone` (`request.cf.timezone`) and `x-elah-client-ja4` (`request.cf.botManagement.ja4`, empty without Bot Management).
- Only `user-agent`, `accept`, `accept-language` and `content-type` are forwarded, plus the `elah_gate` and `elah_obs` cookies. A fresh request per visitor, so there is no shared cookie jar.
- Redirects are never followed (`redirect: "manual"`). An absolute `Location` on the gate's origin becomes `/elah/...`; root-relative ones (the gate already writes `/elah/...` when given the prefix) and other origins (the site's own return URL) are kept.
- The visitor gets back the gate's status, body, `content-type`, `cache-control`, `location` and every `set-cookie`, with any `Domain=` attribute dropped so cookies land on the site's host.
- Everything else goes to the origin with `fetch(request)`, unchanged. Responses with `text/html` or `application/xhtml+xml` (not HEAD, 204 or 304) go through `HTMLRewriter`: the tag goes before `</body>`, or at the end of the document if there is no `</body>`, and not at all if the page already loads `/elah/static/elah.js`. The gate's own pages under `/elah` get no tag.
- Fail-open: a gate network error or timeout gives `503` with `cache-control: no-store`; `ctx.passThroughOnException()` sends the request to the origin if the Worker itself throws.

### Run the tests

```bash
cd integrations/cloudflare-worker
npm ci
npm test
```

The tests use vitest in Node, with Miniflare's port of `HTMLRewriter` (the same lol-html engine Cloudflare runs) added in `test/setup.js`. Outbound `fetch` is stubbed, so nothing goes to the network. They cover pass-through, the header and cookie rules, redirect and cookie rewriting, tag injection, decision marks and fail-open.

### Deploy from the command line

Instead of steps 2–5 above: set `ELAH_SITE_ID` and the `routes` line in `wrangler.toml`, then run `npx wrangler deploy`.

## How a blocked agent is turned away (optional)

By default an agent family you block in ELAH Monitor → Controls gets a 403 page. `ELAH_ENTRANCE_RULES` (a JSON setting as a Worker variable, Worker 10 and later) changes the answer and can name routes. Unset, nothing changes; a setting that can't be read is ignored.

```json
{ "actions":  { "openai": "limit:30", "*": "block" },
  "paths":    [ { "paths": ["/checkout*", "POST /api/*"], "families": ["*"], "action": "block" } ],
  "fallback": { "openai": "block" } }
```

- **Actions:** `block` (the 403 page), `limit` or `limit:SECONDS` (a 429 with `Retry-After`), `payment` (a 402 that says to arrange access with you: a status and a message, no payment is taken), `confirm` (a 403 page asking the person behind the agent to open it themselves), `delay:MS` (waits up to 3000 ms, then lets the request in; the Worker only: it is the one place that can wait).
- **`actions`** is per agent family, `*` for the rest. **`paths`** turn away the families named (`*` is all of them) on those routes; the first rule that matches wins. A route rule can only add to what Controls block: it never lets a blocked family in.
- **`fallback`** names the families to block until the first list has ever been read from ELAH (a cold start). Your site's page writes the whole setting from your choices, with the fallback filled in from Controls.
- Code (JSON requests) gets a JSON answer; a browser gets a page. The same cases are checked in all three kits (`integrations/entrance_cases.json`).
- Watching first: with `ELAH_ENTRANCE_MODE=report` every one of these answers becomes "let in, and marked", nothing waits.

## Fail closed (optional)

**Fail closed at chosen steps (optional).** By default every decision point fails open: while ELAH can't screen, visitors go on and checkout never breaks. Set `ELAH_FAIL_CLOSED` to the names of the points that should close instead (a JSON list or names separated by commas, from your `points` / `ELAH_POINTS`), for example `["delete_account", "api_keys"]`: there a visitor ELAH would send to the screening gets a 503 "try again shortly" while ELAH is unreachable. Use it only where an outage is better than an open door. The Cloudflare Worker (version 7), the Node kit (`failClosed` option or the environment variable) and the Python kit (`fail_closed=` or the environment variable) read it; the WordPress plugin and the script tag don't.
