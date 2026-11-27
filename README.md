# llm-api-validator

A browser-based tool for validating an LLM provider's API key or endpoint before you build against it. Paste a base URL and a token, send a real request, and see exactly what comes back — status, headers, and body — without writing a script.

**Live:** https://validate-llm.hasit.in

## Why it exists

Every provider has its own auth header, its own model-listing shape, and its own way of failing. Debugging that with `curl` is fine until you're on a phone, behind a CORS wall, or testing an endpoint that won't answer a browser request. This app puts a thin, honest proxy in front of the call so the browser can make it, and shows the raw response instead of a prettified guess.

## Architecture

```
index.html                     static page (Tailwind + highlight.js via CDN)
   │
   └── /api/<path>?target=<base-url>
         ├── functions/api/[[path]].js   Pages Function  (default deploy, same-origin)
         └── worker.js                   standalone Worker (optional separate proxy URL)
                  │
                  └── both import proxy-core.js   ← single implementation
```

`proxy-core.js` is the entire proxy and is imported by **both** entry points, so there is exactly one implementation of the request logic, the allowlist, and the response sanitising. Deploying the Pages Function is the default; `wrangler.toml` exists only for the optional standalone Worker.

## The proxy contract

```
GET|POST /api/<path>?target=<api-base-url>
X-User-Token: <your bearer token>        # or Authorization / x-api-key
```

## Security stance

These decisions are deliberate — read them before changing any of them:

- **BYOK only.** There is no server-side `API_KEY` fallback. The proxy sends `Access-Control-Allow-Origin: *` so any page can call it, which means a key held on the server would be stealable by any website that POSTs here. All authentication comes per-request from the user and is never stored.
- **Loopback, private, and metadata hosts are always refused**, regardless of configuration, so the proxy cannot be used to probe internal networks.
- **`ALLOWED_TARGETS` uses exact-host matching, never string-prefix matching.** Prefix checks are bypassable — `https://api.openai.com.evil.com` passes a prefix test against `api.openai.com`.
- **Upstream `Content-Type` is only passed through for `application/json` and `text/event-stream`.** Anything else, HTML especially, is downgraded to `application/octet-stream` with `nosniff` and a restrictive CSP, so a crafted `?target=` can never execute script on this origin.

## Configuration

`wrangler.toml` `[vars]`, or Pages environment variables:

| Var | Purpose |
|---|---|
| `DEFAULT_TARGET` | Fallback API base when the request omits `?target=`. Leave empty to require it. |
| `ALLOWED_TARGETS` | Optional comma-separated allowlist of hostnames or URLs. When set, any other host gets `403`. When unset, any public endpoint is allowed — that's the product. |

## Running locally

```bash
# Pages Functions (default)
npx wrangler pages dev . --port 8787

# or the standalone Worker
npx wrangler dev
```

Open `http://localhost:8787` and point it at any provider's base URL.

## Deploying

```bash
npx wrangler pages deploy . --project-name llm-api-validator   # static page + Functions
npx wrangler deploy                                            # optional standalone Worker
```

The live site is the `llm-api-validator` Pages project with the `validate-llm.hasit.in` custom domain attached.

## Related

- [hasit.in](https://hasit.in) — the Worker that routes the other subdomains
- [freellm](https://github.com/hasitpbhatt/freellm) — a chat UI over the same kind of endpoints this tool validates
