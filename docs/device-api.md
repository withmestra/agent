# Device API

The agent serves your app to the screen's browser and gives it a small API for the device it runs on. This
document is the contract: the JavaScript SDK wraps exactly these calls, and a page can use them directly.

## How a page gets in

The agent runs a web server on the loopback interface only (`127.0.0.1`, a port chosen at start). It opens
the kiosk browser on one of two addresses.

- **Bundle app.** `http://127.0.0.1:<port>/app/index.html#mestra-agent=<handoff>`. The page and the API share an
  origin, so no cross-origin rules apply.
- **URL app.** Your hosted URL with the same `#mestra-agent=<handoff>` fragment. Any fragment already on the
  configured URL is replaced. The page calls the API across origins (see CORS below).

`<handoff>` is the unpadded base64url encoding of a JSON object:

```json
{"api": "http://127.0.0.1:41873/api/v1", "token": "<43 characters>"}
```

A fragment is never sent to any server, so the token does not leave the machine. The page reads it from
`location.hash`; a page that keeps it for later reloads should store it in `sessionStorage`. The token is a fresh
32 random bytes for each run of the agent: after the agent restarts the browser is reopened with a new one.

## Who may call

Every request is checked in this order.

1. **Host.** `Host` must be `127.0.0.1:<port>` or `localhost:<port>`. Anything else is `403 forbidden` (this stops a
   DNS-rebinding page from reaching the agent).
2. **Origin.** A request that carries an `Origin` header must come from the agent's own origin
   (`http://127.0.0.1:<port>` or `http://localhost:<port>`) or from the origin of the configured URL app.
   Any other origin, including `null`, is `403 forbidden`, even with a valid token.
3. **Token.** Every `/api/v1/` call needs `Authorization: Bearer <token>`. Missing or wrong is `401 unauthorized`
   with a `WWW-Authenticate: Bearer` header. The token is only accepted in that header, never in a URL.

The two paths that serve files, `/app/` and `/cache/<id>`, need no token: a page and a `<video src>` cannot send
one. They are still subject to the Host and Origin rules.

### CORS

For a URL app the agent answers requests from exactly the app's origin (scheme, host and port of the configured
URL) with:

```
Access-Control-Allow-Origin: <that origin>
Vary: Origin
```

and answers the preflight `OPTIONS` (no token needed) with `204`, `Access-Control-Allow-Methods: GET, POST, PUT,
DELETE, OPTIONS`, `Access-Control-Allow-Headers: Authorization, Content-Type`, `Access-Control-Max-Age: 600`, and
`Access-Control-Allow-Private-Network: true` when the browser asks for it. Responses also carry `Access-Control-Expose-Headers: Content-Length, Content-Range, Accept-Ranges`. An `OPTIONS` request from the page's own origin, or with no `Origin`, needs no preflight and is answered `405 method_not_allowed`. Bundle apps are same-origin and get no
CORS headers. A page served over `https` may call the `http://127.0.0.1` API: browsers treat loopback as
potentially trustworthy.

## Errors

Every error from `/api/v1/` (and every refusal from `/app/` and `/cache/`) is JSON:

```json
{"error": "<code>", "message": "<human readable text>"}
```

| Status | `error` | When |
| --- | --- | --- |
| 400 | `bad_request` | The body is not valid JSON of the expected shape, or a value is out of range. |
| 400 | `bad_key` | A store key is not 1 to 128 characters of `A-Z a-z 0-9 . _ -`. |
| 401 | `unauthorized` | Missing or wrong token. |
| 403 | `forbidden` | Host or Origin not allowed. |
| 404 | `not_found` | No such endpoint, file, cache entry or store key. |
| 404 | `no_app` | `/app/` was asked for but no bundle is installed. |
| 405 | `method_not_allowed` | The path exists but not for this method; `Allow` lists the right ones. |
| 409 | `no_panel` | `/panel` was called and no display panel is configured on this device. |
| 413 | `too_large` | A request body is over 64 KiB, or a stored value is over 64 KiB. |
| 500 | `device_error` | The device failed to do it; `message` has the reason. |
| 501 | `unsupported` | This device cannot do it (no audio control, no way to blank the display, ...). |
| 502 | `download_failed` | `POST /cache` could not fetch the URL. |
| 503 | `unavailable` | The agent has no such part (for example a build without a media cache). |
| 504 | `device_error` | The display panel did not answer. |
| 507 | `store_full` | The store would hold more than 5 MiB. |

A `416` answer to a bad `Range` request on `/app/` or `/cache/` has a plain-text body, not this JSON.

Every `POST`, `PUT` body is limited to 64 KiB. API responses carry `Cache-Control: no-store`.

## Endpoints

All paths are under the `api` URL from the handoff (`.../api/v1`). Bodies and responses are JSON unless stated.

### `GET /device`

```json
{"device_id": "...", "hostname": "lobby", "platform": "linux-amd64", "agent_version": "0.1.0", "bundle_version": "7"}
```

Fields that are not known are left out. `bundle_version` is present when a bundle app is installed.

### `GET /time`

```json
{"iso": "2031-02-03T04:05:06.789Z", "unix_ms": 1927000000000, "timezone": "Australia/Sydney"}
```

The device's clock in UTC, and the IANA name of its time zone. `timezone` is the zone set in the screen's
settings when that is a valid zone; otherwise the zone the device itself is using (from `TZ` or `/etc/localtime`);
otherwise `""`. It is never `"Local"`.

### `GET /cache`

```json
{"items": [{"id": "a1b2...(24 hex)", "url": "https://...", "size": 1000, "sha256": "...", "file_url": "/cache/a1b2..."}]}
```

The media files stored on the device, ordered by id.

### `POST /cache`

Body `{"url": "https://..."}` (http or https). Downloads the file into the cache and answers with the item
(same shape as a list entry) when it is complete. The request stays open for the whole download; abort it to
cancel. Asking again for a cached URL answers at once. The cache has a size limit and evicts the file used
least recently when it needs room, so a file listed earlier can later be gone: a request for it is a clean 404.

The agent fetches the file itself, so it refuses addresses on the device or link-local ones: a URL whose host is,
or resolves to, a loopback (`127.0.0.1`, `::1`, `localhost`), unspecified (`0.0.0.0`) or link-local
(`169.254.x.x`, `fe80::`) address, or that redirects to one, fails with `502 download_failed`. Addresses on the
local network (`10.x`, `192.168.x`, `172.16-31.x`, `fd00::/8`) are allowed: media servers often live there. A
proxy set with `HTTPS_PROXY` is used as configured.

### `DELETE /cache/{id}`

`204`, whether or not the entry existed. A malformed id is `400`.

### `GET /cache/{id}/file`

The file, with the token. Same as the token-free address below.

### `GET /cache/{id}` (no token)

For `<video src>`, `<img src>` and `<audio src>`. The `id` is a hash of the media URL (24 lowercase hex
characters). It is not a secret: a page that knows a media URL can compute the id and read the cached copy, so do
not cache anything that must stay private. Only cached files can be reached and there is no listing. Supports `Range` (seeking), `HEAD`
and `If-None-Match` (the ETag is the file's SHA-256). `Content-Type` comes from the URL's file extension, or is
detected from the bytes when it has none. Responses carry `Content-Security-Policy: sandbox`, so a cached HTML
or SVG file cannot act with the page's origin.

### `POST /screenshot`

No body. Answers `200` with `Content-Type: image/png`.

### `GET /volume`, `PUT /volume`

`{"volume": 0..100}`. `PUT` takes the same body, sets the volume, and answers with the volume now in effect.

### `GET /display/power`, `PUT /display/power`

`{"on": true}`. `PUT` takes the same body and answers with the state now in effect.

### `GET /panel`

The display panel's last read state. `power` and `input` are strings, `""` when the panel did not report them;
`brightness`, `volume` and `muted` are `null` when the panel cannot report them:

```json
{"power": "on", "input": "hdmi1", "brightness": 60, "volume": null, "muted": null}
```

### `POST /panel`

Body `{"command": "input", "value": "hdmi2"}`. Runs one panel command (the commands are those of the panel
library the agent controls the display with) and answers `{"ok": true}`. A command the panel or its profile
cannot do is `501 unsupported`. With no panel configured both `GET` and `POST` answer `409 no_panel`.

### `GET /store/{key}`, `PUT /store/{key}`, `DELETE /store/{key}`

A small key-value store on the device, for the app's own settings. A key is 1 to 128 characters of
`A-Z a-z 0-9 . _ -` (and not `.` or `..`). The value is raw bytes of at most 64 KiB (any content, sent and
returned as-is; `GET` answers `application/octet-stream`). The whole store holds at most 5 MiB. `PUT` answers
`204`; `GET` of a missing key is `404`; `DELETE` is `204` whether or not the key existed. Values survive
restarts and reboots.

**Durable storage is `/store` and `/cache`.** They are kept by the agent, survive restarts, reboots and agent
updates, and are erased only when the device is reset or removed from its server. The browser's own storage
(`localStorage`, IndexedDB, cookies) also persists, but it belongs to the page's origin: a bundle app's origin is
`http://127.0.0.1:<port>`, and the agent keeps the same port across restarts, re-picking it only when another
program has taken it, so do not rely on browser storage for anything the app cannot rebuild.

## Serving the app

`/app/<path>` serves the files of the installed bundle (`/app/` and `/app` serve `index.html`). Content types
come from the file extension; responses carry `Cache-Control: no-cache` and `X-Content-Type-Options: nosniff`, and
support `Range` and conditional requests. `..` in any form (also percent-encoded or with backslashes), absolute
paths and symlinks that leave the bundle are refused; directories are never listed (a path that names a directory
is `404`).
