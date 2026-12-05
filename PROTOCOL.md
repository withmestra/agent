# Mestra Agent protocol, version 1

This is the protocol between a Mestra Agent (the device) and a server. A server that implements it can manage
agent devices; an agent that implements it can be managed by any such server. The Go package `protocol` in this
repository is the reference implementation, and `protocol/testdata/vectors.json` holds test vectors (fixed keys,
exact request headers and envelopes) for checking another implementation.

The keywords MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## Conventions

- Transport is HTTPS. The base path of every route is `/agent/v1`; a route below is written relative to it.
- Bodies are JSON (`Content-Type: application/json`), UTF-8, with `snake_case` field names. A reader MUST ignore
  fields it does not know. A writer MUST NOT send a field with a different meaning from this document.
- **base64url** means the URL-safe alphabet of RFC 4648 section 5 **without padding** (Go's
  `base64.RawURLEncoding`). A reader MUST refuse padding and non-canonical encodings. Every binary value on the
  wire (public keys, signatures, envelope payloads) uses it.
- Keys and signatures are Ed25519 (RFC 8032). A public key on the wire is the 32 raw bytes, base64url.
- A **key id** names a public key: the first 16 bytes of the SHA-256 of the 32 key bytes, as 32 lowercase hex
  digits.
- Times are unix seconds (UTC) unless a field says otherwise.
- Error replies are `{"error": "<code>"}` with an optional `"message"` for people. Codes used here: `clock`,
  `signature`, `unknown_device`, `bad_request`, `too_large`, `not_found`, `expired`.
- The device honours the system's proxy settings (`HTTPS_PROXY`, `NO_PROXY`) and certificate store; the protocol
  does not mention them again.

## Keys

- **Device key.** The device generates an Ed25519 key pair on first run and keeps the private key. Its public
  key is registered at pairing. The server assigns the `device_id`.
- **Server keys.** One or more Ed25519 public keys the server signs configs with. The device learns them at
  pairing (`server_keys`), pins them, and may have them replaced by a signed config (see Config).
- **Release keys.** Ed25519 public keys that sign agent releases. They are fixed when the agent is built; a
  build with none cannot self-update. They are never delivered over the protocol.

## Request signing

Every request after `POST /pair` carries

```
Agent-Signature: v1 id=<id> ts=<ts> sig=<sig>
```

- `id` is the `device_id`, or the `pair_id` for `GET /pair/{pair_id}`. It uses only `A-Z a-z 0-9 - _ .` and is at
  most 128 bytes.
- `ts` is the current unix time in seconds, decimal digits with no sign and no leading zeros.
- `sig` is base64url of the Ed25519 signature, with the device key, over these bytes:

```
"mestra-agent-v1\n" + METHOD + "\n" + path?query + "\n" + ts + "\n" + hex(sha256(body))
```

  - `METHOD` is the upper-case HTTP method.
  - `path?query` is the request target exactly as sent, starting with `/agent/v1`, including the query string if
    there is one and nothing else (no scheme, host or fragment).
  - `ts` is the same decimal text as in the header.
  - `hex(sha256(body))` is the lowercase hex SHA-256 of the request body bytes as sent; an empty body hashes the
    empty string.
  - The separators are single line feed (0x0A) bytes, and there is no trailing line feed.

The header has exactly these four space-separated parts, in this order.

A server MUST verify the signature with the public key registered for `id`, then accept the request only if
`|now - ts| <= 300` seconds (inclusive, ie. 300 s either way is accepted, 301 s is refused). A bad signature, a
malformed header or an unknown `id` is `401` with `{"error":"signature"}` (`unknown_device` for an id it does
not know). A request outside the clock window is `401` with `{"error":"clock"}`.

A server SHOULD send a `Date` header on every reply. When a device gets `401 {"error":"clock"}` it computes the
offset between the server's `Date` and its own clock and retries the request once with that offset applied to
`ts`. This lets a device with no real-time clock, or a clock not yet synchronised at boot, recover. A device
that still gets `clock` waits and tries again on its next cycle.

A device that gets `401 {"error":"unknown_device"}` for its `device_id` has been removed from the server: it
forgets its identity and starts pairing again.

## Signed envelopes

Configs and releases are delivered in an envelope the device verifies before acting on anything in it:

```json
{"payload": "<base64url of the JSON bytes>", "key_id": "<key id>", "sig": "<base64url signature>"}
```

`sig` is the Ed25519 signature over

```
"mestra-agent-envelope-v1\n" + payload bytes
```

where the payload bytes are the decoded `payload` (the exact bytes that were signed; they are not re-encoded
before checking). The device looks up `key_id` among the keys it trusts for that kind of envelope (server keys
for a config, release keys for a release); an unknown id, a bad signature or a payload over 1 MiB (decoded) is
refused, and nothing in the payload is used. The envelope carries no time, so a device with a wrong clock can
still verify it.

## Routes

All requests except `POST /pair` are signed. Statuses not listed for a route (`400` for a body that cannot be
read or fails validation, `401` as above, `413` for a body over a limit, `5xx`) can occur on any route; a device
treats `5xx` and network errors as "try again later" and keeps running what it has.

### `POST /pair`

Starts pairing. Not signed.

Request:

```json
{"public_key": "<base64url device public key>", "platform": "linux-amd64", "agent_version": "0.1.0", "hostname": "lobby-1"}
```

Reply `201`:

```json
{"pair_id": "<id>", "code": "<short code>", "poll_after_s": 5}
```

The device shows `code` full screen. An operator claims the code on the server. The device polls
`GET /pair/{pair_id}` no sooner than `poll_after_s` seconds later, and after that at that interval.

### `GET /pair/{pair_id}`

Signed with `id=<pair_id>`, using the device key from `POST /pair`.

- `202` (no body needed): not claimed yet.
- `200`: claimed.

  ```json
  {"device_id": "<id>", "server_keys": ["<base64url public key>", "..."]}
  ```

  `server_keys` has at least one and at most 8 keys. The device stores the id and pins the keys.
- `410` `{"error":"expired"}`: the code expired; the device starts over with a new `POST /pair`.

### `GET /config`

Signed with `id=<device_id>`. The device sends `If-None-Match` with the `ETag` of the config it holds, if any.

- `304`: unchanged.
- `200`: an envelope, signed by one of the current server keys, with an `ETag` header, whose payload is

  ```json
  {"device_id": "<id>", "seq": 12, "app": {...}, "settings": {...}, "server_keys": ["..."]}
  ```

  - `device_id` MUST be the requesting device's id; otherwise the config is refused.
  - `seq` is an integer of 1 or more that the server increases with every config it issues. The device refuses
    a config whose `seq` is not greater than the one it last accepted (this stops an old signed config being
    replayed), and keeps the stored config.
  - `server_keys` is optional. When present it **replaces** the pinned set (key rotation): the same config
    must be signed by a key in the set the device already holds. At most 8 keys.
  - A config that fails validation below is refused as a whole.

**`app`** is one of

```json
{"kind": "none"}
{"kind": "url", "url": "https://cms.example.com/screen"}
{"kind": "bundle", "url": "https://cdn.example.com/app-1.4.zip", "sha256": "<64 lowercase hex>", "size": 482113, "version": "1.4"}
```

A `url` app's URL is `http` or `https` with a host and no credentials. A `bundle` is a zip archive: its URL is
`https`, `sha256` is the lowercase hex SHA-256 of the whole file, `size` is its length in bytes (above zero), and
`version` (at most 64 bytes) names it in status. The device downloads the bundle, checks the length and hash
against the signed config, and refuses it if either differs. Switching the app is a config change, not a command.

**`settings`**

| field | meaning |
| --- | --- |
| `heartbeat_s` | seconds between heartbeats, 15 to 600; absent or 0 means 60 |
| `volume` | 0 to 100, or `null` to leave the volume alone |
| `timezone` | an IANA zone name such as `Europe/Paris`; empty leaves the system's |
| `on_off` | up to 32 windows `{"days": "mon,tue", "on": "07:00", "off": "22:00"}`: `days` is a comma list of `mon tue wed thu fri sat sun` (empty means every day, none may repeat); `on` and `off` are 24-hour `HH:MM` local times and differ; an `off` earlier than `on` ends the next day |
| `panel` | how to reach the display panel, below |

**`settings.panel`** uses the Mestra Panels module (`withmestra.com/panels`) and its rules:

| field | meaning |
| --- | --- |
| `profile_id` | the id of a built-in panel profile |
| `profile` | or an inline panel profile (the JSON document the Panels module parses, at most 32 KiB); exactly one of `profile_id` and `profile` |
| `transport` | `serial` or `lan`; the profile must support it |
| `port` | serial only: the serial port name, `COM1` to `COM256` on Windows or a device path such as `/dev/ttyUSB0` on Linux and macOS |
| `baud` | serial only: one of the profile's speeds |
| `host` | lan only: a literal private IP address and the profile's control port in canonical form, `192.168.1.20:4352`; no names, loopback or link-local addresses |
| `set_id` | the panel's set id, within the profile's range |
| `extra_ports` | up to 16 extra control ports (1 to 65535) the operator approves beyond the panel makers' documented ones |

The device applies the Panels module's own validation and its local-subnet rule for LAN panels.

### `POST /heartbeat`

Signed. Sent every `heartbeat_s` seconds.

Request:

```json
{"status": {
  "agent_version": "0.1.0",
  "app": {"kind": "bundle", "version": "1.4", "running": true, "restarts_1h": 0},
  "boot_time": 1780000000,
  "disk_free_mb": 5120,
  "panel": {"power": "on", "input": "hdmi1", "ok": true},
  "update": {"state": "idle", "version": ""},
  "last_error": ""
}}
```

`panel` is absent when no panel is configured. `update.state` is one of `off` (no release keys in this build),
`idle`, `downloading`, `installing`, `failed`.

Reply `200`:

```json
{"commands": [{"id": "c1", "action": "volume", "args": {"level": 30}}], "config_etag": "\"abc\""}
```

The device fetches the config again when `config_etag` differs from the `ETag` of the config it holds. `commands`
may be empty. A server MUST NOT deliver a command twice once its result has been posted; a device MAY see a
command again if it did not post a result, and an action SHOULD be safe to repeat.

### Commands

| action | args | effect |
| --- | --- | --- |
| `reboot` | none | reboot the device |
| `restart_app` | none | restart the hosted app |
| `refetch` | none | fetch the config now |
| `screenshot` | none | capture the screen and upload it |
| `logs` | none | upload the agent's recent logs |
| `volume` | `{"level": 0..100}` | set the volume |
| `display_power` | `{"on": true}` | turn the display on or off |
| `panel` | `{"command": "<profile command name>", "value": <int>}` | run a Panels profile command (`powerOn`, `input`, `brightness`, ...); `value` only for commands that take one |

An unknown action is answered with `ok: false`, `error: "unsupported"`.

### `POST /commands/{id}/result`

Signed. Request `{"ok": true, "error": "", "detail": ""}`; `error` is a short code or message when `ok` is
false, `detail` is free text. Reply `204`. `404` if the id is not a pending command of this device.

### `PUT /screenshots/{command_id}`

Signed. Body is the PNG (`Content-Type: image/png`), at most 10 MiB (10485760 bytes). Reply `204`; `413` over
the limit. The device then posts the command's result.

### `PUT /logs/{command_id}`

Signed. Body is gzip-compressed text (`Content-Type: application/gzip`), at most 5 MiB (5242880 bytes). Reply
`204`; `413` over the limit.

### `GET /release?platform=<platform>`

Signed. `platform` is `<os>-<arch>`, for example `linux-amd64`.

- `204`: no release for this platform.
- `200`: an envelope signed by a **release key**, whose payload is

  ```json
  {"version": "0.1.1", "platform": "linux-amd64", "url": "https://cdn.example.com/agent-0.1.1", "sha256": "<64 lowercase hex>", "size": 9123456}
  ```

  `url` is `https`; `sha256` and `size` describe the file to download. The device refuses a release for another
  platform and one whose hash or size does not match the download. A bundle app is not a release: its integrity
  comes from the hash pinned in the config envelope.

## Limits

| what | limit |
| --- | --- |
| clock window | 300 s either way, inclusive |
| heartbeat interval | 15 to 600 s |
| screenshot upload | 10 MiB |
| log upload | 5 MiB |
| envelope payload (decoded) | 1 MiB |
| server keys in a config or at pairing | 8 |
| `on_off` windows | 32 |
| inline panel profile | 32 KiB |
| extra panel ports | 16 |

## Format promise

Version 1 messages keep working in every v1.x agent and every v1.x server. Within version 1:

- New fields are additive and optional; readers ignore fields they do not know, and a missing new field means
  the behaviour of this document.
- New routes, command actions, app kinds and status values may be added. A device answers an action it does not know as unsupported and carries on; a device that does not know an app
  kind refuses that config and keeps the one it has; a server does not rely on a device knowing a new one
  unless the device has said so in its `agent_version`.
- Existing fields keep their meaning, names, encodings and limits. The signing byte layouts above do not change.

A change that breaks any of this is a new version path, `/agent/v2`, served alongside `/agent/v1`.
