# Mestra Agent protocol, version 1

This is the protocol between a Mestra Agent (the device) and a server. A server that implements it can manage
agent devices; an agent that implements it can be managed by any such server. The Go package `protocol` in this
repository is the reference implementation, and `protocol/testdata/vectors.json` holds test vectors (fixed keys,
exact request headers and envelopes, and the exact bytes each signature covers as `message_hex`) for checking
another implementation.

The keywords MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## Conventions

- Transport is HTTPS. The base path of every route is `/agent/v1`; a route below is written relative to it.
- Bodies are JSON (`Content-Type: application/json`), UTF-8, with `snake_case` field names. A reader MUST ignore
  fields it does not know. A writer MUST NOT send a field with a different meaning from this document.
- **base64url** means the URL-safe alphabet of RFC 4648 section 5 **without padding** (Go's
  `base64.RawURLEncoding`). A reader MUST refuse padding, line breaks or any other character outside the alphabet,
  and non-canonical trailing bits: the text must be exactly what an encoder would produce for the bytes it
  decodes to. (Some decoders silently skip CR and LF; a reader MUST NOT.) Every binary value on the wire (public
  keys, signatures, envelope payloads) uses it.
- **Ids.** A `pair_id`, a `device_id` and a command `id` all use one grammar: 1 to 64 bytes of `A-Z a-z 0-9 - _`.
  A server MUST issue only ids in that grammar and a device MUST refuse anything else (it uses them in paths and
  headers). A pairing `code` is 1 to 32 bytes of printable text shown to people.
- **Versions** (agent versions and release versions) are Semantic Versioning 2.0.0 strings **without** a `v`
  prefix: `0.1.1`, `1.2.3-rc.1`. Precedence is as in semver 2.0.0 section 11, and build metadata (`+...`) is
  ignored in comparisons. The Go package has `CompareVersions`.
- **Body sizes.** Every JSON request or reply body is at most 1 MiB, except an envelope reply, which is at most
  2 MiB (its payload is up to 1 MiB, base64url-encoded in JSON).
- Keys and signatures are Ed25519 (RFC 8032). A public key on the wire is the 32 raw bytes, base64url.
- A **key id** names a public key: the first 16 bytes of the SHA-256 of the 32 key bytes, as 32 lowercase hex
  digits.
- Times are unix seconds (UTC) unless a field says otherwise.
- Error replies are `{"error": "<code>"}` with an optional `"message"` for people. Codes used here: `clock`,
  `signature`, `unknown_device`, `bad_request`, `too_large`, `not_found`, `expired`, `internal` (a fault on the
  server's side, sent with a `5xx` status), and, in a command result's
  `error` field, `unsupported`.
- The device honours the system's proxy settings (`HTTPS_PROXY`, `NO_PROXY`) and certificate store; the protocol
  does not mention them again.

## Keys

- **Device key.** The device generates an Ed25519 key pair on first run and keeps the private key. Its public
  key is registered at pairing. The server assigns the `device_id`.
- **Server keys.** One or more Ed25519 public keys the server signs configs, removals and heartbeat replies
  with. The device learns them at pairing (`server_keys`), pins them, and may have them replaced by a signed
  config (see Config).
- **Release keys.** Ed25519 public keys that sign agent releases. They are fixed when the agent is built; a
  build with none cannot self-update. They are never delivered over the protocol.

## Request signing

Every request after `POST /pair` carries

```
Agent-Signature: v1 id=<id> ts=<ts> sig=<sig>
```

- `id` is the `device_id`, or the `pair_id` for `GET /pair/{pair_id}`, in the id grammar above.
- `ts` is the current unix time in seconds, decimal digits with no sign and no leading zeros.
- `sig` is base64url of the Ed25519 signature, with the device key, over these bytes:

```
"mestra-agent-v1\n" + METHOD + "\n" + path?query + "\n" + ts + "\n" + hex(sha256(body))
```

  - `METHOD` is the upper-case HTTP method.
  - `path?query` is the path and query exactly as sent on the request line, byte for byte, starting with
    `/agent/v1`, with the query string if there is one and nothing else (no scheme, host or fragment). A server
    MUST verify against the raw request target (in Go, `r.RequestURI`), not a re-encoded or normalised form, and a
    proxy that rewrites the target breaks the signature.
  - `ts` is the same decimal text as in the header.
  - `hex(sha256(body))` is the lowercase hex SHA-256 of the request body bytes as sent; an empty body hashes the
    empty string.
  - The separators are single line feed (0x0A) bytes, and there is no trailing line feed.

The header has exactly these four space-separated parts, in this order.

A server MUST verify the signature with the public key registered for `id`, then accept the request only if
`|now - ts| <= 300` seconds (inclusive: 300 s either way is accepted, 301 s is refused). A bad signature or a
malformed header is `401` with `{"error":"signature"}`; an `id` the server does not know is `401` with
`{"error":"unknown_device"}`. A request outside the clock window is `401` with `{"error":"clock"}`.

A server SHOULD send a `Date` header on every reply. When a device gets `401 {"error":"clock"}` it computes the
offset between the server's `Date` and its own clock and retries the request once with that offset applied to
`ts`. This lets a device with no real-time clock, or a clock not yet synchronised at boot, recover. A device
that still gets `clock` waits and tries again on its next cycle.

**An unsigned `401` never erases anything.** A `401 unknown_device` carries no signature, so anyone on the path
(a TLS-intercepting proxy, say) can forge it. On `unknown_device` the device MUST keep its device key and its
pinned server keys, back off (it retries no more often than every 60 s), and show that the server no longer
knows it. It starts pairing again only after (a) a **removal**: `GET /config` answers `410` with an envelope whose
payload is `{"removed": "<device_id>"}`, signed by a pinned server key and naming the device's own id, or (b) a
local reset on the device.

**Replay.** The signature covers no nonce, so a captured request can be sent again by anyone who captured it,
for 300 s either side of its `ts`. This is accepted because every device route is idempotent or safe to repeat:
`GET`s change nothing; a heartbeat only refreshes status; a command result is keyed by the command id (the
server keeps the first and answers a repeat `204` without acting twice); screenshot and log uploads are
keyed by the command id and replace the same object. A server MAY additionally refuse a repeated `(id, ts, sig)`
within the window with `401 {"error":"signature"}`; a device never repeats a request with the same `ts` except
the one clock retry, which changes `ts`.

## Signed envelopes

Configs, removals, heartbeat replies and releases are delivered in an envelope the device verifies before acting
on anything in it:

```json
{"payload": "<base64url of the JSON bytes>", "key_id": "<key id>", "sig": "<base64url signature>"}
```

`sig` is the Ed25519 signature over

```
prefix + payload bytes
```

with the prefix chosen by purpose, so a signature made for one purpose never verifies as another:

| envelope | prefix | key |
| --- | --- | --- |
| config, removal | `"mestra-agent-config-v1\n"` | a server key |
| heartbeat reply | `"mestra-agent-commands-v1\n"` | a server key |
| release | `"mestra-agent-release-v1\n"` | a release key |

where the payload bytes are the decoded `payload` (the exact bytes that were signed; they are not re-encoded
before checking). The device looks up `key_id` among the keys it trusts for that kind of envelope (server keys
for a config, removal or heartbeat reply, release keys for a release); an unknown id, a bad signature or a payload over 1 MiB
(decoded) is refused, and nothing in the payload is used. The envelope carries no time, so a device with a wrong clock can
still verify it (a heartbeat reply is tied to its request by the request's `ts` instead; see `POST /heartbeat`).

## What is protected

- Every request after `POST /pair` is signed with the device key, so a server knows which device sent it.
- Everything the device acts on is signed: configs, removals and heartbeat replies (which carry the commands and
  `config_etag`) by a pinned server key, releases by a release key built into the agent. A network between the
  device and the server, including a TLS-intercepting proxy, cannot make the device show another app, run a
  command, erase its identity or install a build: it can only drop or delay replies, or send the unsigned ones
  (`304`, `401`, `5xx`, a `204` with no release), none of which changes or erases anything on the device.
- A heartbeat reply names the device and the `ts` of the request it answers, so it cannot be replayed to another
  device or as the answer to a later heartbeat. A config carries `seq`, so an old one cannot be replayed. A
  release must be newer than the running agent.
- Requests themselves can be replayed within the clock window; see "Replay" above.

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

`poll_after_s` is 1 to 60. The device shows `code` full screen. An operator claims the code on the server. The
device polls `GET /pair/{pair_id}` no sooner than `poll_after_s` seconds later, and after that at that interval.

### `GET /pair/{pair_id}`

Signed with `id=<pair_id>`, using the device key from `POST /pair`.

- `202` (no body needed): not claimed yet.
- `200`: claimed.

  ```json
  {"device_id": "<id>", "server_keys": ["<base64url public key>", "..."]}
  ```

  `device_id` is in the id grammar. `server_keys` has 1 to 8 distinct keys. The device stores the id and pins
  the keys. A reply that breaks either rule is refused.
- `410` `{"error":"expired"}`: the code expired; the device starts over with a new `POST /pair`.

A server MUST NOT reuse a `device_id`: not for another device, and not for the same device after it was removed
and paired again. Once a pairing is claimed, the server MUST answer the device's `GET /config` with `200` (or
`304`): when the operator has set nothing yet, a config whose app is `{"kind": "none"}`.

### `GET /config`

Signed with `id=<device_id>`. The device sends `If-None-Match` with the `ETag` of the config it holds, if any.

- `304`: unchanged.
- `410`: the device was removed. The body is a removal envelope (payload `{"removed": "<device_id>"}`, signed by
  a pinned server key, purpose `config`). The device acts on it only if it verifies and names its own id; see
  "An unsigned 401 never erases anything".
- `200`: an envelope, signed by one of the current server keys, with an `ETag` header, whose payload is

  ```json
  {"device_id": "<id>", "seq": 12, "app": {...}, "settings": {...}, "server_keys": ["..."]}
  ```

  - `device_id` MUST be the requesting device's id; otherwise the config is refused.
  - `seq` is an integer from 1 to 2^53 - 1 that the server increases with every config it issues. The device
    refuses a config whose `seq` is not greater than the one it last accepted (this stops an old signed config
    being replayed), and keeps the stored config. `seq` belongs to one pairing: it starts again from 1 when the
    device pairs again, and the device forgets the old value when it re-pairs. A new `ETag` always comes with a
    greater `seq`.
  - `server_keys` is optional. When present it **replaces** the pinned set (key rotation) and has 1 to 8
    distinct keys (an empty list is refused): the same config must be signed by a key in the set the device
    already holds.
  - **Rotating keys.** A server SHOULD NOT treat the device as holding the new keys when it serves the
    config that carries them: the reply can be lost, or the device can crash before it stores the config, or
    refuse it. It SHOULD keep signing configs with a key from the set the device is known to hold, and keep
    sending `server_keys`, until a later request shows the device stored the rotation config: its
    `If-None-Match` equals that config's `ETag` or the `ETag` of a config issued after it. Only then does it
    sign with the new keys and drop the old ones.
  - The same rule holds for heartbeat replies: until the device is known to hold the new keys, a server signs
    them with a key from the set it is known to hold. A device that has just taken new keys may refuse a reply
    signed with an old one; it then fetches the config, which tells the server it holds the rotation.
  - **Removal during a rotation.** A server SHOULD sign a removal with a key the device holds, chosen as for a
    config: if the device's `If-None-Match` names a config that carried new keys, it has stored that config and
    holds those keys, so the removal is signed with one of them; otherwise with a key from the set the device
    is known to hold. A server MUST NOT drop a key that an unconfirmed rotation config (one that carried it)
    names until the device has shown it holds a later set.
    A request that names an older config than one the device has already shown it holds, or several ETags at
    once, moves nothing backwards: the config with the highest `seq` among those named decides.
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
| `timezone` | an IANA zone name such as `Europe/Paris` or `UTC` (`Local` is refused); empty leaves the system's |
| `on_off` | up to 32 windows `{"days": "mon,tue", "on": "07:00", "off": "22:00"}`: `days` is a comma list of `mon tue wed thu fri sat sun` (empty means every day, none may repeat); `on` and `off` are 24-hour `HH:MM` local times and differ; an `off` earlier than `on` ends the next day |
| `panel` | how to reach the display panel, below |

**`settings.panel`** uses the Mestra Panels module (`withmestra.com/panels`) and its rules:

| field | meaning |
| --- | --- |
| `profile_id` | the id of a built-in panel profile |
| `profile` | or an inline panel profile (the JSON document the Panels module parses, at most 32 KiB, which is that module's `MaxProfileBytes`); exactly one of `profile_id` and `profile` |
| `transport` | `serial` or `lan`; the profile must support it |
| `port` | serial only: the serial port name: `COM1` to `COM256` on Windows; on Linux and macOS a serial device path: `/dev/ttyS<n>`, `/dev/ttyUSB<n>`, `/dev/ttyACM<n>`, `/dev/ttyAMA<n>` (`n` is 1 to 3 digits) or `/dev/serial/by-id/<name>` (the name is not made only of dots). No other `/dev` path is accepted (not `/dev/tty1`, `/dev/tty`, or anything with `..`) |
| `baud` | serial only: one of the profile's speeds |
| `host` | lan only: a literal private IP address and the profile's control port in canonical form, `192.168.1.20:4352`; no names, loopback or link-local addresses |
| `set_id` | the panel's set id, within the profile's range |
| `extra_ports` | up to 16 extra control ports (1 to 65535) the operator approves beyond the panel makers' documented ones |

The device applies the Panels module's own validation and its local-subnet rule for LAN panels. The profile
format, built-in profile ids and safety rules are defined by Mestra Panels:
<https://github.com/withmestra/panels/blob/v0.1.1/SPEC.md>.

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
`idle`, `downloading`, `installing`, `pending` (this build is a new version that has not yet confirmed it
works), `failed`.

Reply `200`: an envelope (purpose heartbeat reply, prefix `"mestra-agent-commands-v1\n"`) signed by one of the
server keys the device pins, whose payload is

```json
{"device_id": "<id>", "ts": 1780000000, "config_etag": "\"abc\"", "commands": [{"id": "c1", "action": "volume", "args": {"level": 30}}]}
```

- `device_id` is the id the request was signed for, and `ts` is the `ts` of the request's `Agent-Signature`
  header, copied exactly (after a clock retry, the retry's). The device MUST check both against the request it
  just sent.
- A reply that does not verify against the pinned keys, or names another device or another `ts`, is ignored as a
  whole: the device runs none of its commands, does not follow its `config_etag`, erases nothing, and reports the
  refusal in `last_error`. It then fetches the config (signed on its own) and carries on with the next heartbeat.

The device fetches the config again when `config_etag` differs from the `ETag` of the config it holds; the two
are compared byte for byte, quotes included. `commands` may be empty and has at most 32 entries; each `id` is in
the id grammar. The device runs the commands of one reply in order. A server MUST NOT deliver a command twice once its result has been posted; a device MAY see a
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
false, `detail` is free text. Reply `204`. `404` if the id is not a command of this device; a repeat of a result already posted is `204` and changes nothing.

### `PUT /screenshots/{command_id}`

Signed. Body is the PNG (`Content-Type: image/png`), at most 10 MiB (10485760 bytes). Reply `204`; `413` over
the limit. The device then posts the command's result.

### `PUT /logs/{command_id}`

Signed. Body is gzip-compressed text (`Content-Type: application/gzip`), at most 5 MiB (5242880 bytes). Reply
`204`; `413` over the limit. The device then posts the command's result, as for screenshots.

### `GET /release?platform=<platform>`

Signed. `platform` is `<os>-<arch>`, for example `linux-amd64`.

- `204`: no release for this platform.
- `200`: an envelope signed by a **release key**, whose payload is

  ```json
  {"version": "0.1.1", "platform": "linux-amd64", "url": "https://cdn.example.com/agent-0.1.1", "sha256": "<64 lowercase hex>", "size": 9123456}
  ```

  `version` is a semver 2.0.0 string without a `v` prefix. `url` is `https`; `sha256` and `size` describe the
  file to download. The device refuses a release for another platform and one whose hash or size does not match
  the download. **The device MUST refuse a release whose version is not greater than its own** (by the
  precedence rule above), so a captured old release cannot be replayed to downgrade it; a device whose own
  version is not a valid semver (a development build) installs no release. A bundle app is not a release: its integrity
  comes from the hash pinned in the config envelope.

## Limits

| what | limit |
| --- | --- |
| clock window | 300 s either way, inclusive |
| heartbeat interval | 15 to 600 s |
| screenshot upload | 10 MiB |
| log upload | 5 MiB |
| envelope payload (decoded) | 1 MiB |
| JSON body | 1 MiB (envelope reply 2 MiB) |
| commands per heartbeat reply | 32 |
| `poll_after_s` | 1 to 60 |
| config `seq` | 1 to 2^53 - 1 |
| ids | 1 to 64 bytes |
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
