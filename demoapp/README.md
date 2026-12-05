# Demo app

A page that calls every [device API](../docs/device-api.md) and shows the result: device information, time,
the media cache, screenshot, volume, display power, display panel and the key-value store. It is three static
files with no build step, and it makes no requests except to the agent on the same machine.

It reads the address and token the agent hands every app in the URL fragment (`#mestra-agent=...`) and keeps
them in `sessionStorage`. Opened any other way it says so and does nothing.

## Try it as a URL app

Serve the folder from the machine that runs the agent (or any host the screen can reach) and give the device
that address as its app:

```sh
python3 -m http.server 8099 --bind 0.0.0.0 --directory demoapp
curl -X PUT -d '{"app":{"kind":"url","url":"http://<this machine>:8099/index.html"}}' \
     http://127.0.0.1:8088/admin/devices/<device id>/config
```

(The commands assume `agent-fakeserver` on port 8088, see the quickstart in the main README.)

## Try it as a bundle app

A bundle is a zip with `index.html` at its root. The config pins the zip's SHA-256 and size, and the agent
needs an `https` address to download it from.

```sh
(cd demoapp && zip ../demoapp.zip index.html app.js style.css)
shasum -a 256 demoapp.zip          # sha256sum on Linux
wc -c < demoapp.zip                # the size in bytes
```

Upload `demoapp.zip` anywhere that serves it over `https`, then give the device the bundle. The fake server
signs the config with its key, so the device accepts it:

```sh
curl -X PUT http://127.0.0.1:8088/admin/devices/<device id>/config -d '{
  "app": {"kind": "bundle", "url": "https://example.com/demoapp.zip",
          "sha256": "<the hash>", "size": <the size>, "version": "1"}
}'
```

The device downloads it, checks the hash, installs it and shows it from `http://127.0.0.1:<port>/app/`. To
change the page, zip it again and give the config a new `version`.
