# Webhook inbox

A self-hosted, single-operator webhook debugger. This package contains
the site server: a seeded default homepage and site pages, the webhook
inbox, a health API, and background resource updates. There are no
public sign-ups, plans or seats; one instance serves one operator.

## Run

```sh
node index.js
```

Environment:

| Variable | Description |
|---|---|
| `PORT` | Site port (default 3000) |
| `FILE_PATH` | Runtime directory (default `runtime`) |
| `CUSTOM_INDEX_PATH` | Custom homepage file (default `index.html`, if present) |
| `CUSTOM_INDEX_MAX_BYTES` | Custom homepage size limit (default 2 MiB) |
| `ENGINE_MANIFEST_URL` | Resource update manifest URL |
| `SHOW_LOG` | Set to `false` to silence logs |

## Homepage

The default homepage is generated for your instance on first start
(site name, copy, colours and layout are seeded per instance and stay
stable across restarts). You can rename the site and set an
announcement in `/admin`.

To use your own homepage instead, drop an `index.html` next to the
server or point `CUSTOM_INDEX_PATH` at your file. The file must be
UTF-8 HTML, non-empty, and within the size limit; anything else falls
back to the seeded homepage. Your file is served as-is, so only use
content you trust.

## Webhook debugger

Sign in and open `/hooks/manage` to create receiving endpoints.
Providers send requests to `POST /hooks/<endpoint-token>` (PUT/PATCH
also work); a successful delivery returns
`200 {"received":true,"id":"..."}`. You can inspect deliveries,
verify HMAC-SHA256 signatures per endpoint, replay a delivery, and
copy it as a curl command. Deliveries are kept for 7 days, up to 200
per endpoint, with a 256 KiB body limit; credential headers are
masked in stored deliveries.

## Addresses: preview vs production

With no fixed domain configured, the instance uses a temporary
preview address: it changes on restart and the old address stops
working immediately. That form suits trials and debugging sessions.
For production use, bind a fixed domain in the console; the address
then survives restarts. Point providers at whichever address the
console currently shows.

## Updates

Resource updates are fetched from the update manifest (https only)
and verified by signature and hash before anything runs. If an update
cannot be verified, the previously verified version keeps running;
with no verified version available the server refuses to start rather
than run unverified code. The changelog page lists the real release
record: installation and each accepted update with its date.

## Admin

Site settings live at `/admin` and require sign-in with the admin
credentials. Keep your admin credentials private and change defaults
after first sign-in.

## Engine forms

The default form runs the compiled engine module, delivered through
the signed update channel. A Node-module form of the engine is also
available for low-memory hosts; in that form the engine code is
present as readable JavaScript on disk, which is the declared
tradeoff for the smaller footprint. The site, webhook debugger and
admin behave the same in both forms.
