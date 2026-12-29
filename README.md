# IPTV MAC Portal — Stremio Addon

Watch your Stalker/MAG IPTV portal in Stremio: **Live TV**, **VOD movies**
and **Series** catalogs, with search.

## Configure

Open the addon's configure page and enter your own portal URL
(e.g. `http://host:8080/c/`) and MAC address
(e.g. `00:1A:79:XX:XX:XX`), then Install. Your details are encoded into
your personal addon URL only — don't share that install link, and use
only a service/subscription you are authorized to use.

Deployed: https://iptv-mac-stremio.onrender.com/configure

## Run locally

```bash
npm start
# http://127.0.0.1:7000/configure
```

Node.js 18+, no dependencies. The addon talks to the portal using the
standard Stalker handshake/profile/channel/VOD/create_link API and does
not store or log portal URLs or MAC addresses.
