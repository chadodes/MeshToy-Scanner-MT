# Meshtastic Scanner — a MeshToys toy

**Rev 0.1.5** · Toy id `meshtastic-scanner` · Marker `meshtoy:meshtastic-scanner rev:0.1.5`

A **receive-only** scanning listener for the LilyGO T-LoRa Dual
(ESP32-PICO-D4 + two LR1121 radios), forked from
MultiPassRelayStation-MT 0.11.3. Check the Meshtastic presets you
want to watch; each radio hops between its own list, decodes
default-channel traffic into a live terminal, and parks on a busy
preset for a few minutes before resuming the scan. **It never
transmits** — no relaying, no beacons, no acknowledgements, no node
identity of its own.

Design spec: [SPEC.md](SPEC.md). Firmware project:
[firmware/](firmware/) (PlatformIO, `pio run`).

**Get the board:** [T-LoRa Dual at LilyGO](https://www.lilygo.cc/3cbm9h) — *affiliate link: buying through it supports this project at no extra cost to you.*

**Board docs:** [LilyGO T-LoRa Dual wiki](https://wiki.lilygo.cc/products/t-lora-series/t-lora-dual/) — official pinout, specs, and schematic.

<!-- TODO screenshot: docs/images/dashboard-scan-checklist-terminal.png
     Exact shot: dashboard at http://meshtoy.local, Settings unlocked,
     both Scanner cards visible with the 16-preset checkbox grid
     (a few presets checked per radio, differing between radios),
     live state lines showing one radio SCANNING and ideally one in
     HOLD, and the Live Traffic terminal below showing decoded lines
     tagged [R1 <Preset>] / [R2 <Preset>]. No SSID, LAN IP, node
     names/positions you don't want public, or settings code in frame. -->
![Dashboard: per-radio preset checklists and the live terminal with [R1]/[R2] preset tags](docs/images/dashboard-scan-checklist-terminal.png)

## Deliverables

| File | What |
|---|---|
| `meshtastic-scanner-v0.1.5-app.bin` | App image (1,263,008 B) — OTA / /flash / marketplace installs |
| `meshtastic-scanner-v0.1.5.bin` | Factory image (1,328,544 B) — serial first install / recovery, web flasher |

SHA-256:
- app: `aafb99ac3a274afeb0cce0237a752ed17ede7e4d3c3a2fe50e848d8bee3bf9bb`
- factory: `00080deb470087cfd6b0a3a30f8604a4bcf8996ea5582ceb693f0f92937cb6ff`

Partition profile `tlora-dual-1280` (partitions.bin MD5
`a039c66cd3488176037b616b7595fe72` — identical to the Multipass
stations, so the MeshToys switcher works across all of them).

## Scanning behaviour

- **Two radios, two scan lists.** Each radio has its own checked
  list of the 16 Meshtastic presets and scans independently — one
  radio holding on a busy channel never stops the other scanning.
  Defaults: Radio 1 = LongFast only, Radio 2 = LongTurbo only.
- **Dwell:** 8 s per preset while scanning (settings range 3–30 s).
- **Hold:** any valid received packet (CRC ok) parks the radio on
  the current preset for 180 s (range 30–1800 s). Every further
  packet refreshes the hold; a continuous hold is capped at 600 s
  (range 60–3600 s) from when it started, then scanning resumes.
- **Decode:** each preset's default channel, AES-CTR with
  Meshtastic's published default PSK — the MT station's terminal
  decoder (texts, node names learned from nodeinfo, positions with
  map links, telemetry summaries). Packets whose channel hash
  (header byte 13) matches no known default channel still trigger
  holds and appear as metadata-only terminal lines.
- **Channel hashes are computed, not hardcoded**: Meshtastic's
  `Channels::generateHash` — `xorHash(preset display name) XOR
  xorHash(default PSK)` — for all 16 presets, printed on serial at
  boot. Verified anchors: LongFast `0x08`, LongTurbo `0x76`.

| Preset | Freq (MHz) | Hash | Preset | Freq (MHz) | Hash |
|---|---|---|---|---|---|---|
| LongFast | 906.875 | 0x08 | ShortSlow | 920.625 | 0x77 |
| LongTurbo | 908.750 | 0x76 | ShortTurbo | 926.750 | 0x0E |
| LongMod | 902.688 | 0x6E | LiteFast | 910.188 | 0x16 |
| LongSlow | 905.312 | 0x0F | LiteSlow | 911.062 | 0x11 |
| MediumFast | 913.125 | 0x1F | NarrowFast | 912.781 | 0x15 |
| MediumSlow | 914.875 | 0x18 | NarrowSlow | 926.219 | 0x12 |
| MediumTurbo | 925.250 | 0x61 | TinyFast | 926.593 | 0x08 |
| ShortFast | 918.875 | 0x70 | TinySlow | 909.979 | 0x0F |

Frequencies follow Meshtastic's US-region slot formula (as in the
station); the boot log prints the authoritative table. Note the
XOR-hash collisions (TinyFast = LongFast 0x08, TinySlow = LongSlow
0x0F) — inherent to Meshtastic's 1-byte hash; the modem parameters
differ, so the radios never actually confuse them.

## Dashboard — http://meshtoy.local

- **Scanner cards (one per radio):** live state line
  (`SCANNING LongFast · next in 5 s` / `HOLD LongTurbo · 2:31 left`),
  noise floor, a **noise-floor history graph** under the meter
  (1 h / 6 h / 12 h / 24 h windows, fed by the `/noise` 24 h
  ring buffer — the Multipass station's graphs, same position),
  last on-channel packet, and the 16-preset checkbox
  grid with per-preset stats (packets heard, last heard, last
  RSSI/SNR). Stats and the terminal are open on the LAN.
- **Live Traffic terminal:** decoded messages tagged
  `[R1 LongFast]` / `[R2 LongTurbo]`.
- **Settings card** (4-digit code, default `1234`): dwell / hold /
  max-hold seconds, per-radio RX boosted gain, optional new code.
  The scan-list checkboxes are settings too — they only respond
  while unlocked. **Everything applies live; no reboot.**
- **Firmware Switch + Marketplace cards:** the MeshToys catalog
  client with verified direct-to-slot downloads, the running-toy
  update callout with one-click Update, and the offline Switch to
  whatever firmware sits in the other app slot. These actions need
  Settings unlocked, and Switch/Update first check the WiFi
  credential escrow (below). **Since 0.1.1 the Marketplace card
  (and the footer's /flash link) stay hidden until Settings are
  unlocked**, and the marketplace/flash endpoints themselves
  (`/toys`, `/toys-refresh`, `/toy-download`, `/switch`, `/flash`,
  `/flash-upload`) refuse with `403 {"error":"locked"}` while
  locked — the stats, terminal, `/json`, `/log` and `/noise` stay
  open.

<!-- TODO screenshot: docs/images/per-preset-stats.png
     Exact shot: close crop of one Scanner card's preset grid after
     some traffic has been heard, showing per-preset stats
     (packets heard, last heard, last RSSI/SNR) populated on at
     least two presets and the noise-floor history graph above it.
     No SSID, LAN IP, or settings code in frame. -->
![Per-preset heard stats and noise-floor history in a Scanner card](docs/images/per-preset-stats.png)

All scanner settings and the WiFi credentials live in NVS
namespace **`scanner`** (keys `wssid`/`wpass`, `en1`/`en2` masks,
`dwell`/`hold`/`maxhold`, `rxbst1`/`rxbst2`, `setpin`). The
`multipass` namespace is never used for the scanner's own settings.

**Credential escrow (MeshToys SPEC §6.7):** on first boot with no
creds of its own, the scanner adopts from the shared `meshtoy`
escrow, then the legacy `multipass` (wssid/wpass), then
`multipassmc` (ssid/pass) namespaces, saving into `scanner`. Once
connected it mirrors its creds into the escrow (once per boot), so
whatever firmware is switched in next can adopt them.

## Serial console (115200 baud)

| Key | Action |
|---|---|
| `s` | Print scan state + counters + per-preset heard counts |
| `a` | Toggle ANSI colour (off by default) |
| `w` | WiFi setup: scan-and-pick list, or type an SSID (saved only after a successful connect — see below) |
| `p` | Reset the web settings code to 1234 |
| `h` | Help |

**Improv Wi-Fi serial provisioning** is also accepted on the same
wire (hand-rolled): the MeshToys web flasher's Connect dialog can
scan, provision, and Visit Device. Since 0.1.5 **both** provisioning
paths — Improv and the serial `w` prompt — try the new credentials
first and save them (NVS + escrow) only after a successful connect;
a wrong password restores and reconnects the previous credentials,
and nothing bad is persisted (on first boot, nothing is persisted).
The single-char commands and the `w` prompt keep working alongside
Improv; lines end on CR or LF.

LED: blink count = radio (1 or 2), green = packet received; one
white blink at boot.

## Flash routes

- **First install / recovery:** the MeshToys web flasher at
  [meshtoys.shop/flash.html](https://meshtoys.shop/flash.html)
  (this toy is catalogued there; Improv provisioning runs right
  after flashing), or the factory bin over serial (esptool at
  `0x0`).
- **App updates:** the dashboard **/flash** back-door page
  (settings-code gated) writes an app image straight into the idle
  slot; boot it with **Switch**.
- **Marketplace:** listed in the MeshToys catalog (`toys.json`);
  any MeshToys firmware (stations, companion, scanners,
  repeater+companion) can download, verify and install it over
  the air, fully offline after the download.

## Scope

- **Scan engine:** per-radio preset lists, dwell/hold timers,
  terminal output with `[Rn Preset]` tags, boot-time hash table.
- **Dashboard:** checkbox cards, live state, per-preset stats,
  settings (dwell, hold, max-hold, RX boost) behind the PIN.
- **MeshToys citizenship:** marketplace with direct-to-slot
  downloads, §6.9 running-toy callout, §6.7 credential escrow,
  §6.8 /flash page, `meshtoy.local` hostname, offline Switch,
  Improv + serial WiFi provisioning with save-after-connect.

Deliberately not included: transmitting of any kind, custom
channels or non-default PSKs, MQTT/Home Assistant. For MeshCore
traffic there is a sibling toy, the MeshCore Scanner.

## Changes in 0.1.5

- **Serial `w` save-after-connect:** credentials entered at the
  `w` prompt are now tried first and saved (NVS + `meshtoy`
  escrow) only after a successful connect, exactly like Improv.
  A wrong password restores and reconnects the previous
  credentials; nothing bad is persisted. App 1,263,008 B
  (36,992 B under the 1,300,000 B cap).

## Changes in 0.1.4

- **Improv Wi-Fi serial provisioning + `w` scan-and-pick**,
  completing the set from the Dec 22 station/scanner revs: `w`
  scans and lists networks (number to pick, typed SSID for hidden
  networks, empty to cancel, password masked), and the flasher's
  Connect dialog can provision over Improv (device-info name
  `Meshtastic Scanner (T-LoRa Dual)`, matching the manifest).
  Improv creds save only after a successful connect, with the
  previous creds restored on failure (`w` still saved immediately
  in this rev — superseded by 0.1.5). Settings, NVS keys, presets,
  PIN, marketplace/escrow/flash behaviour unchanged.

## Changes in 0.1.3

- **Launch button in the Marketplace:** a toy whose status is
  "installed" now gets a lime Launch button beside Download
  (same pattern as the stations): confirm, escrow check, and the
  board reboots into it. The download-done message points at it.

## Changes in 0.1.2

- **Marketplace posts no longer use multipart form data.** All
  page action posts (refresh, download, escrow, switch) now use
  the same urlencoded helper as the (working) unlock/settings
  posts — the ESP32 web server's multipart parser intermittently
  choked on desktop Chrome's FormData bodies, silently killing
  the request.
- **Honest Switch verdict:** after sending a switch, the page
  polls the device and confirms the reboot (identity/uptime
  change) before claiming success; a switch that doesn't take
  says so, with the server's real error when there is one. The
  refresh failure label no longer blames "(needs internet)" for
  every failure.
- **Auto-reload after a switch:** on a confirmed switch the
  page counts down 3 s and reloads itself, landing on the new
  firmware's interface (which starts locked, as its session is
  fresh).

## Changes in 0.1.1

- **Noise-floor history graphs** in both Scanner cards, ported from
  the Multipass station (in-card canvas under the noise meter,
  1 h/6 h/12 h/24 h buttons, `/noise` ring-buffer feed, 30 s
  refresh). The server-side history (1 sample/min, 24 h RAM ring)
  was already present in 0.1.0; this rev adds the rendering.
- **Marketplace hidden until unlock:** the Marketplace card and
  the footer /flash link render only while Settings are unlocked,
  and the marketplace/flash endpoints are PIN-gated server-side
  (see Dashboard above).

## Building

PlatformIO project in `firmware/` (in this repo: `platformio.ini` +
`src/main.cpp` at the root). RadioLib 7.8.1 is vendored under
`firmware/lib/` in the author's tree and is not redistributed here —
place a copy of RadioLib 7.8.1 in `lib/` before building.
