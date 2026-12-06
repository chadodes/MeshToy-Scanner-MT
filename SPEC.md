# Meshtastic Scanner — a MeshToys toy

SPEC v0.1 DRAFT — Chad's idea, 2026-12-06. A receive-only scanning
listener for the LilyGO T-LoRa Dual: pick the presets you want to watch,
the radios hop between them, decode what they hear, and park on a busy
channel for a few minutes before moving on.

## 1. Identity

- Repo: https://github.com/chadodes/MeshToy-Scanner-MT (created by Chad
  2026-12-06; source + releases live there)
- Toy id: `meshtastic-scanner`
- Marker: `meshtoy:meshtastic-scanner rev:<v>`
- Type: `scanner` — a NEW value for the MeshToys type schema (SPEC §5);
  add it when this toy first lists in the catalog.
- NVS namespace: `scanner`
- Partition profile: `tlora-dual-1280`
- Base: a fork of MultiPassRelayStation-MT 0.11.3 (same board support,
  dashboard skeleton, terminal decoder, preset table). The MeshCore
  sibling is a later toy on the MC base, same design.

## 2. Behaviour

- **Receive-only.** No transmitting of any kind: no relaying, no
  beacons, no acknowledgements. The scanner is a listener.
- **Two radios, two scan lists.** Each radio has its own checked list
  of presets and scans independently — one radio holding on a busy
  channel never stops the other radio scanning.
- **Scan cycle (per radio):** dwell on each checked preset for
  **8 s** (settings range 3–30 s), in list order, wrapping.
- **Hold:** on any valid packet (CRC ok, channel hash matches the
  preset's default channel), the radio parks on that preset for
  **180 s**. Each further packet on that preset **resets the hold
  timer**; a continuous hold is capped at **600 s**, after which
  scanning resumes regardless (a stuck-open channel can't monopolise
  a radio forever).
- **Decode:** the Meshtastic default channel of each preset, AES-CTR
  with the published default PSK — the same decoder as the MT
  station's terminal. Packets whose hash matches no known default
  channel still count as activity (they trigger/refresh a hold) and
  are shown as metadata-only lines.
- Channel hashes are computed with Meshtastic's own generateHash
  (channel name + preset name), lifted from the in-tree Meshtastic
  source — covering every preset in the MT station's 16-preset table,
  not just LongFast/LongTurbo.

## 3. Dashboard

- One **Scanner card per radio**: a checkbox grid of presets (name +
  frequency), the radio's live state (`SCANNING LongFast` /
  `HOLD LongTurbo 02:31`), and per-preset stats (packets heard, last
  heard, last RSSI/SNR).
- The **terminal** (MT station's, reused): decoded messages tagged
  with radio + preset, e.g. `[R1 LongFast]`.
- Changes (checkboxes, dwell/hold settings, RX boosted gain per
  radio) sit behind the station-pattern settings PIN; live stats and
  the terminal are open on the LAN.
- MeshToys citizenship from day one: marketplace card with direct-
  slot downloads and the §6.9 running-toy callout, WiFi credential
  escrow (§6.7), the /flash back-door page (§6.8), `meshtoy.local`
  hostname. No MQTT/Home Assistant in v1.

## 4. Not in v1

- Transmitting, relaying, nodeinfo, MQTT/HA.
- Custom channels or non-default PSKs — default channels only.
- MeshCore scanning (sibling toy, later).

## 5. Stages

- **A** — Scan engine: per-radio preset lists, dwell/hold timers,
  terminal output with preset tags (serial-verifiable).
- **B** — Dashboard: checkbox cards, live state, per-preset stats,
  settings (dwell, hold, max-hold, RX boost).
- **C** — MeshToys citizenship: marketplace + direct-slot downloads,
  escrow, /flash, callout.
- **D** — Release + catalog listing (with the new `scanner` type) +
  web-flasher manifest and factory bin.
