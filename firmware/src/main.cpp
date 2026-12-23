/*
  Meshtastic Scanner — a MeshToys toy (meshtoy-scanner SPEC v0.1)
  -------------------------------------------------------------------
  A RECEIVE-ONLY scanning listener for the LilyGO T-LoRa Dual,
  forked from MultiPassRelayStation-MT 0.11.3. It never transmits:
  no relaying, no beacons, no acknowledgements. Each of the two
  LR1121 radios independently hops through a user-checked list of
  Meshtastic modem presets (dwell 8 s each), decodes default-channel
  traffic into the dashboard terminal, and parks on a busy preset
  for 3 minutes (hold timer refreshed by every further packet,
  continuous hold capped at 10 minutes) before resuming the scan.

  Channel hashes for ALL presets are computed at boot with
  Meshtastic's own algorithm (Channels.cpp generateHash):
  xorHash(preset display name) XOR xorHash(default PSK). Verified:
    LongFast  0x08     LongTurbo 0x76
  The full preset/hash table is printed on serial at boot.

  Board facts (from the Nov 2026 T-LoRa Dual work):
  - Shared SPI: SCK 25, MOSI 32, MISO 33.
  - Radio 1: CS 27, IRQ 37, RST 26, BUSY 36, FEM TX 14 / RX 10.
  - Radio 2: CS 13, IRQ 34, RST 21, BUSY 39, FEM TX 15 / RX 9.
  - GPIO 9 (RX2 FEM) is a flash pin and is NEVER driven.
  - The board has no DC-DC inductor: the LR1121 regulator MUST stay
    in LDO mode (setRegulatorLDO forced at init). The antenna path
    is wired to the high-power PA only.

  Settings + WiFi credentials live in NVS namespace "scanner"
  (never "multipass"). WiFi credentials are runtime-set only
  (serial 'w' scan-and-pick, or Improv Wi-Fi serial provisioning),
  adopted on first boot from the MeshToys credential
  escrow ("meshtoy" NVS) or the legacy station namespaces, and
  mirrored into the escrow once connected (MeshToys SPEC 6.7).

  Serial commands (115200 baud):
    s  print scan state + counters now
    a  toggle ANSI colour in the serial output (OFF by default)
    w  WiFi setup for the dashboard: scan-and-pick (stored in NVS)
       (Improv Wi-Fi serial provisioning also accepted)
    p  reset the web settings code to 1234
    h  print help

  Rev 0.1.5: serial 'w' credentials are tried first and saved
  (NVS + meshtoy escrow) only after a successful connect, like
  Improv; on failure the previous credentials are restored and
  reconnected, nothing bad persisted.

  Flash: factory image via the MeshToys web flasher (serial), an
  app image via the dashboard /flash back door, or over the air
  from the MeshToys marketplace once catalogued.
*/

#include <Arduino.h>
#include <Adafruit_NeoPixel.h>
#include <RadioLib.h>
#include <SPI.h>
#include <WiFi.h>
#include <WebServer.h>
#include <Update.h>
#include <SPIFFS.h>
#include <FS.h>
#include "esp_ota_ops.h"
#include "esp_image_format.h"
#include <Preferences.h>
#include <ESPmDNS.h>
#include <HTTPClient.h>
#include <WiFiClientSecure.h>
#include "mbedtls/aes.h"
#include "mbedtls/sha256.h"
#include <time.h>
#include "esp_random.h"

// MeshToys identity marker (MeshToys SPEC v0.1, section 4.1): embedded
// in the app image so a MeshToys base can identify this toy and its
// revision in an app slot without booting it. Printed at boot, which
// also keeps it linked. This is the ONLY occurrence of the full
// marker string in the image.
extern const char kMeshToyMarker[] __attribute__((used)) =
    "meshtoy:meshtastic-scanner rev:0.1.5";

// Firmware revision (this toy's own version, MeshToys catalog rev).
#define FW_REV "0.1.5"
static const char kToyId[] = "meshtastic-scanner";

// ---- Pins ---------------------------------------------------------------
#define LORA_SCK 25
#define LORA_MOSI 32
#define LORA_MISO 33

#define R1_CS 27
#define R1_IRQ 37
#define R1_RST 26
#define R1_BUSY 36

#define R2_CS 13
#define R2_IRQ 34
#define R2_RST 21
#define R2_BUSY 39

#define SW1_TX 14
#define SW1_RX 10
#define SW2_TX 15
// SW2_RX is GPIO 9 — flash pin, never driven. Radio 2 receives fine
// without it (proven by the Nov 28 gating test).

#define LED_PIN 5  // WS2812 NeoPixel status LED

// ---- Meshtastic protocol constants --------------------------------------
// Default public-channel PSK (Meshtastic Channels.h `defaultpsk`).
static const uint8_t kDefaultPsk[16] = {
    0xd4, 0xf1, 0xbb, 0x3a, 0x20, 0x29, 0x07, 0x59,
    0xf0, 0xbc, 0xff, 0xab, 0xcf, 0x4e, 0x69, 0x01};

// Meshtastic Channels.cpp xorHash: plain byte-wise XOR.
static uint8_t xorHash(const uint8_t *p, size_t len)
{
  uint8_t code = 0;
  for (size_t i = 0; i < len; i++)
    code ^= p[i];
  return code;
}

// Channels::generateHash for a default channel: the channel name IS
// the preset's display name (getName() falls back to it), and the key
// is the default PSK.
static uint8_t channelHash(const char *name)
{
  return xorHash((const uint8_t *)name, strlen(name)) ^
         xorHash(kDefaultPsk, sizeof(kDefaultPsk));
}

// ---- Meshtastic modem presets --------------------------------------------
// Names, bandwidths, SF and CR are Meshtastic 2.8.3's own table
// (MeshRadio.h modemPresetToParams, DisplayFormatters.cpp names —
// note LONG_MODERATE's channel name really is "LongMod").
// VERY_LONG_SLOW is excluded: in 2.8.3 it has neither a channel name
// nor parameters of its own. Frequency slots follow RadioInterface:
// numSlots = round(26 MHz / slotWidth), slot = djb2(name) % numSlots,
// freq = 902 + BW/2000 + slot * slotWidth (US region, spacing and
// padding 0). Verified: LongFast -> 906.875, LongTurbo -> 908.750.
struct PresetDef {
  const char *name;
  float bwKhz;
  uint8_t sf;
  uint8_t cr;
};
static const PresetDef kPresets[] = {
    {"LongFast", 250.0f, 11, 5},   {"LongTurbo", 500.0f, 11, 8},
    {"LongMod", 125.0f, 11, 8},    {"LongSlow", 125.0f, 12, 8},
    {"MediumFast", 250.0f, 9, 5},  {"MediumSlow", 250.0f, 10, 5},
    {"MediumTurbo", 500.0f, 9, 5}, {"ShortFast", 250.0f, 7, 5},
    {"ShortSlow", 250.0f, 8, 5},   {"ShortTurbo", 500.0f, 7, 5},
    {"LiteFast", 125.0f, 9, 5},    {"LiteSlow", 125.0f, 10, 5},
    {"NarrowFast", 62.5f, 7, 6},   {"NarrowSlow", 62.5f, 8, 6},
    {"TinyFast", 15.6f, 7, 5},     {"TinySlow", 15.6f, 8, 6},
};
#define NUM_PRESETS 16
#define PRESET_LF 0
#define PRESET_LT 1

static uint32_t djb2Hash(const char *s)
{
  uint32_t h = 5381;
  while (*s)
    h = ((h << 5) + h) + (uint8_t)*s++;
  return h;
}

static float presetFreqMHz(uint8_t idx)
{
  const PresetDef &P = kPresets[idx];
  float slotWidth = P.bwKhz / 1000.0f;  // MHz; US spacing/padding are 0
  uint32_t slots = (uint32_t)lroundf(26.0f / slotWidth);
  uint32_t slot0 = djb2Hash(P.name) % slots;
  return 902.0f + P.bwKhz / 2000.0f + slot0 * slotWidth;
}

// ---- Per-side (per-radio) tuning -----------------------------------------
struct SideConfig {
  const char *label;    // "R1" / "R2"
  const char *preset;   // channel name, e.g. "LongFast"
  float freqMHz;
  float bwKhz;
  uint8_t sf;
  uint8_t cr;           // coding rate denominator: 5 => 4/5, 8 => 4/8
  uint8_t hash;         // computed from the preset name
  uint8_t presetId = 0;
  int8_t txPower = 22;  // begin() parameter only — this firmware never TXes
  bool rxBoost = false; // RX boosted gain mode
};

static void applyPreset(SideConfig &cfg, uint8_t presetId)
{
  const PresetDef &P = kPresets[presetId];
  cfg.presetId = presetId;
  cfg.preset = P.name;
  cfg.freqMHz = presetFreqMHz(presetId);
  cfg.bwKhz = P.bwKhz;
  cfg.sf = P.sf;
  cfg.cr = P.cr;
  cfg.hash = channelHash(P.name);
}

static SideConfig kSide1 = {"R1", "LongFast", 0, 0, 0, 0, 0, 0, 22, false};
static SideConfig kSide2 = {"R2", "LongTurbo", 0, 0, 0, 0, 0, 1, 22, false};

// ---- Radios --------------------------------------------------------------
SPIClass radioSPI(VSPI);
LR1121 radio1 = new Module(R1_CS, R1_IRQ, R1_RST, R1_BUSY, radioSPI);
LR1121 radio2 = new Module(R2_CS, R2_IRQ, R2_RST, R2_BUSY, radioSPI);

volatile bool flag1 = false;
volatile bool flag2 = false;

#if defined(ESP8266) || defined(ESP32)
ICACHE_RAM_ATTR
#endif
void onRx1(void) { flag1 = true; }
#if defined(ESP8266) || defined(ESP32)
ICACHE_RAM_ATTR
#endif
void onRx2(void) { flag2 = true; }

// ---- Counters --------------------------------------------------------------
struct Counters {
  uint32_t rx = 0;        // packets read (any hash)
  uint32_t valid = 0;     // channel hash matched the tuned preset
  uint32_t hashMiss = 0;  // heard, header fine, unknown channel hash
  uint32_t crcFail = 0;
  uint32_t tooShort = 0;  // < 17 bytes, no header to parse
};
static Counters c1, c2;

// Per-radio per-preset hearing stats (RAM only).
struct PresetStat {
  uint32_t count = 0;
  uint32_t lastMs = 0;
  float rssi = 0;
  float snr = 0;
};
static PresetStat pstats[2][NUM_PRESETS];

// Last hash-matching packet per radio, for the dashboard.
struct LastPkt {
  bool valid = false;
  uint32_t from = 0;
  uint32_t id = 0;
  uint8_t hop = 0;
  uint8_t hopStart = 0;
  size_t len = 0;
  float rssi = 0;
  float snr = 0;
  uint32_t atMs = 0;
};
static LastPkt lastPkt1, lastPkt2;

static uint32_t lastStatsMs = 0;
static uint32_t rebootDueMs = 0;  // set by /switch etc.; loop() reboots

// ---- Status LED ------------------------------------------------------------
// Blink language inherited from the station: the blink COUNT names
// the radio (Radio 1 = 1 blink, Radio 2 = 2 blinks), green = received.
// (Red TX blinks do not exist here — this firmware never transmits.)
// A single white blink at boot proves the LED is alive. Non-blocking:
// events queue and a small state machine in loop() plays them.
static Adafruit_NeoPixel led(1, LED_PIN, NEO_GRB + NEO_KHZ800);

struct LedEvent {
  uint32_t color;
  uint8_t blinks;
};
static LedEvent ledQueue[4];
static uint8_t ledQHead = 0;
static uint8_t ledQTail = 0;
static bool ledActive = false;
static bool ledPhaseOn = false;
static uint8_t ledBlinksLeft = 0;
static uint32_t ledEventColor = 0;
static uint32_t ledNextMs = 0;
static const uint32_t kLedOnMs = 120;
static const uint32_t kLedOffMs = 120;

static void ledQueueEvent(uint32_t color, uint8_t blinks)
{
  uint8_t next = (ledQTail + 1) % 4;
  if (next == ledQHead)
    return;  // queue full — a status blink is not worth blocking for
  ledQueue[ledQTail].color = color;
  ledQueue[ledQTail].blinks = blinks;
  ledQTail = next;
}

// sideNum is 1 or 2; the blink count equals the radio number.
static void ledRxEvent(int sideNum)
{
  ledQueueEvent(led.Color(0, 255, 0), (uint8_t)sideNum);
}

static void ledService()
{
  uint32_t now = millis();
  if (!ledActive) {
    if (ledQHead == ledQTail)
      return;
    ledEventColor = ledQueue[ledQHead].color;
    ledBlinksLeft = ledQueue[ledQHead].blinks;
    ledQHead = (ledQHead + 1) % 4;
    ledActive = true;
    ledPhaseOn = true;
    led.setPixelColor(0, ledEventColor);
    led.show();
    ledNextMs = now + kLedOnMs;
    return;
  }
  if ((int32_t)(now - ledNextMs) < 0)
    return;
  if (ledPhaseOn) {
    led.clear();
    led.show();
    ledPhaseOn = false;
    ledBlinksLeft--;
    if (ledBlinksLeft == 0)
      ledActive = false;
    else
      ledNextMs = now + kLedOffMs;
  } else {
    led.setPixelColor(0, ledEventColor);
    led.show();
    ledPhaseOn = true;
    ledNextMs = now + kLedOnMs;
  }
}

// ---- Serial colour (ANSI) --------------------------------------------------
// Green family = received (normal = Radio 1, bright = Radio 2),
// yellow = not-ours / damaged. OFF by default — miniterm renders the
// codes raw; 'a' turns colour on for terminals like PuTTY.
static bool colorOn = false;
static const char *kColR1Rx = "\033[32m";   // green
static const char *kColR2Rx = "\033[92m";   // bright green
static const char *kColWarn = "\033[33m";   // yellow
static const char *kColOff = "\033[0m";

static void colStart(const char *code)
{
  if (colorOn)
    Serial.print(code);
}
static void colEnd()
{
  if (colorOn)
    Serial.print(kColOff);
}

// ---- Helpers ---------------------------------------------------------------
static void printHex32(uint32_t v)
{
  char buf[9];
  snprintf(buf, sizeof(buf), "%08x", v);
  Serial.print(buf);
}

static uint32_t le32(const uint8_t *p)
{
  return ((uint32_t)p[0]) | ((uint32_t)p[1] << 8) |
         ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static String jsonEscape(const String &s)
{
  String o;
  for (size_t i = 0; i < s.length(); i++) {
    char c = s[i];
    if (c == '"' || c == '\\') { o += '\\'; o += c; }
    else if (c == '\n') o += "\\n";
    else if (c >= 0x20) o += c;
  }
  return o;
}

// FEM switches. Radio 1 drives both its TX and RX lines; Radio 2's
// RX line is GPIO 9 (a flash pin) and is never driven — TX line only.
// This firmware never transmits, so the FEMs are parked in RX.
static void femRx1() { digitalWrite(SW1_TX, LOW); digitalWrite(SW1_RX, HIGH); }
static void femRx2() { digitalWrite(SW2_TX, LOW); /* GPIO 9 untouched */ }

static bool beginRadio(LR1121 &radio, const SideConfig &cfg, const char *name,
                       bool quiet)
{
  // TCXO reference voltage on DIO3. The field is a plain float in
  // RadioLib 7.x and already defaults to 1.6 V; set explicitly so a
  // future default change can never silently break this board.
  radio.tcxoVoltage = 1.6f;
  if (!quiet) {
    Serial.print(name);
    Serial.print(F(" init ... "));
  }
  ConfigLoRa_t config;
  config.frequency = cfg.freqMHz;  // float MHz in RadioLib 7.x
  config.bandwidth = cfg.bwKhz;
  config.spreadingFactor = cfg.sf;
  config.codingRate = cfg.cr;
  config.syncWord = 0x2B;
  config.power = cfg.txPower;
  config.preambleLength = 16;
  int state = radio.begin(config);
  if (state != RADIOLIB_ERR_NONE) {
    Serial.print(name);
    Serial.print(F(" begin FAILED, code "));
    Serial.println(state);
    return false;
  }
  // LDO regulator: the board has no DC-DC inductor. begin() already
  // defaults to LDO; force it explicitly so a library change can never
  // silently reintroduce the -705 wedge.
  state = radio.setRegulatorLDO();
  if (state != RADIOLIB_ERR_NONE) {
    Serial.print(name);
    Serial.print(F(" setRegulatorLDO FAILED, code "));
    Serial.println(state);
    return false;
  }
  state = radio.setOutputPower(cfg.txPower, true);  // force HP PA (never TXed)
  if (state != RADIOLIB_ERR_NONE) {
    Serial.print(name);
    Serial.print(F(" setOutputPower FAILED, code "));
    Serial.println(state);
    return false;
  }
  state = radio.setRxBoostedGainMode(cfg.rxBoost);
  if (state != RADIOLIB_ERR_NONE) {
    Serial.print(name);
    Serial.print(F(" setRxBoostedGainMode FAILED, code "));
    Serial.println(state);
  }
  // Meshtastic packets use explicit header + CRC-16; begin() already
  // enables CRC-16 (LR11x0::begin calls setCRC(2)).
  if (!quiet)
    Serial.println(F("ok"));
  return true;
}

static void startRx(LR1121 &radio, void (*femRx)(), const char *name)
{
  femRx();
  int state = radio.startReceive();
  if (state != RADIOLIB_ERR_NONE) {
    Serial.print(name);
    Serial.print(F(" startReceive FAILED, code "));
    Serial.println(state);
  }
}

// ---- Scanner settings (NVS namespace "scanner") ---------------------------
// Stats are open on the LAN; changing anything needs the 4-digit
// settings code (station pattern: NVS "setpin", default 1234, RAM-only
// session cookie, five wrong tries lock unlocking out for a minute).
static Preferences prefs;
static String wifiSsid, wifiPass;
static String settingsPin = "1234";
// Improv Wi-Fi serial provisioning state (parser + RPC handlers are
// below printHelp(), with the 'w' prompt; these flags are up here
// because wifiService() and setup() touch them too). Hand-rolled
// per https://www.improv-wifi.com/serial/ (no library), mirroring
// the MeshCore scanner 0.1.3; credential save/restore follows the
// Meshtastic station 0.12.7 (see improvService()).
static bool improvProvisioning = false; // trial running (Improv/'w')
static bool trialImprov = false;        // trial came from Improv RPC
static uint32_t improvProvStartMs = 0;
static bool improvBootPending = false;
static uint32_t improvBootDeadlineMs = 0;
static String improvOldSsid, improvOldPass; // restore point, RAM only
static char sessionToken[20] = "";
static uint8_t pinFails = 0;
static uint32_t pinLockoutUntil = 0;

static uint16_t dwellSec = 8;      // per-preset dwell while scanning (3..30)
static uint16_t holdSec = 180;     // hold on a busy preset (30..1800)
static uint16_t maxHoldSec = 600;  // continuous-hold cap (60..3600, >= hold)
static bool setRxBoost1 = false, setRxBoost2 = false;
static uint16_t setMask1 = (1u << PRESET_LF);  // R1 default: LongFast only
static uint16_t setMask2 = (1u << PRESET_LT);  // R2 default: LongTurbo only

static uint16_t clampU16(long v, long lo, long hi)
{
  return (uint16_t)(v < lo ? lo : (v > hi ? hi : v));
}

static void loadSettings()
{
  prefs.begin("scanner", true);
  setMask1 = prefs.getUShort("en1", (uint16_t)(1u << PRESET_LF));
  setMask2 = prefs.getUShort("en2", (uint16_t)(1u << PRESET_LT));
  dwellSec = clampU16(prefs.getUShort("dwell", 8), 3, 30);
  holdSec = clampU16(prefs.getUShort("hold", 180), 30, 1800);
  maxHoldSec = clampU16(prefs.getUShort("maxhold", 600), 60, 3600);
  if (maxHoldSec < holdSec)
    maxHoldSec = holdSec;
  setRxBoost1 = prefs.getBool("rxbst1", false);
  setRxBoost2 = prefs.getBool("rxbst2", false);
  settingsPin = prefs.getString("setpin", "1234");
  wifiSsid = prefs.getString("wssid", "");
  wifiPass = prefs.getString("wpass", "");
  prefs.end();
  if (settingsPin.length() != 4)
    settingsPin = "1234";
  kSide1.rxBoost = setRxBoost1;
  kSide2.rxBoost = setRxBoost2;
}

// ---- WiFi credential escrow (MeshToys SPEC 6.7) ---------------------------
// The shared NVS namespace "meshtoy" (keys wssid/wpass) lets any
// MeshToys firmware on this board adopt WiFi credentials set by any
// other. This scanner mirrors its own creds there once connected
// (once per boot) and adopts from it on first boot when it has none.
static bool escrowPresent()
{
  Preferences p;
  if (!p.begin("meshtoy", true)) return false;
  bool has = p.getString("wssid", "").length() > 0;
  p.end();
  return has;
}

static void escrowWrite(const String &ssid, const String &pass)
{
  Preferences p;
  if (!p.begin("meshtoy", false)) return;
  p.putString("wssid", ssid);
  p.putString("wpass", pass);
  p.end();
}

static void escrowMirrorOnce()
{
  static bool done = false;
  if (done) return;
  done = true;
  if (wifiSsid.length() == 0) return;
  Preferences p;
  if (!p.begin("meshtoy", false)) return;
  String curS = p.getString("wssid", "");
  String curP = p.getString("wpass", "");
  if (curS != wifiSsid || curP != wifiPass) {
    p.putString("wssid", wifiSsid);
    p.putString("wpass", wifiPass);
    Serial.println(F("Meshtastic Scanner: mirrored WiFi credentials into "
                     "the meshtoy escrow"));
  }
  p.end();
}

// First-boot adoption: own "scanner" creds empty -> try the escrow,
// then the founding stations' legacy namespaces (Meshtastic station:
// "multipass" wssid/wpass; MeshCore station: "multipassmc" ssid/pass).
// Adopted creds are saved into "scanner", so this runs once.
static void adoptWifiCreds()
{
  if (wifiSsid.length() > 0)
    return;
  String ssid, pass;
  const char *src = nullptr;
  Preferences p;
  if (p.begin("meshtoy", true)) {
    ssid = p.getString("wssid", "");
    pass = p.getString("wpass", "");
    p.end();
    if (ssid.length()) src = "meshtoy escrow";
  }
  if (!src && p.begin("multipass", true)) {
    ssid = p.getString("wssid", "");
    pass = p.getString("wpass", "");
    p.end();
    if (ssid.length()) src = "multipass";
  }
  if (!src && p.begin("multipassmc", true)) {
    ssid = p.getString("ssid", "");
    pass = p.getString("pass", "");
    p.end();
    if (ssid.length()) src = "multipassmc";
  }
  if (!src)
    return;
  wifiSsid = ssid;
  wifiPass = pass;
  prefs.begin("scanner", false);
  prefs.putString("wssid", wifiSsid);
  prefs.putString("wpass", wifiPass);
  prefs.end();
  Serial.print(F("Meshtastic Scanner: adopted WiFi credentials from "));
  Serial.print(src);
  Serial.print(F(" NVS (SSID: "));
  Serial.print(wifiSsid);
  Serial.println(F(")"));
}

// ---- Scan engine ------------------------------------------------------------
// One state machine per radio. While SCANNING, the radio dwells on
// each enabled preset for dwellSec, then retunes to the next. A valid
// received packet parks it in HOLD on the current preset for holdSec;
// every further packet refreshes the hold, but a continuous hold is
// capped at maxHoldSec from the moment it started.
struct ScanState {
  uint16_t mask = 0;
  uint8_t cur = 0;  // preset id currently tuned
  bool holding = false;
  uint32_t dwellEndMs = 0;
  uint32_t holdStartMs = 0;
  uint32_t holdEndMs = 0;
};
static ScanState scan1, scan2;

static LR1121 &radioOf(int sideNum) { return sideNum == 1 ? radio1 : radio2; }
static SideConfig &cfgOf(int sideNum) { return sideNum == 1 ? kSide1 : kSide2; }
static ScanState &scanOf(int sideNum) { return sideNum == 1 ? scan1 : scan2; }

static uint8_t firstEnabled(uint16_t mask, uint8_t fallback)
{
  for (uint8_t i = 0; i < NUM_PRESETS; i++)
    if (mask & (1u << i))
      return i;
  return fallback;
}

// Retune one radio to a preset via the side-config path (applyPreset
// + full begin, the same bring-up used at boot), then back to RX.
static void retune(int sideNum, uint8_t presetId)
{
  LR1121 &radio = radioOf(sideNum);
  SideConfig &cfg = cfgOf(sideNum);
  ScanState &sc = scanOf(sideNum);
  applyPreset(cfg, presetId);
  cfg.rxBoost = (sideNum == 1) ? setRxBoost1 : setRxBoost2;
  char lbl[28];
  snprintf(lbl, sizeof(lbl), "R%d %s ", sideNum, cfg.preset);
  beginRadio(radio, cfg, lbl, true);
  radio.setIrqAction(sideNum == 1 ? onRx1 : onRx2);
  radio.clearIrqFlags(RADIOLIB_LR11X0_IRQ_ALL);
  if (sideNum == 1)
    flag1 = false;
  else
    flag2 = false;
  startRx(radio, sideNum == 1 ? femRx1 : femRx2, cfg.label);
  sc.cur = presetId;
  sc.holding = false;
  sc.dwellEndMs = millis() + (uint32_t)dwellSec * 1000UL;
  Serial.print(cfg.label);
  Serial.print(F(" scan -> "));
  Serial.print(cfg.preset);
  Serial.print(F(" ("));
  Serial.print(cfg.freqMHz, 3);
  Serial.println(F(" MHz)"));
}

// Move to the next enabled preset (wrapping). With zero or one
// enabled presets the radio simply stays where it is.
static void scanAdvance(int sideNum)
{
  ScanState &sc = scanOf(sideNum);
  if (sc.mask == 0) {
    sc.holding = false;
    sc.dwellEndMs = millis() + (uint32_t)dwellSec * 1000UL;
    return;
  }
  for (uint8_t step = 1; step <= NUM_PRESETS; step++) {
    uint8_t nxt = (uint8_t)((sc.cur + step) % NUM_PRESETS);
    if (sc.mask & (1u << nxt)) {
      if (nxt != sc.cur) {
        retune(sideNum, nxt);
      } else {
        sc.holding = false;
        sc.dwellEndMs = millis() + (uint32_t)dwellSec * 1000UL;
      }
      return;
    }
  }
}

static void scanService(int sideNum)
{
  ScanState &sc = scanOf(sideNum);
  uint32_t now = millis();
  if (sc.holding) {
    if ((int32_t)(now - sc.holdEndMs) >= 0) {
      Serial.print(cfgOf(sideNum).label);
      Serial.println(F(" hold over — resuming scan"));
      scanAdvance(sideNum);
    }
  } else if ((int32_t)(now - sc.dwellEndMs) >= 0) {
    scanAdvance(sideNum);
  }
}

// A valid packet arrived on the radio's current preset: enter or
// refresh the hold. The refresh can never push the hold past
// holdStart + maxHoldSec.
static void scanOnPacket(int sideNum)
{
  ScanState &sc = scanOf(sideNum);
  uint32_t now = millis();
  if (!sc.holding) {
    sc.holding = true;
    sc.holdStartMs = now;
    Serial.print(cfgOf(sideNum).label);
    Serial.print(F(" HOLD on "));
    Serial.print(cfgOf(sideNum).preset);
    Serial.print(F(" (traffic; up to "));
    Serial.print(holdSec);
    Serial.println(F(" s, refreshed by traffic)"));
  }
  uint32_t want = now + (uint32_t)holdSec * 1000UL;
  uint32_t cap = sc.holdStartMs + (uint32_t)maxHoldSec * 1000UL;
  sc.holdEndMs = (int32_t)(want - cap) > 0 ? cap : want;
}

// ---------------- Traffic log + payload decode ------------------------------
// The dashboard terminal shows decoded channel traffic. Default
// channels use Meshtastic's published default key, so payloads
// decrypt with AES-CTR exactly as a stock node does it (nonce =
// packet id (u64 LE) || from (u32 LE) || zero; only the counter's low
// 32 bits advance, which matches mbedTLS CTR at our packet sizes).
// PKI-encrypted DMs and AEAD channels do not decode and are skipped
// silently. (Lifted from the MT station's terminal machinery.)
#define LOG_LINES 36
#define LOG_WIDTH 168
static char logRing[LOG_LINES][LOG_WIDTH];
static uint8_t logHead = 0;
static uint32_t logSeq = 0;

struct NodeName { uint32_t num; char name[40]; };
static NodeName nodeNames[16];
static uint8_t nodeNameNext = 0;

static String clockStamp()
{
  time_t now = time(nullptr);
  if (now > 1760000000) {  // NTP-synced (past ~Oct 2025)
    struct tm tmv;
    localtime_r(&now, &tmv);
    char b[12];
    snprintf(b, sizeof(b), "%02d:%02d:%02d", tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
    return String(b);
  }
  uint32_t s = millis() / 1000;
  char b[16];
  snprintf(b, sizeof(b), "+%u:%02u:%02u", (unsigned)(s / 3600),
           (unsigned)((s / 60) % 60), (unsigned)(s % 60));
  return String(b);
}

static void logPush(const String &line)
{
  strncpy(logRing[logHead], line.c_str(), LOG_WIDTH - 1);
  logRing[logHead][LOG_WIDTH - 1] = 0;
  logHead = (logHead + 1) % LOG_LINES;
  logSeq++;
}

static const char *nameOf(uint32_t num)
{
  for (auto &n : nodeNames)
    if (n.num == num && n.name[0]) return n.name;
  return nullptr;
}

static void rememberName(uint32_t num, const char *name)
{
  if (!name || !*name) return;
  for (auto &n : nodeNames)
    if (n.num == num) {
      strncpy(n.name, name, sizeof(n.name) - 1);
      n.name[sizeof(n.name) - 1] = 0;
      return;
    }
  NodeName &n = nodeNames[nodeNameNext];
  nodeNameNext = (nodeNameNext + 1) % 16;
  n.num = num;
  strncpy(n.name, name, sizeof(n.name) - 1);
  n.name[sizeof(n.name) - 1] = 0;
}

// Scrub control characters so a payload can't break the log framing;
// printable and UTF-8 bytes pass through untouched.
static void scrub(char *dst, size_t dstCap, const uint8_t *src, size_t n)
{
  size_t w = 0;
  for (size_t i = 0; i < n && w < dstCap - 1; i++) {
    uint8_t c = src[i];
    dst[w++] = (c < 0x20 || c == 0x7f) ? '.' : (char)c;
  }
  dst[w] = 0;
}

static bool pbVarint(const uint8_t *&p, const uint8_t *end, uint64_t &v)
{
  v = 0;
  int shift = 0;
  while (p < end && shift < 64) {
    uint8_t b = *p++;
    v |= (uint64_t)(b & 0x7f) << shift;
    if (!(b & 0x80)) return true;
    shift += 7;
  }
  return false;
}

static bool pbSkip(const uint8_t *&p, const uint8_t *end, uint32_t wire)
{
  uint64_t v;
  switch (wire) {
    case 0: return pbVarint(p, end, v);
    case 1: if (end - p < 8) return false; p += 8; return true;
    case 5: if (end - p < 4) return false; p += 4; return true;
    case 2:
      if (!pbVarint(p, end, v) || (uint64_t)(end - p) < v) return false;
      p += (size_t)v;
      return true;
  }
  return false;
}

// Decode a meshtastic.Telemetry payload into a one-line summary for
// the terminal: device metrics (battery, voltage, channel/air
// utilisation, uptime) or environment metrics (temperature,
// humidity, pressure) — whichever the sender included. Falls back
// to the plain " sent telemetry" when nothing familiar is inside.
static String telemetrySummary(const uint8_t *payload, size_t payloadLen)
{
  bool haveBatt = false, haveVolt = false, haveChU = false,
       haveAirU = false, haveUp = false;
  uint32_t batt = 0, upSec = 0;
  float volt = 0, chU = 0, airU = 0;
  bool haveTemp = false, haveHum = false, havePres = false;
  float temp = 0, hum = 0, pres = 0;
  const uint8_t *q = payload, *qend = payload + payloadLen;
  while (q < qend) {
    uint64_t tag;
    if (!pbVarint(q, qend, tag)) break;
    uint32_t field = (uint32_t)(tag >> 3), wire = (uint32_t)(tag & 7);
    if ((field == 2 || field == 3) && wire == 2) {
      uint64_t v;
      if (!pbVarint(q, qend, v) || (uint64_t)(qend - q) < v) break;
      const uint8_t *sq = q, *sqend = q + (size_t)v;
      q += (size_t)v;
      while (sq < sqend) {
        uint64_t stag;
        if (!pbVarint(sq, sqend, stag)) break;
        uint32_t sf = (uint32_t)(stag >> 3), sw = (uint32_t)(stag & 7);
        if (sw == 5 && sqend - sq >= 4) {
          float f;
          memcpy(&f, sq, 4);
          sq += 4;
          if (field == 2) {
            if (sf == 2) { volt = f; haveVolt = true; }
            else if (sf == 3) { chU = f; haveChU = true; }
            else if (sf == 4) { airU = f; haveAirU = true; }
          } else {
            if (sf == 1) { temp = f; haveTemp = true; }
            else if (sf == 2) { hum = f; haveHum = true; }
            else if (sf == 3) { pres = f; havePres = true; }
          }
        } else if (sw == 0) {
          uint64_t sv;
          if (!pbVarint(sq, sqend, sv)) break;
          if (field == 2 && sf == 1) { batt = (uint32_t)sv; haveBatt = true; }
          else if (field == 2 && sf == 5) { upSec = (uint32_t)sv; haveUp = true; }
        } else if (!pbSkip(sq, sqend, sw)) break;
      }
    } else if (!pbSkip(q, qend, wire)) break;
  }
  String out;
  char buf[44];
  auto add = [&](const char *piece) {
    if (out.length()) out += " · ";
    out += piece;
  };
  if (haveBatt) {
    if (batt >= 101) add("ext power");
    else { snprintf(buf, sizeof(buf), "batt %u%%", (unsigned)batt); add(buf); }
  }
  if (haveVolt) { snprintf(buf, sizeof(buf), "%.2f V", volt); add(buf); }
  if (haveTemp) { snprintf(buf, sizeof(buf), "%.1f °C", temp); add(buf); }
  if (haveHum) { snprintf(buf, sizeof(buf), "%.0f%% RH", hum); add(buf); }
  if (havePres) { snprintf(buf, sizeof(buf), "%.1f hPa", pres); add(buf); }
  if (haveChU) { snprintf(buf, sizeof(buf), "ch-util %.1f%%", chU); add(buf); }
  if (haveAirU) { snprintf(buf, sizeof(buf), "air-util %.1f%%", airU); add(buf); }
  if (haveUp) {
    uint32_t d = upSec / 86400, hh = (upSec % 86400) / 3600, mm = (upSec % 3600) / 60;
    if (d) snprintf(buf, sizeof(buf), "up %ud %02u:%02u", (unsigned)d, (unsigned)hh, (unsigned)mm);
    else snprintf(buf, sizeof(buf), "up %u:%02u", (unsigned)hh, (unsigned)mm);
    add(buf);
  }
  if (!out.length())
    return String(" sent telemetry");
  return String(" telemetry: ") + out;
}

// Decrypt + decode one packet payload and log a terminal line for
// the app types worth showing. Silent on failure. sideTag is the
// "[R1 LongFast]" style prefix built by the caller.
static void decodeAndLog(const char *sideTag, uint32_t from, uint32_t to,
                         uint32_t id, const uint8_t *enc, size_t encLen)
{
  if (encLen < 4 || encLen > 240) return;
  uint8_t plain[244];
  uint8_t nonce[16] = {0};
  memcpy(nonce, &id, 4);        // packet id as u64 LE (top half zero)
  memcpy(nonce + 8, &from, 4);  // from node; counter bytes stay zero
  uint8_t streamBlock[16] = {0};
  size_t ncOff = 0;
  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  mbedtls_aes_setkey_enc(&aes, kDefaultPsk, 128);
  mbedtls_aes_crypt_ctr(&aes, encLen, &ncOff, nonce, streamBlock, enc, plain);
  mbedtls_aes_free(&aes);

  // meshtastic.Data: field 1 = portnum (varint), field 2 = payload.
  uint32_t portnum = 0;
  const uint8_t *payload = nullptr;
  size_t payloadLen = 0;
  const uint8_t *p = plain, *end = plain + encLen;
  bool sawPort = false;
  while (p < end) {
    uint64_t tag;
    if (!pbVarint(p, end, tag)) return;
    uint32_t field = (uint32_t)(tag >> 3), wire = (uint32_t)(tag & 7);
    if (field == 1 && wire == 0) {
      uint64_t v;
      if (!pbVarint(p, end, v)) return;
      portnum = (uint32_t)v;
      sawPort = true;
    } else if (field == 2 && wire == 2) {
      uint64_t v;
      if (!pbVarint(p, end, v) || (uint64_t)(end - p) < v) return;
      payload = p;
      payloadLen = (size_t)v;
      p += (size_t)v;
    } else if (!pbSkip(p, end, wire)) return;
  }
  if (!sawPort || portnum == 0 || portnum > 511 || !payload) return;

  char who[64];
  const char *nm = nameOf(from);
  if (nm) snprintf(who, sizeof(who), "%s (!%08x)", nm, (unsigned)from);
  else snprintf(who, sizeof(who), "!%08x", (unsigned)from);
  String head = clockStamp() + " " + sideTag + " " + who;

  if (portnum == 1) {  // TEXT_MESSAGE_APP
    char text[120];
    scrub(text, sizeof(text), payload, payloadLen);
    String line = head;
    if (to != 0xFFFFFFFFu) {
      char d[20];
      snprintf(d, sizeof(d), " -> !%08x", (unsigned)to);
      line += d;
    }
    line += ": ";
    line += text;
    logPush(line);
  } else if (portnum == 4) {  // NODEINFO_APP: User {1 id, 2 long, 3 short}
    char lname[48] = "", sname[24] = "";
    const uint8_t *q = payload, *qend = payload + payloadLen;
    while (q < qend) {
      uint64_t tag;
      if (!pbVarint(q, qend, tag)) break;
      uint32_t field = (uint32_t)(tag >> 3), wire = (uint32_t)(tag & 7);
      if ((field == 2 || field == 3) && wire == 2) {
        uint64_t v;
        if (!pbVarint(q, qend, v) || (uint64_t)(qend - q) < v) break;
        if (field == 2) scrub(lname, sizeof(lname), q, (size_t)v);
        else scrub(sname, sizeof(sname), q, (size_t)v);
        q += (size_t)v;
      } else if (!pbSkip(q, qend, wire)) break;
    }
    const char *best = lname[0] ? lname : sname;
    if (best[0]) {
      rememberName(from, best);
      logPush(head + " announced as \"" + best + "\"");
    }
  } else if (portnum == 3) {  // POSITION_APP: 1 lat_i, 2 lon_i (sfixed32)
    int32_t lat = 0, lon = 0;
    const uint8_t *q = payload, *qend = payload + payloadLen;
    while (q < qend) {
      uint64_t tag;
      if (!pbVarint(q, qend, tag)) break;
      uint32_t field = (uint32_t)(tag >> 3), wire = (uint32_t)(tag & 7);
      if ((field == 1 || field == 2) && wire == 5 && qend - q >= 4) {
        int32_t v;
        memcpy(&v, q, 4);
        if (field == 1) lat = v; else lon = v;
        q += 4;
      } else if (!pbSkip(q, qend, wire)) break;
    }
    if (lat || lon) {
      char coords[56];
      snprintf(coords, sizeof(coords), " position %.5f, %.5f",
               lat / 1e7, lon / 1e7);
      logPush(head + coords);
    } else {
      logPush(head + " position update");
    }
  } else if (portnum == 67) {  // TELEMETRY_APP
    logPush(head + telemetrySummary(payload, payloadLen));
  } else {
    const char *app = nullptr;
    switch (portnum) {
      case 2: app = "remote hardware"; break;
      case 5: app = "routing"; break;
      case 6: app = "admin"; break;
      case 7: app = "compressed text"; break;
      case 8: app = "waypoint"; break;
      case 9: app = "audio"; break;
      case 10: app = "detection sensor"; break;
      case 11: app = "alert"; break;
      case 12: app = "key verification"; break;
      case 13: app = "remote shell"; break;
      case 32: app = "reply"; break;
      case 33: app = "IP tunnel"; break;
      case 34: app = "paxcounter"; break;
      case 35: app = "store & forward ++"; break;
      case 36: app = "node status"; break;
      case 37: app = "mesh beacon"; break;
      case 38: app = "paging"; break;
      case 64: app = "serial"; break;
      case 65: app = "store & forward"; break;
      case 66: app = "range test"; break;
      case 68: app = "ZPS"; break;
      case 69: app = "simulator"; break;
      case 70: app = "traceroute"; break;
      case 71: app = "neighbor info"; break;
      case 72: app = "ATAK"; break;
      case 73: app = "map report"; break;
      case 74: app = "power stress"; break;
      case 75: app = "LoRaWAN bridge"; break;
      case 76: app = "Reticulum tunnel"; break;
      case 77: app = "Cayenne"; break;
      case 79: app = "LoRa OTA"; break;
      case 112: app = "group alarm"; break;
      case 256: app = "private app"; break;
      default: break;
    }
    if (app) {
      logPush(head + " sent " + app);
    } else {
      char b[28];
      snprintf(b, sizeof(b), " sent app #%u", (unsigned)portnum);
      logPush(head + b);
    }
  }
}

// ---- Web server + noise-floor state -----------------------------------------
static WebServer webServer(80);
static bool webRunning = false;
static bool webRoutesSet = false;
static uint32_t lastWifiTryMs = 0;
static float noiseFloor1 = 0.0f;  // dBm EMA, 0 = no sample yet
static float noiseFloor2 = 0.0f;
static uint32_t lastNoiseMs = 0;

static bool settingsAuthed();  // defined with the web handlers below

// ---- Noise floor history ------------------------------------------------------
// One sample per minute per radio into a 24 h ring buffer (1,440
// int8 slots each, -128 = no sample). RAM-only.
#define NF_HIST_N 1440
static int8_t nfHist1[NF_HIST_N], nfHist2[NF_HIST_N];
static uint16_t nfHistHead = 0;
static uint16_t nfHistCount = 0;
static uint32_t lastNfHistMs = 0;

static void nfHistPush()
{
  nfHist1[nfHistHead] = noiseFloor1 == 0.0f ? (int8_t)-128 : (int8_t)lroundf(noiseFloor1);
  nfHist2[nfHistHead] = noiseFloor2 == 0.0f ? (int8_t)-128 : (int8_t)lroundf(noiseFloor2);
  nfHistHead = (nfHistHead + 1) % NF_HIST_N;
  if (nfHistCount < NF_HIST_N)
    nfHistCount++;
}

// ---- OTA slot helpers (from the MeshToys bases) -------------------------------
static const esp_partition_t *otherAppPartition()
{
  const esp_partition_t *cur = esp_ota_get_running_partition();
  if (!cur)
    return nullptr;
  esp_partition_subtype_t want =
      cur->subtype == ESP_PARTITION_SUBTYPE_APP_OTA_0
          ? ESP_PARTITION_SUBTYPE_APP_OTA_1
          : ESP_PARTITION_SUBTYPE_APP_OTA_0;
  return esp_partition_find_first(ESP_PARTITION_TYPE_APP, want, nullptr);
}

static bool otherSlotValid()
{
  const esp_partition_t *o = otherAppPartition();
  if (!o)
    return false;
  esp_image_header_t hdr;
  if (esp_partition_read(o, 0, &hdr, sizeof(hdr)) != ESP_OK)
    return false;
  return hdr.magic == ESP_IMAGE_HEADER_MAGIC;
}

// ---- binary-safe marker scanners (from the MeshToys bases) -------------------
// memcmp scans with a carry-overlap so a marker straddling a read
// boundary is still found, and the revision after the marker must look
// like a dotted version - a firmware must not match a search-string
// literal embedded in its own image.
static bool scanPartitionFor(const esp_partition_t *part, const String &prefix,
                             String &revOut)
{
  const size_t mlen = prefix.length();
  const size_t CH = 4096, KEEP = 64;
  static uint8_t buf[4096 + 64];
  size_t overlap = 0;
  for (uint32_t off = 0; off < part->size; off += CH) {
    size_t want = part->size - off;
    if (want > CH) want = CH;
    if (esp_partition_read(part, off, buf + overlap, want) != ESP_OK)
      return false;
    size_t total = overlap + want;
    size_t limit = (off + want >= part->size) ? total : (total > KEEP ? total - KEEP : 0);
    for (size_t i = 0; i + mlen <= limit; i++) {
      if (memcmp(buf + i, prefix.c_str(), mlen) == 0) {
        char v[20];
        size_t n = 0;
        for (size_t k = i + mlen; k < total && n < 19; k++) {
          char c = (char)buf[k];
          if ((c >= '0' && c <= '9') || c == '.') v[n++] = c; else break;
        }
        v[n] = 0;
        if (n > 0 && strchr(v, '.')) { revOut = v; return true; }
      }
    }
    overlap = total > KEEP ? KEEP : total;
    memmove(buf, buf + total - overlap, overlap);
  }
  return false;
}

static bool scanFileFor(File &f, const String &prefix, String &revOut)
{
  const size_t mlen = prefix.length();
  const size_t CH = 4096, KEEP = 64;
  static uint8_t buf[4096 + 64];
  size_t overlap = 0;
  uint32_t fsize = f.size();
  f.seek(0);
  while (f.position() < fsize) {
    size_t want = fsize - f.position();
    if (want > CH) want = CH;
    size_t got = f.read(buf + overlap, want);
    if (got == 0) return false;
    size_t total = overlap + got;
    size_t limit = (f.position() >= fsize) ? total : (total > KEEP ? total - KEEP : 0);
    for (size_t i = 0; i + mlen <= limit; i++) {
      if (memcmp(buf + i, prefix.c_str(), mlen) == 0) {
        char v[20];
        size_t n = 0;
        for (size_t k = i + mlen; k < total && n < 19; k++) {
          char c = (char)buf[k];
          if ((c >= '0' && c <= '9') || c == '.') v[n++] = c; else break;
        }
        v[n] = 0;
        if (n > 0 && strchr(v, '.')) { revOut = v; return true; }
      }
    }
    overlap = total > KEEP ? KEEP : total;
    memmove(buf, buf + total - overlap, overlap);
  }
  return false;
}

// A standalone app image is self-delimiting: walk the segment table
// and confirm the computed length matches the image size. A factory
// image fails (its first image is the ~40 KB bootloader). Same walk
// as the bases' fileImageOk, but reading back from a flash partition —
// used to verify a direct-to-slot download after Update.end().
static bool partitionImageOk(const esp_partition_t *part, uint32_t imgSize)
{
  if (!part || imgSize < 64 || imgSize > part->size) return false;
  uint8_t hdr[24];
  if (esp_partition_read(part, 0, hdr, sizeof(hdr)) != ESP_OK) return false;
  if (hdr[0] != 0xE9) return false;
  int segs = hdr[1];
  if (segs < 1 || segs > 32) return false;
  uint32_t len = 24, off = 24;
  for (int i = 0; i < segs; i++) {
    uint8_t sh[8];
    if (esp_partition_read(part, off, sh, sizeof(sh)) != ESP_OK) return false;
    uint32_t slen = sh[4] | (sh[5] << 8) | (sh[6] << 16) | ((uint32_t)sh[7] << 24);
    len += 8 + slen;
    if (len > imgSize) return false;
    off += 8 + slen;
  }
  len += 1;
  len = (len + 15) & ~15u;
  if (hdr[23]) len += 32;
  return imgSize >= len && imgSize - len <= 64;
}

// Incremental version of the same segment walk, fed chunk by chunk —
// used by the /flash upload so the image structure is fully validated
// BEFORE Update.end() commits the slot.
struct ImgWalk {
  uint8_t hdr[24];
  size_t hdrHave = 0;
  int segsLeft = -1;  // -1 while the 24-byte header is incomplete
  uint8_t sh[8];
  size_t shHave = 0;
  uint32_t segLeft = 0;
  uint32_t computed = 0;
  bool hashAppended = false;
  bool bad = false;

  void feed(const uint8_t *p, size_t n)
  {
    while (n > 0 && !bad) {
      if (segsLeft < 0) {
        size_t take = sizeof(hdr) - hdrHave;
        if (take > n) take = n;
        memcpy(hdr + hdrHave, p, take);
        hdrHave += take; p += take; n -= take;
        if (hdrHave == sizeof(hdr)) {
          if (hdr[0] != 0xE9 || hdr[1] < 1 || hdr[1] > 32) { bad = true; return; }
          segsLeft = hdr[1];
          hashAppended = hdr[23] != 0;
          computed = sizeof(hdr);
        }
      } else if (segLeft > 0) {
        size_t take = segLeft;
        if (take > n) take = n;
        segLeft -= (uint32_t)take; p += take; n -= take;
      } else if (segsLeft > 0) {
        size_t take = sizeof(sh) - shHave;
        if (take > n) take = n;
        memcpy(sh + shHave, p, take);
        shHave += take; p += take; n -= take;
        if (shHave == sizeof(sh)) {
          segLeft = sh[4] | (sh[5] << 8) | (sh[6] << 16) | ((uint32_t)sh[7] << 24);
          computed += 8 + segLeft;
          if (computed > 1310720) { bad = true; return; }
          segsLeft--;
          shHave = 0;
        }
      } else {
        return;  // trailing bytes: length-checked in valid()
      }
    }
  }

  bool valid(uint32_t received) const
  {
    if (bad || segsLeft != 0 || segLeft != 0 || shHave != 0) return false;
    uint32_t len = computed + 1;
    len = (len + 15) & ~15u;
    if (hashAppended) len += 32;
    return received >= len && received - len <= 64;
  }
};

// Update.end() points the boot config at the freshly written slot.
// Installs here are two-step by design (write, then Switch), so put
// the boot config back on the running firmware right away; /switch
// flips it again when the user asks.
static void restoreBootToRunning()
{
  const esp_partition_t *run = esp_ota_get_running_partition();
  if (run) esp_ota_set_boot_partition(run);
}

// ---- MeshToys catalog state ---------------------------------------------------
static const char kManifestUrl[] =
    "https://raw.githubusercontent.com/chadodes/MeshToys/main/toys.json";
static const char kProfileName[] = "tlora-dual-1280";
#define MAX_TOYS 12
#define MANIFEST_FILE "/toys.json"

struct ToyEntry {
  String id, name, desc, version, url, sha, marker;
  uint32_t size = 0;
  bool base = false;
};

static ToyEntry gToys[MAX_TOYS];
static int gToyCount = -1;  // -1 = not parsed yet
static String gManifestError;
static String gManifestUpdated;
static String gSlotRev[MAX_TOYS];
static String gStoreToyId, gStoreToyRev;
static uint32_t gToyScanMs = 0;

static int verCmp(const String &a, const String &b)
{
  int pa[4] = {0, 0, 0, 0}, pb[4] = {0, 0, 0, 0};
  int n = 0;
  for (size_t i = 0; i <= a.length() && n < 4; i++) {
    if (i == a.length() || a[i] == '.') n++;
    else if (a[i] >= '0' && a[i] <= '9') pa[n] = pa[n] * 10 + (a[i] - '0');
  }
  n = 0;
  for (size_t i = 0; i <= b.length() && n < 4; i++) {
    if (i == b.length() || b[i] == '.') n++;
    else if (b[i] >= '0' && b[i] <= '9') pb[n] = pb[n] * 10 + (b[i] - '0');
  }
  for (int i = 0; i < 4; i++)
    if (pa[i] != pb[i]) return pa[i] > pb[i] ? 1 : -1;
  return 0;
}

static String jsonStr(const String &obj, const char *key)
{
  String pat = String("\"") + key + "\"";
  int p = obj.indexOf(pat);
  if (p < 0) return "";
  int c = obj.indexOf(':', p + pat.length());
  if (c < 0) return "";
  int q1 = obj.indexOf('"', c);
  if (q1 < 0) return "";
  int q2 = obj.indexOf('"', q1 + 1);
  if (q2 < 0) return "";
  return obj.substring(q1 + 1, q2);
}

static long jsonInt(const String &obj, const char *key)
{
  String pat = String("\"") + key + "\"";
  int p = obj.indexOf(pat);
  if (p < 0) return 0;
  int c = obj.indexOf(':', p + pat.length());
  if (c < 0) return 0;
  size_t i = c + 1;
  while (i < obj.length() && obj[i] == ' ') i++;
  long v = 0;
  while (i < obj.length() && obj[i] >= '0' && obj[i] <= '9') {
    v = v * 10 + (obj[i] - '0');
    i++;
  }
  return v;
}

static bool parseManifest()
{
  gToyCount = 0;
  gManifestError = "";
  File f = SPIFFS.open(MANIFEST_FILE, "r");
  if (!f) {
    gManifestError = "no catalog cached yet - Refresh needs internet";
    return false;
  }
  String s = f.readString();
  f.close();
  if (s.indexOf("\"schema\":1") < 0 && s.indexOf("\"schema\": 1") < 0) {
    gManifestError = "unsupported catalog schema";
    return false;
  }
  if (s.indexOf(kProfileName) < 0) {
    gManifestError = "catalog targets a different partition profile";
    return false;
  }
  gManifestUpdated = jsonStr(s, "updated");
  int pos = s.indexOf("\"toys\"");
  if (pos < 0) {
    gManifestError = "catalog has no toys list";
    return false;
  }
  int i = pos;
  while (gToyCount < MAX_TOYS) {
    int open = s.indexOf('{', i);
    if (open < 0) break;
    int depth = 0, close = -1;
    for (int k = open; k < (int)s.length(); k++) {
      if (s[k] == '{') depth++;
      else if (s[k] == '}' && --depth == 0) { close = k; break; }
    }
    if (close < 0) break;
    String obj = s.substring(open, close + 1);
    ToyEntry &t = gToys[gToyCount];
    t.id = jsonStr(obj, "id");
    t.name = jsonStr(obj, "name");
    t.desc = jsonStr(obj, "description");
    t.version = jsonStr(obj, "version");
    t.url = jsonStr(obj, "url");
    t.sha = jsonStr(obj, "sha256");
    t.marker = jsonStr(obj, "marker");
    t.size = (uint32_t)jsonInt(obj, "size");
    t.base = obj.indexOf("\"base\":true") >= 0 || obj.indexOf("\"base\": true") >= 0;
    if (t.id.length() && t.url.length() && t.marker.length()) gToyCount++;
    i = close + 1;
  }
  if (!gToyCount) gManifestError = "catalog parsed but lists no usable toys";
  return gToyCount > 0;
}

// Scan the idle slot for each catalog toy's marker.
static void toysScan(bool force)
{
  if (!force && gToyScanMs && (int32_t)(millis() - gToyScanMs) < 30000) return;
  gToyScanMs = millis();
  const esp_partition_t *other = otherAppPartition();
  for (int i = 0; i < gToyCount; i++) {
    gSlotRev[i] = "";
    if (other && gToys[i].marker.length())
      scanPartitionFor(other, gToys[i].marker + " rev:", gSlotRev[i]);
  }
  // No on-board store in this toy: installs write the idle slot
  // directly, so nothing is ever staged in SPIFFS. (gStoreToyId /
  // gStoreToyRev stay empty; the /toys JSON keeps the fields for
  // page compatibility.)
  gStoreToyId = "";
  gStoreToyRev = "";
}

// ---- switch state -------------------------------------------------------------
// Any switchable MeshToys image counts. The catalog scan above
// identifies whatever sits in the idle slot by its catalog marker
// (the founding stations included); this built-in prefix table is
// the fallback for fellow toys when no catalog is cached yet, and
// the generic valid-image check in handleSwitch is the last resort.
static const char *const kSwitchPrefixes[] = {
    "meshtoy:meshcore-companion rev:",
    "meshtoy:meshtastic-scanner rev:",
};

static bool pSlotPartner = false, pStored = false;
static String pSlotRev, pStoredRev;
static uint32_t pStoredSize = 0;
static uint32_t pScanMs = 0;

static void partnerScan(bool force)
{
  if (!force && pScanMs && millis() - pScanMs < 30000) return;
  pScanMs = millis();
  pSlotPartner = false;
  pStored = false;
  pStoredSize = 0;
  pSlotRev = "";
  pStoredRev = "";
  const esp_partition_t *other = otherAppPartition();
  if (gToyCount < 0) parseManifest();
  if (gToyCount > 0) {
    toysScan(true);
    for (int i = 0; i < gToyCount; i++)
      if (gSlotRev[i].length()) { pSlotPartner = true; pSlotRev = gSlotRev[i]; break; }
  }
  if (other && otherSlotValid() && !pSlotPartner) {
    for (size_t p = 0; p < sizeof(kSwitchPrefixes) / sizeof(kSwitchPrefixes[0]); p++)
      if (scanPartitionFor(other, kSwitchPrefixes[p], pSlotRev)) { pSlotPartner = true; break; }
  }
  // pStored/pStoredRev/pStoredSize stay empty in this toy (no store);
  // the fields remain in /json for page compatibility.
}

// ---- verified download state machine (direct-to-slot) -------------------------
// Ported from the MeshCore companion toy v0.1.3: the stream goes
// straight into the idle app slot via Update (no SPIFFS staging —
// the shared store tops out below catalog image sizes). Verification
// order: size + incremental SHA-256 BEFORE Update.end() is called,
// then the written slot is read back for the structure walk and the
// identity marker. Update.end() flips the boot config, so it is
// restored to the running firmware immediately; /switch performs
// the real flip.
enum DlState : uint8_t { DL_IDLE, DL_START, DL_STREAM, DL_DONE, DL_ERROR };
static DlState gDlState = DL_IDLE;
static bool gUpActive = false;  // a /flash upload owns Update right now
static String gDlId, gDlError;
static uint32_t gDlReceived = 0, gDlTotal = 0, gDlLastMs = 0;
static ToyEntry *gDlToy = nullptr;
static WiFiClientSecure gDlSec;
static HTTPClient gDlHttp;
static WiFiClient *gDlStream = nullptr;
static mbedtls_sha256_context gDlSha;

static void dlFail(const String &why)
{
  if (gDlState == DL_STREAM) {
    mbedtls_sha256_free(&gDlSha);
    if (Update.isRunning()) Update.abort();
  }
  gDlError = why;
  gDlState = DL_ERROR;
  gDlHttp.end();
  gDlStream = nullptr;
}

static void dlFinish()
{
  gDlHttp.end();
  gDlStream = nullptr;
  unsigned char digest[32];
  mbedtls_sha256_finish(&gDlSha, digest);
  mbedtls_sha256_free(&gDlSha);
  char hex[65];
  for (int i = 0; i < 32; i++) sprintf(hex + i * 2, "%02x", digest[i]);
  hex[64] = 0;
  String why;
  if (gDlReceived != gDlToy->size) why = "size mismatch";
  else if (gDlToy->sha != hex) why = "SHA-256 mismatch";
  if (why.length()) {  // never commit a slot write that failed checks
    if (Update.isRunning()) Update.abort();
    gDlState = DL_ERROR;
    gDlError = why;
    return;
  }
  if (!Update.end(true)) {
    restoreBootToRunning();
    gDlState = DL_ERROR;
    gDlError = "slot commit failed";
    return;
  }
  restoreBootToRunning();  // Update.end() armed the new slot; Switch decides
  const esp_partition_t *other = otherAppPartition();
  String rev;
  if (!partitionImageOk(other, gDlToy->size)) why = "image structure check failed";
  else if (!scanPartitionFor(other, gDlToy->marker + " rev:", rev) ||
           rev != gDlToy->version)
    why = "identity marker mismatch";
  if (why.length()) {
    gDlState = DL_ERROR;
    gDlError = why;
    return;
  }
  partnerScan(true);
  gToyScanMs = 0;
  toysScan(true);
  gDlState = DL_DONE;
}

static void dlService()
{
  if (gDlState == DL_START) {
    if (!gDlToy) {
      gDlState = DL_ERROR;
      gDlError = "internal error";
      return;
    }
    gDlSec.setInsecure();
    if (!gDlHttp.begin(gDlSec, gDlToy->url)) {
      gDlState = DL_ERROR;
      gDlError = "bad download URL";
      return;
    }
    gDlHttp.setFollowRedirects(HTTPC_STRICT_FOLLOW_REDIRECTS);
    gDlHttp.addHeader("User-Agent", "MeshToys-Base/1.0");
    int code = gDlHttp.GET();
    if (code != 200) {
      gDlHttp.end();
      gDlState = DL_ERROR;
      gDlError = "HTTP " + String(code);
      return;
    }
    int len = gDlHttp.getSize();
    if (len > 0 && (uint32_t)len != gDlToy->size) {
      gDlHttp.end();
      gDlState = DL_ERROR;
      gDlError = "size mismatch";
      return;
    }
    gDlTotal = gDlToy->size;
    gDlStream = gDlHttp.getStreamPtr();
    const esp_partition_t *other = otherAppPartition();
    const esp_partition_t *upd = esp_ota_get_next_update_partition(nullptr);
    if (!other || !upd || upd != other || gDlToy->size > other->size) {
      gDlHttp.end();
      gDlState = DL_ERROR;
      gDlError = "no idle slot for the install";
      return;
    }
    if (!Update.begin(gDlToy->size, U_FLASH)) {
      gDlHttp.end();
      gDlState = DL_ERROR;
      gDlError = "cannot start the slot write";
      return;
    }
    mbedtls_sha256_init(&gDlSha);
    mbedtls_sha256_starts(&gDlSha, 0);
    gDlReceived = 0;
    gDlLastMs = millis();
    gDlState = DL_STREAM;
    return;
  }
  if (gDlState == DL_STREAM) {
    static uint8_t buf[2048];
    int avail = gDlStream ? gDlStream->available() : 0;
    if (avail > 0) {
      int want = avail > (int)sizeof(buf) ? (int)sizeof(buf) : avail;
      int n = gDlStream->read(buf, want);
      if (n > 0) {
        if (Update.write(buf, (size_t)n) != (size_t)n) {
          dlFail("slot write failed");
          return;
        }
        mbedtls_sha256_update(&gDlSha, buf, n);
        gDlReceived += n;
        gDlLastMs = millis();
      }
    }
    if (gDlReceived >= gDlToy->size) {
      dlFinish();
      return;
    }
    if ((int32_t)(millis() - gDlLastMs) > 20000) {
      dlFail("download stalled");
      return;
    }
    if (!gDlHttp.connected() && (!gDlStream || gDlStream->available() <= 0))
      dlFail("connection lost");
  }
}

// ---- Web auth (station pattern) ----------------------------------------------
static bool settingsAuthed()
{
  if (sessionToken[0] == 0)
    return false;
  String want = String("mpauth=") + sessionToken;
  return webServer.header("Cookie").indexOf(want) >= 0;
}

static void handleUnlock()
{
  if ((int32_t)(millis() - pinLockoutUntil) < 0) {
    webServer.send(200, "application/json",
                   "{\"ok\":false,\"error\":\"Too many tries - wait a minute.\"}");
    return;
  }
  if (webServer.arg("pin") == settingsPin) {
    pinFails = 0;
    if (sessionToken[0] == 0)
      snprintf(sessionToken, sizeof(sessionToken), "%08x%08x",
               (unsigned)esp_random(), (unsigned)esp_random());
    webServer.sendHeader("Set-Cookie",
                         String("mpauth=") + sessionToken + "; Path=/; HttpOnly");
    webServer.send(200, "application/json", "{\"ok\":true}");
  } else {
    if (++pinFails >= 5) {
      pinFails = 0;
      pinLockoutUntil = millis() + 60000;
    }
    webServer.send(200, "application/json", "{\"ok\":false,\"error\":\"Wrong code.\"}");
  }
}

static void handleLock()
{
  sessionToken[0] = 0;
  webServer.sendHeader("Set-Cookie", "mpauth=; Path=/; Max-Age=0");
  webServer.send(200, "application/json", "{\"ok\":true}");
}

static bool allDigits(const String &s)
{
  for (size_t i = 0; i < s.length(); i++)
    if (!isDigit(s[i]))
      return false;
  return s.length() > 0;
}

// ---- Scanner settings handlers -------------------------------------------------
// POST /settings (session required): dwell/hold/maxhold, per-radio RX
// boost, optional new PIN. Everything applies LIVE — no reboot: the
// scan timers read the globals every cycle, and the RX gain is pushed
// to both radios immediately.
static void handleSettings()
{
  if (!settingsAuthed()) {
    webServer.send(403, "application/json", "{\"ok\":false,\"error\":\"Locked.\"}");
    return;
  }
  long dwell = webServer.arg("dwell").toInt();
  long hold = webServer.arg("hold").toInt();
  long maxhold = webServer.arg("maxhold").toInt();
  int b1 = webServer.arg("b1").toInt();
  int b2 = webServer.arg("b2").toInt();
  String newpin = webServer.arg("newpin");
  const char *err = nullptr;
  if (dwell < 3 || dwell > 30)
    err = "Dwell must be 3-30 s.";
  else if (hold < 30 || hold > 1800)
    err = "Hold must be 30-1800 s.";
  else if (maxhold < 60 || maxhold > 3600 || maxhold < hold)
    err = "Max hold must be 60-3600 s and at least the hold time.";
  else if (newpin.length() > 0 && (newpin.length() != 4 || !allDigits(newpin)))
    err = "New code must be exactly 4 digits.";
  if (err) {
    webServer.send(200, "application/json",
                   String("{\"ok\":false,\"error\":\"") + err + "\"}");
    return;
  }
  dwellSec = (uint16_t)dwell;
  holdSec = (uint16_t)hold;
  maxHoldSec = (uint16_t)maxhold;
  setRxBoost1 = (b1 != 0);
  setRxBoost2 = (b2 != 0);
  prefs.begin("scanner", false);
  prefs.putUShort("dwell", dwellSec);
  prefs.putUShort("hold", holdSec);
  prefs.putUShort("maxhold", maxHoldSec);
  prefs.putBool("rxbst1", setRxBoost1);
  prefs.putBool("rxbst2", setRxBoost2);
  if (newpin.length() > 0) {
    prefs.putString("setpin", newpin);
    settingsPin = newpin;
  }
  prefs.end();
  kSide1.rxBoost = setRxBoost1;
  kSide2.rxBoost = setRxBoost2;
  radio1.setRxBoostedGainMode(setRxBoost1);
  radio2.setRxBoostedGainMode(setRxBoost2);
  webServer.send(200, "application/json", "{\"ok\":true}");
}

// POST /scan (session required): replace one radio's enabled-preset
// mask (form fields r=1|2, mask=0..65535). Applies immediately; if
// the currently tuned preset fell out of the list, the radio moves
// to the first enabled one.
static void handleScanSet()
{
  if (!settingsAuthed()) {
    webServer.send(403, "application/json", "{\"ok\":false,\"error\":\"Locked.\"}");
    return;
  }
  int r = webServer.arg("r").toInt();
  long mask = webServer.arg("mask").toInt();
  if ((r != 1 && r != 2) || mask < 0 || mask > 65535) {
    webServer.send(400, "application/json",
                   "{\"ok\":false,\"error\":\"Bad radio or mask.\"}");
    return;
  }
  ScanState &sc = scanOf(r);
  sc.mask = (uint16_t)mask;
  if (r == 1) setMask1 = sc.mask; else setMask2 = sc.mask;
  prefs.begin("scanner", false);
  prefs.putUShort(r == 1 ? "en1" : "en2", sc.mask);
  prefs.end();
  if (sc.mask == 0) {
    sc.holding = false;
    sc.dwellEndMs = millis() + (uint32_t)dwellSec * 1000UL;
  } else if (!(sc.mask & (1u << sc.cur))) {
    retune(r, firstEnabled(sc.mask, sc.cur));
  }
  webServer.send(200, "application/json", "{\"ok\":true}");
}

// ---- /json ----------------------------------------------------------------------
static String uptimeStr()
{
  uint32_t s = millis() / 1000;
  char buf[24];
  snprintf(buf, sizeof(buf), "%ud %02u:%02u:%02u",
           (unsigned)(s / 86400), (unsigned)((s / 3600) % 24),
           (unsigned)((s / 60) % 60), (unsigned)(s % 60));
  return String(buf);
}

static String hex32(uint32_t v)
{
  char buf[11];
  snprintf(buf, sizeof(buf), "0x%08x", (unsigned)v);
  return String(buf);
}

static void radioJson(String &j, const char *key, int sideNum)
{
  SideConfig &cfg = cfgOf(sideNum);
  ScanState &sc = scanOf(sideNum);
  Counters &c = (sideNum == 1) ? c1 : c2;
  LastPkt &lp = (sideNum == 1) ? lastPkt1 : lastPkt2;
  float noise = (sideNum == 1) ? noiseFloor1 : noiseFloor2;
  uint32_t now = millis();
  j += ",\"";
  j += key;
  j += "\":{\"preset\":\"";
  j += cfg.preset;
  j += "\",\"presetId\":";
  j += cfg.presetId;
  j += ",\"freqMHz\":";
  j += String(cfg.freqMHz, 3);
  j += ",\"state\":\"";
  j += (sc.mask == 0) ? "idle" : (sc.holding ? "hold" : "scanning");
  j += "\",\"remainSec\":";
  uint32_t endMs = sc.holding ? sc.holdEndMs : sc.dwellEndMs;
  j += (int32_t)(endMs - now) > 0 ? (endMs - now) / 1000 : 0;
  j += ",\"mask\":";
  j += sc.mask;
  j += ",\"rx\":";
  j += c.rx;
  j += ",\"valid\":";
  j += c.valid;
  j += ",\"hashMiss\":";
  j += c.hashMiss;
  j += ",\"crcFail\":";
  j += c.crcFail;
  j += ",\"noiseFloorDbm\":";
  j += (noise == 0.0f) ? "null" : String(noise, 1);
  j += ",\"lastPacket\":";
  if (!lp.valid) {
    j += "null";
  } else {
    j += "{\"from\":\"";
    j += hex32(lp.from);
    j += "\",\"id\":\"";
    j += hex32(lp.id);
    j += "\",\"hop\":\"";
    j += lp.hop;
    j += "/";
    j += lp.hopStart;
    j += "\",\"len\":";
    j += (unsigned)lp.len;
    j += ",\"rssi\":";
    j += String(lp.rssi, 1);
    j += ",\"snr\":";
    j += String(lp.snr, 2);
    j += ",\"ageSec\":";
    j += (now - lp.atMs) / 1000;
    j += "}";
  }
  j += ",\"stats\":[";
  for (uint8_t i = 0; i < NUM_PRESETS; i++) {
    const PresetStat &ps = pstats[sideNum - 1][i];
    if (i) j += ",";
    j += "{\"id\":";
    j += i;
    j += ",\"count\":";
    j += ps.count;
    j += ",\"lastSec\":";
    if (ps.count == 0) j += "null";
    else j += (now - ps.lastMs) / 1000;
    j += ",\"rssi\":";
    j += ps.count ? String(ps.rssi, 1) : String("null");
    j += ",\"snr\":";
    j += ps.count ? String(ps.snr, 2) : String("null");
    j += "}";
  }
  j += "]}";
}

static void handleJson()
{
  String j = "{";
  j += "\"toy\":\"" + String(kToyId) + "\"";
  j += ",\"rev\":\"" FW_REV "\"";
  j += ",\"escrow\":";
  j += escrowPresent() ? "true" : "false";
  j += ",\"uptimeSec\":";
  j += millis() / 1000;
  j += ",\"uptime\":\"";
  j += uptimeStr();
  j += "\"";
  j += ",\"freeHeap\":";
  j += ESP.getFreeHeap();
  j += ",\"heapTotal\":";
  j += ESP.getHeapSize();
  j += ",\"ota\":{\"slot\":\"";
  {
    const esp_partition_t *run = esp_ota_get_running_partition();
    j += run ? run->label : "?";
  }
  j += "\",\"otherValid\":";
  j += otherSlotValid() ? "true" : "false";
  j += "}";
  partnerScan(false);
  j += ",\"partner\":{\"slotPartner\":";
  j += pSlotPartner ? "true" : "false";
  j += ",\"slotRev\":\"" + pSlotRev + "\",\"slotValid\":";
  j += otherSlotValid() ? "true" : "false";
  j += ",\"stored\":";
  j += pStored ? "true" : "false";
  j += ",\"storedRev\":\"" + pStoredRev + "\",\"storedSize\":";
  j += (int)pStoredSize;
  j += "}";
  j += ",\"wifi\":{\"ssid\":\"";
  j += jsonEscape(wifiSsid);
  j += "\",\"ip\":\"";
  j += WiFi.status() == WL_CONNECTED ? WiFi.localIP().toString() : String("");
  j += "\",\"rssi\":";
  j += WiFi.status() == WL_CONNECTED ? WiFi.RSSI() : 0;
  j += "}";
  j += ",\"settings\":{\"locked\":";
  j += settingsAuthed() ? "false" : "true";
  j += ",\"dwellSec\":";
  j += dwellSec;
  j += ",\"holdSec\":";
  j += holdSec;
  j += ",\"maxHoldSec\":";
  j += maxHoldSec;
  j += ",\"rxBoost1\":";
  j += setRxBoost1 ? "true" : "false";
  j += ",\"rxBoost2\":";
  j += setRxBoost2 ? "true" : "false";
  j += ",\"presets\":[";
  for (uint8_t i = 0; i < NUM_PRESETS; i++) {
    if (i) j += ",";
    j += "{\"id\":";
    j += i;
    j += ",\"name\":\"";
    j += kPresets[i].name;
    j += "\",\"freqMHz\":";
    j += String(presetFreqMHz(i), 3);
    j += ",\"bwKhz\":";
    j += String(kPresets[i].bwKhz, 1);
    j += ",\"sf\":";
    j += kPresets[i].sf;
    j += ",\"cr\":";
    j += kPresets[i].cr;
    j += ",\"hash\":";
    j += channelHash(kPresets[i].name);
    j += "}";
  }
  j += "]}";
  radioJson(j, "radio1", 1);
  radioJson(j, "radio2", 2);
  j += "}";
  webServer.send(200, "application/json", j);
}

static void handleLog()
{
  String out;
  out.reserve(6144);
  uint32_t count = logSeq < LOG_LINES ? logSeq : LOG_LINES;
  for (uint32_t i = 0; i < count; i++) {
    uint8_t idx = (uint8_t)((logHead + LOG_LINES - count + i) % LOG_LINES);
    out += logRing[idx];
    out += '\n';
  }
  webServer.send(200, "text/plain; charset=utf-8", out);
}

static void handleNoise()
{
  int want = webServer.hasArg("n") ? webServer.arg("n").toInt() : 60;
  if (want < 1) want = 1;
  if (want > NF_HIST_N) want = NF_HIST_N;
  if (want > nfHistCount) want = nfHistCount;
  String j = "{\"stepSec\":60,\"r1\":[";
  for (int side = 0; side < 2; side++) {
    if (side == 1)
      j += "],\"r2\":[";
    const int8_t *hist = side == 0 ? nfHist1 : nfHist2;
    for (int i = 0; i < want; i++) {
      int idx = (nfHistHead - want + i + NF_HIST_N * 2) % NF_HIST_N;
      int8_t v = hist[idx];
      if (i) j += ",";
      j += (v == (int8_t)-128) ? "null" : String((int)v);
    }
  }
  j += "]}";
  webServer.send(200, "application/json", j);
}

// ---- marketplace handlers -------------------------------------------------------
static void handleToys()
{
  if (!settingsAuthed()) {
    webServer.send(403, "application/json", "{\"error\":\"locked\"}");
    return;
  }
  if (gToyCount < 0) parseManifest();
  toysScan(false);
  String j = "{\"ok\":true";
  if (gManifestError.length())
    j += ",\"error\":\"" + jsonEscape(gManifestError) + "\"";
  j += ",\"updated\":\"" + jsonEscape(gManifestUpdated) + "\"";
  j += ",\"fetched\":";
  j += SPIFFS.exists(MANIFEST_FILE) ? "true" : "false";
  j += ",\"download\":{\"state\":\"";
  switch (gDlState) {
    case DL_START: j += "start"; break;
    case DL_STREAM: j += "stream"; break;
    case DL_DONE: j += "done"; break;
    case DL_ERROR: j += "error"; break;
    default: j += "idle";
  }
  j += "\",\"id\":\"" + jsonEscape(gDlId) + "\",\"received\":" + String(gDlReceived) +
       ",\"total\":" + String(gDlTotal) + ",\"error\":\"" + jsonEscape(gDlError) + "\"}";
  j += ",\"store\":{\"toy\":\"" + jsonEscape(gStoreToyId) + "\",\"rev\":\"" +
       jsonEscape(gStoreToyRev) + "\"}";
  j += ",\"toys\":[";
  for (int i = 0; i < gToyCount; i++) {
    ToyEntry &t = gToys[i];
    if (i) j += ",";
    j += "{\"id\":\"" + jsonEscape(t.id) + "\",\"name\":\"" + jsonEscape(t.name) +
         "\",\"desc\":\"" + jsonEscape(t.desc) + "\",\"version\":\"" + t.version +
         "\",\"size\":" + String(t.size) + ",\"base\":" + (t.base ? "true" : "false");
    String st = "none";
    if (t.id == kToyId) st = "running";
    else if (gSlotRev[i].length()) st = "installed";
    j += ",\"status\":\"" + st + "\",\"installedRev\":\"" + gSlotRev[i] + "\"";
    j += ",\"staged\":";
    j += (gStoreToyId == t.id) ? "true" : "false";
    j += ",\"update\":";
    bool upd = false;
    if (t.id == kToyId) upd = verCmp(t.version, FW_REV) > 0;
    else if (gSlotRev[i].length()) upd = verCmp(t.version, gSlotRev[i]) > 0;
    j += upd ? "true" : "false";
    j += "}";
  }
  j += "]}";
  webServer.send(200, "application/json", j);
}

static void handleToysRefresh()
{
  if (!settingsAuthed()) {
    webServer.send(403, "application/json", "{\"error\":\"locked\"}");
    return;
  }
  if (gDlState == DL_START || gDlState == DL_STREAM) {
    webServer.send(409, "application/json", "{\"error\":\"a download is running\"}");
    return;
  }
  WiFiClientSecure sec;
  sec.setInsecure();
  HTTPClient http;
  if (!http.begin(sec, kManifestUrl)) {
    webServer.send(500, "application/json", "{\"error\":\"bad catalog URL\"}");
    return;
  }
  http.addHeader("User-Agent", "MeshToys-Base/1.0");
  int code = http.GET();
  if (code != 200) {
    http.end();
    webServer.send(502, "application/json",
                   "{\"error\":\"catalog fetch failed, HTTP " + String(code) + "\"}");
    return;
  }
  String body = http.getString();
  http.end();
  File f = SPIFFS.open("/toys.tmp", "w");
  if (!f) {
    webServer.send(500, "application/json", "{\"error\":\"cannot cache the catalog\"}");
    return;
  }
  f.print(body);
  f.close();
  SPIFFS.remove(MANIFEST_FILE);
  SPIFFS.rename("/toys.tmp", MANIFEST_FILE);
  gToyCount = -1;
  gToyScanMs = 0;
  if (parseManifest()) {
    webServer.send(200, "application/json", "{\"ok\":true}");
  } else {
    webServer.send(200, "application/json",
                   "{\"error\":\"" + jsonEscape(gManifestError) + "\"}");
  }
}

static void handleToyDownload()
{
  if (!settingsAuthed()) {
    webServer.send(403, "application/json", "{\"error\":\"locked\"}");
    return;
  }
  if (gToyCount < 0) parseManifest();
  if (gUpActive) {
    webServer.send(409, "application/json", "{\"error\":\"a flash upload is running\"}");
    return;
  }
  if (gDlState == DL_START || gDlState == DL_STREAM) {
    webServer.send(409, "application/json", "{\"error\":\"a download is already running\"}");
    return;
  }
  String id = webServer.arg("id");
  for (int i = 0; i < gToyCount; i++) {
    if (gToys[i].id == id) {
      gDlToy = &gToys[i];
      gDlId = id;
      gDlError = "";
      gDlReceived = 0;
      gDlTotal = gToys[i].size;
      gDlState = DL_START;
      webServer.send(200, "application/json", "{\"ok\":true}");
      return;
    }
  }
  webServer.send(404, "application/json", "{\"error\":\"unknown toy\"}");
}

// ---- /switch (session required) ---------------------------------------------------
static void handleSwitch()
{
  if (!settingsAuthed()) {
    webServer.send(403, "application/json", "{\"error\":\"locked\"}");
    return;
  }
  if (gUpActive || gDlState == DL_START || gDlState == DL_STREAM) {
    webServer.send(409, "application/json",
                   "{\"error\":\"a firmware write is in progress\"}");
    return;
  }
  partnerScan(true);
  const esp_partition_t *other = otherAppPartition();
  if (other && pSlotPartner) {
    if (esp_ota_set_boot_partition(other) == ESP_OK) {
      webServer.send(200, "application/json", "{\"ok\":true}");
      rebootDueMs = millis() + 1200;
    } else {
      webServer.send(500, "application/json", "{\"error\":\"boot flip failed\"}");
    }
    return;
  }
  if (other && otherSlotValid()) {
    if (esp_ota_set_boot_partition(other) == ESP_OK) {
      webServer.send(200, "application/json", "{\"ok\":true}");
      rebootDueMs = millis() + 1200;
    } else {
      webServer.send(500, "application/json", "{\"error\":\"boot flip failed\"}");
    }
    return;
  }
  webServer.send(400, "application/json",
                 "{\"error\":\"no toy firmware in the other slot or the on-board store\"}");
}

// ---- credential escrow endpoint (SPEC 6.7, session required) -----------------------
static void handleEscrow()
{
  if (!settingsAuthed()) {
    webServer.send(403, "application/json", "{\"error\":\"locked\"}");
    return;
  }
  String ssid = webServer.arg("ssid");
  String pass = webServer.arg("pass");
  if (!ssid.length()) {
    webServer.send(400, "application/json", "{\"error\":\"ssid required\"}");
    return;
  }
  escrowWrite(ssid, pass);
  webServer.send(200, "application/json", "{\"ok\":true}");
}

// ---- /flash: manual OTA back door (SPEC 6.8, PIN-gated) ------------------------------
static bool gUpOk = false;
static String gUpError;
static uint32_t gUpReceived = 0;
static ImgWalk gUpWalk;

static void flashAbort(const String &why)
{
  if (Update.isRunning()) Update.abort();
  gUpActive = false;
  if (!gUpError.length()) gUpError = why;
}

static void handleFlashUploadData()
{
  HTTPUpload &up = webServer.upload();
  if (up.status == UPLOAD_FILE_START) {
    gUpOk = false;
    gUpError = "";
    gUpReceived = 0;
    gUpWalk = ImgWalk();
    gUpActive = false;
    if (!settingsAuthed()) {
      gUpError = "locked - unlock Settings on the main page first";
      return;
    }
    if (gDlState == DL_START || gDlState == DL_STREAM) {
      gUpError = "a marketplace download is running";
      return;
    }
    const esp_partition_t *other = otherAppPartition();
    const esp_partition_t *upd = esp_ota_get_next_update_partition(nullptr);
    if (!other || !upd || upd != other) {
      gUpError = "no idle slot available";
      return;
    }
    if (!Update.begin(UPDATE_SIZE_UNKNOWN, U_FLASH)) {
      gUpError = "cannot start the slot write";
      return;
    }
    gUpActive = true;
  } else if (up.status == UPLOAD_FILE_WRITE) {
    if (!gUpActive) return;
    const esp_partition_t *other = otherAppPartition();
    if (gUpReceived == 0 && up.currentSize > 0 && up.buf[0] != 0xE9) {
      flashAbort("not an ESP32 app image (bad magic byte)");
      return;
    }
    if (!other || gUpReceived + up.currentSize > other->size) {
      flashAbort("image is larger than the idle slot");
      return;
    }
    gUpWalk.feed(up.buf, up.currentSize);
    if (gUpWalk.bad) {
      flashAbort("image structure check failed");
      return;
    }
    if (Update.write(up.buf, up.currentSize) != up.currentSize) {
      flashAbort("slot write failed");
      return;
    }
    gUpReceived += up.currentSize;
  } else if (up.status == UPLOAD_FILE_END) {
    if (!gUpActive) return;
    gUpActive = false;
    if (!gUpWalk.valid(gUpReceived)) {
      flashAbort("image structure check failed");
      return;
    }
    if (!Update.end(true)) {
      restoreBootToRunning();
      gUpError = "slot commit failed";
      return;
    }
    restoreBootToRunning();  // booting it is /switch's job, not the upload's
    gUpOk = true;
  } else if (up.status == UPLOAD_FILE_ABORTED) {
    flashAbort("upload aborted");
  }
}

static String flashPageHead()
{
  return String(
      "<!DOCTYPE html><html><head><meta charset=\"utf-8\">"
      "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
      "<title>Manual flash - MeshToys</title><style>"
      "body{margin:0;font-family:system-ui,sans-serif;background:#0A1120;color:#E8EEF7}"
      ".w{max-width:640px;margin:0 auto;padding:18px 14px}"
      ".c{background:#101A30;border:1px solid #24457F;border-radius:14px;padding:14px 16px}"
      "p{color:#8FA3C8;line-height:1.55}"
      ".btn{background:#A9D92B;color:#0A1120;border:0;font-weight:800;padding:8px 16px;border-radius:8px;cursor:pointer}"
      "a{color:#2BB7C6}</style></head><body><div class=\"w\">");
}

static void handleFlashPage()
{
  if (!settingsAuthed()) {
    String h = flashPageHead();
    h += "<section class=\"c\"><h2 style=\"margin-top:0\">Locked</h2>"
         "<p>The manual flash page needs the settings code - unlock "
         "Settings on the <a href=\"/\">main page</a> first, then come "
         "back.</p></section></div></body></html>";
    webServer.send(403, "text/html", h);
    return;
  }
  const esp_partition_t *other = otherAppPartition();
  String slot = other ? String(other->label) : String("?");
  String kb = other ? String(other->size / 1024) : String("0");
  String h = flashPageHead();
  h += "<section class=\"c\"><h2 style=\"margin-top:0\">Manual flash (back door)</h2>"
       "<p>This writes the chosen file <b>directly into the idle app slot (" +
       slot + ", " + kb +
       " KB)</b>, bypassing the marketplace: no catalog, marker or profile "
       "checks - only a structurally valid ESP32 app image that fits the slot. "
       "The running firmware is not touched; afterwards boot the new image "
       "with Switch on the <a href=\"/\">main page</a>.</p>"
       "<form method=\"POST\" action=\"/flash-upload\" enctype=\"multipart/form-data\">"
       "<p><input type=\"file\" name=\"firmware\" accept=\".bin\"></p>"
       "<p><button class=\"btn\" type=\"submit\">Upload &amp; write idle slot</button></p>"
       "</form></section></div></body></html>";
  webServer.send(200, "text/html", h);
}

static void handleFlashUploadDone()
{
  if (!settingsAuthed()) {
    webServer.send(403, "application/json", "{\"error\":\"locked\"}");
    return;
  }
  const esp_partition_t *other = otherAppPartition();
  String slot = other ? String(other->label) : String("?");
  String h = flashPageHead();
  if (gUpOk) {
    h += "<section class=\"c\"><h2 style=\"margin-top:0\">Written to " + slot +
         "</h2><p>" + String(gUpReceived) +
         " bytes written to the idle slot and structure-checked. Boot it with "
         "Switch on the <a href=\"/\">main page</a>.</p></section>";
  } else {
    h += "<section class=\"c\"><h2 style=\"margin-top:0\">Flash failed</h2><p>" +
         jsonEscape(gUpError.length() ? gUpError : String("no file received")) +
         ". The running firmware is untouched.</p>"
         "<p><a href=\"/flash\">Try again</a></p></section>";
  }
  h += "</div></body></html>";
  webServer.send(200, "text/html", h);
}

// ---- Dashboard page --------------------------------------------------------------
static const char kPage[] PROGMEM = R"MPAGE(<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Meshtastic Scanner</title>
<style>
:root{--card:#0A1836;--card2:#0D2050;--line:#1E3A6E;--txt:#EDF2FF;--mut:#93A5CC;--lime:#A9D92B;--cyan:#2BB7C6;--term:#020B06;--phos:#46FF7A}
*{box-sizing:border-box}
body{margin:0;font-family:system-ui,'Segoe UI',Roboto,sans-serif;color:var(--txt);background:linear-gradient(155deg,#04081A 0%,#071227 52%,#0A1E46 100%);min-height:100vh}
body::before{content:"";position:fixed;inset:0;background-image:linear-gradient(rgba(90,130,220,.06) 1px,transparent 1px),linear-gradient(90deg,rgba(90,130,220,.06) 1px,transparent 1px);background-size:44px 44px;pointer-events:none}
body::after{content:"";position:fixed;inset:0;background:radial-gradient(900px 480px at 88% -8%,rgba(38,90,200,.35),transparent 60%);pointer-events:none}
.wrap{position:relative;max-width:1180px;margin:0 auto;padding:28px 18px 40px}
header.top{display:flex;flex-wrap:wrap;align-items:flex-end;gap:14px 26px;margin-bottom:18px}
.mark{width:46px;height:46px;border-radius:12px;background:linear-gradient(140deg,var(--lime),#6FA316);display:flex;align-items:center;justify-content:center;font-size:24px;font-weight:900;color:#0A1402;box-shadow:0 6px 22px rgba(169,217,43,.35)}
h1{font-size:1.65rem;margin:0;line-height:1.1;font-weight:800}
h1 .thin{color:var(--lime)}
.tag{color:var(--cyan);font-size:.72rem;letter-spacing:.32em;text-transform:uppercase;margin-top:5px;font-weight:600}
.pills{display:flex;flex-wrap:wrap;gap:8px;margin-left:auto;flex-basis:100%;justify-content:flex-end}
.pill{background:rgba(13,32,80,.65);border:1px solid var(--line);border-radius:99px;padding:7px 13px;font-size:.8rem;color:var(--mut);white-space:nowrap}
.pill b{color:var(--txt);font-weight:700}
.pill.on{border-color:rgba(169,217,43,.55);color:var(--lime);font-weight:700}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:16px}
@media(max-width:820px){.grid{grid-template-columns:1fr}}
.card{background:linear-gradient(180deg,var(--card2),var(--card));border:1px solid var(--line);border-radius:16px;padding:20px 22px;box-shadow:0 12px 32px rgba(0,0,0,.35)}
.cardhead{display:flex;align-items:baseline;gap:12px;flex-wrap:wrap;margin-bottom:14px}
.cardhead h2{margin:0;font-size:1.02rem;letter-spacing:.22em;text-transform:uppercase;color:#fff}
.freq{margin-left:auto;color:var(--cyan);font-weight:700;font-size:1.05rem}
.scanstate{font-size:1.12rem;font-weight:800;letter-spacing:.05em;margin:2px 0 6px}
.scanstate .hold{color:var(--lime)}
.scanstate .dim{color:var(--mut);font-weight:600;font-size:.85rem}
.meter{margin:10px 0}
.meter .row{display:flex;justify-content:space-between;align-items:baseline}
.meter .name{font-size:.7rem;letter-spacing:.18em;text-transform:uppercase;color:var(--mut)}
.meter .val{font-size:1.25rem;font-weight:800}
.bar{height:9px;background:#050D24;border:1px solid var(--line);border-radius:99px;margin-top:5px;overflow:hidden}
.bar i{display:block;height:100%;width:0;background:linear-gradient(90deg,var(--cyan),var(--lime));border-radius:99px;transition:width .6s}
.last{font-size:.92rem;margin:12px 0 4px}
.ex{font-size:.78rem;color:var(--mut);margin:0;line-height:1.5}
.pgrid{display:grid;grid-template-columns:1fr 1fr;gap:5px 12px;margin-top:12px}
@media(max-width:520px){.pgrid{grid-template-columns:1fr}}
.pitem{display:flex;gap:8px;align-items:baseline;font-size:.92rem;padding:6px 9px;border:1px solid rgba(30,58,110,.55);border-radius:9px;background:rgba(4,10,28,.4)}
.pitem input{margin:0;align-self:center}
.pitem .nm{font-weight:700}
.pitem .fr{color:var(--cyan);font-size:.78rem}
.pitem .st{margin-left:auto;color:var(--mut);font-size:.74rem;text-align:right;white-space:nowrap}
.termcard{grid-column:1/-1}
.dot{display:inline-block;width:9px;height:9px;border-radius:50%;background:var(--lime);box-shadow:0 0 10px var(--lime);margin-right:9px;animation:pulse 2s infinite}
@keyframes pulse{50%{opacity:.35}}
#term{background:var(--term);border:1px solid #14532D;border-radius:12px;padding:14px 16px;height:330px;overflow-y:auto;font-family:ui-monospace,'Cascadia Mono',Menlo,Consolas,monospace;font-size:.93rem;line-height:1.55;color:var(--phos);text-shadow:0 0 7px rgba(70,255,122,.4);box-shadow:inset 0 0 60px rgba(0,0,0,.75);background-image:repeating-linear-gradient(0deg,rgba(255,255,255,.025) 0 1px,transparent 1px 3px)}
#term .line{white-space:pre-wrap;word-break:break-word}
#term .dimline{color:#2E9E57;text-shadow:none}
#term a.maplink{color:#57B6FF;text-decoration:underline;text-underline-offset:3px;cursor:pointer;text-shadow:0 0 7px rgba(87,182,255,.45)}
#term a.maplink:hover{color:#9AD4FF}
.nfgraph{margin-top:10px}
.nfgraph canvas{width:100%;height:64px;display:block;background:rgba(2,6,17,.55);border:1px solid rgba(143,163,200,.25);border-radius:8px}
.nfbtns{display:flex;gap:6px;margin-top:6px;align-items:center}
.nfbtns .lab2{font-size:.72rem;letter-spacing:.14em;color:#8FA3C8;text-transform:uppercase;margin-right:2px}
.nfbtns button{background:transparent;border:1px solid rgba(143,163,200,.35);color:#8FA3C8;border-radius:20px;padding:2px 10px;font-size:.74rem;cursor:pointer}
.nfbtns button.on{background:var(--lime);color:#0A1428;border-color:var(--lime);font-weight:700}
.cursor{display:inline-block;width:9px;height:1.02em;background:var(--phos);vertical-align:text-bottom;animation:blink 1.06s steps(1) infinite;box-shadow:0 0 8px rgba(70,255,122,.6)}
@keyframes blink{50%{opacity:0}}
.pinbox{background:#050D24;color:var(--txt);border:1px solid var(--line);border-radius:9px;padding:9px 11px;width:140px;text-align:center;letter-spacing:.4em;font-size:1.15rem}
.numin{letter-spacing:0;text-align:left;width:110px;font-size:1rem}
.btn{background:#12295C;color:var(--txt);border:1px solid var(--line);border-radius:9px;padding:10px 16px;font-size:.95rem;cursor:pointer}
.btn.lime{background:linear-gradient(140deg,var(--lime),#7FB01B);color:#0A1402;font-weight:800;border:none}
.btn.ghost{background:transparent}
.btn:disabled{opacity:.45;cursor:default}
.flab{display:block;font-size:.68rem;letter-spacing:.16em;text-transform:uppercase;color:var(--mut);margin:14px 0 6px}
.chk{display:flex;gap:8px;align-items:center;margin-top:14px;font-size:.95rem}
.setrow{display:flex;gap:18px;flex-wrap:wrap}
footer{color:var(--mut);font-size:.78rem;margin-top:18px;text-align:center}
footer a{color:var(--cyan)}
</style></head>
<body><div class="wrap">
<header class="top">
<div class="mark">S</div>
<div><h1>Meshtastic <span class="thin">Scanner</span></h1>
<div class="tag">MeshToys &middot; Receive-only &middot; LilyGO T-LoRa Dual</div></div>
<div class="pills">
<span class="pill" id="wifiPill">WiFi &mdash;</span>
<span class="pill">Uptime <b id="upV">&mdash;</b></span>
<span class="pill">Heap <b id="heapV">&mdash;</b> <b id="heapP"></b></span>
<span class="pill">Slot <b id="slotV">&mdash;</b></span>
</div>
</header>
<div class="grid">
<section class="card">
<div class="cardhead"><h2 id="pn1">Radio 1</h2><span class="freq" id="pf1">&mdash;</span></div>
<div class="scanstate" id="st1">&mdash;</div>
<div class="meter"><div class="row"><span class="name">Noise floor</span><span class="val" id="nf1">&mdash;</span></div><div class="bar"><i id="nfb1"></i></div></div>
<div class="nfgraph"><canvas id="nfg1"></canvas><div class="nfbtns" id="nfbtns1"><span class="lab2">History</span><button data-h="1">1h</button><button data-h="6">6h</button><button data-h="12">12h</button><button data-h="24" class="on">24h</button></div></div>
<p class="last" id="lp1">Last packet: &mdash;</p>
<p class="ex" id="ex1"></p>
<div class="pgrid" id="grid1"></div>
</section>
<section class="card">
<div class="cardhead"><h2 id="pn2">Radio 2</h2><span class="freq" id="pf2">&mdash;</span></div>
<div class="scanstate" id="st2">&mdash;</div>
<div class="meter"><div class="row"><span class="name">Noise floor</span><span class="val" id="nf2">&mdash;</span></div><div class="bar"><i id="nfb2"></i></div></div>
<div class="nfgraph"><canvas id="nfg2"></canvas><div class="nfbtns" id="nfbtns2"><span class="lab2">History</span><button data-h="1">1h</button><button data-h="6">6h</button><button data-h="12">12h</button><button data-h="24" class="on">24h</button></div></div>
<p class="last" id="lp2">Last packet: &mdash;</p>
<p class="ex" id="ex2"></p>
<div class="pgrid" id="grid2"></div>
</section>
<section class="card termcard">
<div class="cardhead"><h2><span class="dot"></span>Live Traffic</h2><span class="freq" style="font-size:.78rem;letter-spacing:.16em">DECODED CHANNEL MESSAGES</span></div>
<div id="term"><div id="tlines"></div><div class="line"><span style="color:#2E9E57">scanner@tlora-dual:~$</span> <span class="cursor"></span></div></div>
</section>
<section class="card">
<div class="cardhead"><h2>Settings</h2><span class="freq" id="lockstate" style="font-size:.78rem;letter-spacing:.16em">LOCKED</span></div>
<div id="lockview">
<p class="ex" style="margin-bottom:12px">The scan state, stats and terminal above are open on the LAN. Changing the scan lists, dwell/hold timing or RX boost needs the settings code.</p>
<div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap">
<input id="pin" type="password" inputmode="numeric" autocomplete="off" maxlength="4" placeholder="&bull;&bull;&bull;&bull;" class="pinbox">
<button id="unlockbtn" class="btn">Unlock settings</button>
<span id="lockmsg" class="ex"></span>
</div>
</div>
<div id="setview" style="display:none">
<div class="setrow">
<div><label class="flab">Dwell per preset (s)</label><input id="dwell" type="number" min="3" max="30" class="pinbox numin"></div>
<div><label class="flab">Hold on traffic (s)</label><input id="hold" type="number" min="30" max="1800" step="10" class="pinbox numin"></div>
<div><label class="flab">Max continuous hold (s)</label><input id="maxhold" type="number" min="60" max="3600" step="10" class="pinbox numin"></div>
</div>
<label class="chk"><input type="checkbox" id="boost1"> Radio 1 RX boosted gain</label>
<label class="chk"><input type="checkbox" id="boost2"> Radio 2 RX boosted gain</label>
<div style="margin-top:18px;display:flex;gap:10px;align-items:center;flex-wrap:wrap">
<label class="flab" style="margin:0">New code (optional)</label>
<input id="newpin" type="password" inputmode="numeric" autocomplete="off" maxlength="4" placeholder="4 digits" class="pinbox" style="letter-spacing:.2em">
<button id="savebtn" class="btn lime">Save</button>
<button id="lockbtn" class="btn ghost">Lock</button>
<span id="savemsg" class="ex"></span>
</div>
<p class="ex" style="margin-top:10px">Settings apply live — no reboot. Scan-list checkboxes above are part of Settings too: they are only active while unlocked.</p>
</div>
</section>
<section class="card">
<div class="cardhead"><h2>Firmware Switch</h2><span class="freq" style="font-size:.78rem;letter-spacing:.16em">MESHTOYS</span></div>
<p class="ex" id="swinfo">&mdash;</p>
<div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-top:10px"><button id="swbtn" class="btn lime">Switch</button><span id="swmsg" class="ex"></span></div>
<p class="ex" style="margin-top:10px">Switching boots the firmware in the other app slot. Fully offline — the other firmware stays one switch away. Needs Settings unlocked.</p>
</section>
<section class="card" id="escard" style="display:none">
<div class="cardhead"><h2>WiFi Credentials Needed</h2></div>
<p class="ex">The firmware you switch to may have no WiFi credentials of its own, and the shared MeshToys escrow is empty. Enter the network it should join — stored in the escrow (NVS) for it to adopt on first boot.</p>
<div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-top:10px">
<input id="esid" type="text" placeholder="WiFi SSID" autocomplete="off" class="pinbox numin" style="width:200px">
<input id="espw" type="password" placeholder="WiFi password" class="pinbox numin" style="width:200px">
</div>
<div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-top:10px"><button id="essave" class="btn lime">Save &amp; continue</button>
<button id="escancel" class="btn ghost">Cancel</button><span id="esmsg" class="ex"></span></div>
</section>
<section class="card" id="mpcard" style="display:none">
<div class="cardhead"><h2>Marketplace</h2><span class="freq" style="font-size:.78rem;letter-spacing:.16em">MESHTOYS</span></div>
<p class="ex" id="ownline"></p>
<div style="margin:8px 0"><button id="ownbtn" class="btn lime" style="display:none">Update</button></div>
<p class="ex" id="mpinfo">Catalog not loaded yet.</p>
<div id="mptoys"></div>
<div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-top:10px"><button id="mprefresh" class="btn">Refresh catalog</button><span id="mpmsg" class="ex"></span></div>
<div class="bar" style="margin-top:12px;display:none" id="mpbarwrap"><i id="mpbar"></i></div>
<p class="ex" style="margin-top:10px">Downloads are verified (size, SHA-256, image structure, identity marker) and written straight into the idle app slot; boot the new firmware with Switch above. Downloads need Settings unlocked.</p>
</section>
</div>
<footer>Receive-only — this firmware never transmits &middot; firmware rev <span id="revV">&mdash;</span> &middot; JSON at <a href="/json">/json</a><span id="flashlink" style="display:none"> &middot; manual flash at <a href="/flash">/flash</a></span> &middot; MeshToys by Chad Ringstrom 2026</footer>
</div>
<script>
const $=function(id){return document.getElementById(id)};
function clamp(v,a,b){return v<a?a:(v>b?b:v)}
async function post(path,params){ const r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams(params).toString()}); return r.json(); }
async function mpPost(u,o){ const r=await fetch(u,{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams(o).toString()}); return r.json(); }
let upBase=null, upBaseAt=0;
function fmtUp(s){ const d=Math.floor(s/86400); const p=function(n){ return String(n).padStart(2,'0'); }; return d+'d '+p(Math.floor(s%86400/3600))+':'+p(Math.floor(s%3600/60))+':'+p(s%60); }
setInterval(function(){ if(upBase===null) return; $('upV').textContent=fmtUp(upBase+Math.floor((Date.now()-upBaseAt)/1000)); },1000);
function mmss(s){ const p=function(n){ return String(n).padStart(2,'0'); }; return Math.floor(s/60)+':'+p(s%60); }
let presets=[], gridsBuilt=false, gLocked=true;
window.gEscrow=false; window.gOwnRev='';
function buildGrids(){
  if(gridsBuilt||!presets.length) return; gridsBuilt=true;
  [1,2].forEach(function(n){
    const g=$('grid'+n); g.innerHTML='';
    presets.forEach(function(p){
      const d=document.createElement('div'); d.className='pitem';
      const cb=document.createElement('input'); cb.type='checkbox'; cb.id='cb'+n+'_'+p.id;
      cb.onchange=function(){ scanChanged(n); };
      const nm=document.createElement('span'); nm.className='nm'; nm.textContent=p.name;
      const fr=document.createElement('span'); fr.className='fr'; fr.textContent=p.freqMHz.toFixed(3);
      const st=document.createElement('span'); st.className='st'; st.id='pst'+n+'_'+p.id; st.textContent='—';
      d.appendChild(cb); d.appendChild(nm); d.appendChild(fr); d.appendChild(st);
      g.appendChild(d);
    });
  });
}
async function scanChanged(n){
  let mask=0;
  presets.forEach(function(p){ if($('cb'+n+'_'+p.id).checked) mask|=(1<<p.id); });
  try{ const r=await post('/scan',{r:n,mask:mask}); if(!r.ok) alert(r.error||'Scan list change failed.'); }
  catch(e){ alert('Request failed.'); }
  stats();
}
function setRadio(n,r){
  $('pn'+n).textContent='Radio '+n+' — '+r.preset;
  $('pf'+n).textContent=r.freqMHz.toFixed(3)+' MHz';
  const st=$('st'+n);
  if(r.state==='hold') st.innerHTML='<span class="hold">HOLD</span> · '+r.preset+' <span class="dim">'+mmss(r.remainSec)+' left</span>';
  else if(r.state==='scanning') st.innerHTML='SCANNING · '+r.preset+' <span class="dim">next in '+r.remainSec+' s</span>';
  else st.innerHTML='<span class="dim">IDLE — no presets selected; parked on</span> '+r.preset;
  if(r.noiseFloorDbm!==null&&r.noiseFloorDbm!==undefined){ $('nf'+n).textContent=r.noiseFloorDbm.toFixed(1)+' dBm'; $('nfb'+n).style.width=clamp((r.noiseFloorDbm+120)/40*100,0,100)+'%'; }
  const lp=r.lastPacket;
  $('lp'+n).textContent=lp?('Last packet — from '+lp.from+' · id '+lp.id+' · hop '+lp.hop+' · '+lp.len+' B · RSSI '+lp.rssi.toFixed(1)+' dBm · SNR '+lp.snr.toFixed(2)+' · '+lp.ageSec+' s ago'):'Last packet: none yet';
  $('ex'+n).textContent='Received '+r.rx+' · On-channel '+r.valid+' · Unknown channel '+r.hashMiss+' · CRC fail '+r.crcFail;
  if(gridsBuilt){
    presets.forEach(function(p){
      const cb=$('cb'+n+'_'+p.id); if(!cb) return;
      if(document.activeElement!==cb) cb.checked=!!(r.mask&(1<<p.id));
      cb.disabled=gLocked;
      const s=(r.stats||[])[p.id]; const el=$('pst'+n+'_'+p.id);
      if(s&&el){ el.textContent=s.count? (s.count+' heard · '+(s.lastSec<5?'now':s.lastSec+' s')+' · '+s.rssi.toFixed(0)+' dBm') : '—'; }
    });
  }
}
let setSig='';
async function stats(){
  try{
    const j=await (await fetch('/json')).json();
    window.gEscrow=j.escrow; window.gOwnRev=j.rev;
    gLocked=!!(j.settings&&j.settings.locked);
    $('wifiPill').textContent=(j.wifi&&j.wifi.ssid)?('WiFi '+j.wifi.ssid+' · '+j.wifi.ip+' · '+j.wifi.rssi+' dBm'):'WiFi not connected';
    if(typeof j.uptimeSec==='number'){ upBase=j.uptimeSec; upBaseAt=Date.now(); $('upV').textContent=fmtUp(upBase); }
    $('heapV').textContent=Math.round(j.freeHeap/1024)+' KB';
    if(j.heapTotal){ const pc=Math.round(j.freeHeap/j.heapTotal*100); const hp=$('heapP'); hp.textContent='('+pc+'% free)'; hp.style.color=pc>=40?'#A9D92B':(pc>=20?'#FFB02E':'#FF6B6B'); }
    if(j.ota) $('slotV').textContent=j.ota.slot;
    $('revV').textContent=j.rev;
    if(j.settings&&j.settings.presets&&j.settings.presets.length&&!presets.length){ presets=j.settings.presets; buildGrids(); }
    setRadio(1,j.radio1); setRadio(2,j.radio2);
    const s=j.settings;
    $('lockview').style.display=s.locked?'':'none';
    $('setview').style.display=s.locked?'none':'';
    $('mpcard').style.display=s.locked?'none':'';
    $('flashlink').style.display=s.locked?'none':'';
    if(s.locked) mpLoaded=false; else if(!mpLoaded){ mpLoaded=true; loadToys(); }
    const ls=$('lockstate'); ls.textContent=s.locked?'LOCKED':'UNLOCKED'; ls.style.color=s.locked?'':'var(--lime)';
    const sig=[s.dwellSec,s.holdSec,s.maxHoldSec,s.rxBoost1,s.rxBoost2].join('|');
    if(!s.locked&&sig!==setSig){ setSig=sig;
      $('dwell').value=s.dwellSec; $('hold').value=s.holdSec; $('maxhold').value=s.maxHoldSec;
      $('boost1').checked=!!s.rxBoost1; $('boost2').checked=!!s.rxBoost2;
    }
    renderPartner(j);
  }catch(e){}
}
function renderLine(s){
  const d=document.createElement('div'); d.className='line';
  const m=s.match(/position (-?\d+\.\d+), (-?\d+\.\d+)/);
  if(!m){ d.textContent=s; return d; }
  const a=document.createElement('a');
  a.className='maplink'; a.target='_blank'; a.rel='noopener';
  a.href='https://www.google.com/maps/search/?api=1&query='+m[1]+','+m[2];
  a.textContent=m[1]+', '+m[2];
  a.title='Open in Google Maps';
  d.appendChild(document.createTextNode(s.slice(0,m.index)+'position '));
  d.appendChild(a);
  d.appendChild(document.createTextNode(s.slice(m.index+m[0].length)));
  return d;
}
let lastLog=null;
async function traffic(){
  try{
    const t=await (await fetch('/log')).text();
    if(t===lastLog) return; lastLog=t;
    const box=$('tlines'); box.innerHTML='';
    const lines=t.split('\n').filter(function(x){return x.length>0});
    if(!lines.length){ const d=document.createElement('div'); d.className='line dimline'; d.textContent='… scanning — decoded traffic will appear here …'; box.appendChild(d); }
    lines.forEach(function(s){ box.appendChild(renderLine(s)); });
    const term=$('term'); term.scrollTop=term.scrollHeight;
  }catch(e){}
}
$('unlockbtn').onclick=async function(){ const pin=$('pin').value.trim(); if(pin.length!==4){ $('lockmsg').textContent='Enter the 4-digit code.'; return; }
  try{ const r=await post('/unlock',{pin:pin}); if(r.ok){ $('lockmsg').textContent=''; $('pin').value=''; stats(); } else $('lockmsg').textContent=r.error||'Wrong code.'; }catch(e){ $('lockmsg').textContent='Request failed.'; } };
$('pin').addEventListener('keydown',function(e){ if(e.key==='Enter') $('unlockbtn').click(); });
$('lockbtn').onclick=async function(){ try{ await post('/lock',{}); setSig=''; stats(); }catch(e){} };
$('savebtn').onclick=async function(){ const np=$('newpin').value.trim();
  if(np && np.length!==4){ $('savemsg').textContent='New code must be 4 digits (or left blank).'; return; }
  $('savemsg').textContent='Saving…';
  try{ const r=await post('/settings',{dwell:$('dwell').value,hold:$('hold').value,maxhold:$('maxhold').value,b1:$('boost1').checked?1:0,b2:$('boost2').checked?1:0,newpin:np});
    if(r.ok){ $('savemsg').textContent='Saved — applied live.'; setSig=''; stats(); }
    else $('savemsg').textContent=r.error||'Save failed.';
  }catch(e){ $('savemsg').textContent='Request failed.'; } };
function renderPartner(j){
  var p=j.partner||{}; var txt;
  if(p.slotPartner) txt='Other slot: a MeshToys firmware (rev '+(p.slotRev||'?')+'). Switch boots it.';
  else if(p.stored) txt='Store holds a MeshToys firmware (rev '+(p.storedRev||'?')+'). Switch installs and boots it.';
  else if(p.slotValid) txt='Other slot holds a firmware with no MeshToys marker. Switch boots it.';
  else txt='Nothing to switch to yet — download a toy from the Marketplace below.';
  $('swinfo').textContent=txt;
  $('swbtn').disabled=!(p.slotPartner||p.slotValid||p.stored);
}
let gPending=null;
function withEscrow(fn){
  if(window.gEscrow){ fn(); return; }
  gPending=fn; $('escard').style.display=''; $('esmsg').textContent='';
}
$('essave').onclick=async function(){
  const s=$('esid').value.trim(); if(!s){ $('esmsg').textContent='Enter an SSID first.'; return; }
  $('esmsg').textContent='Saving…';
  try{ const r=await mpPost('/escrow',{ssid:s,pass:$('espw').value});
  if(r.ok){ window.gEscrow=true; $('escard').style.display='none'; const f=gPending; gPending=null; if(f) f(); }
  else $('esmsg').textContent=r.error||'Could not save the credentials.';
  }catch(e){ $('esmsg').textContent='Request failed.'; }
};
$('escancel').onclick=function(){ $('escard').style.display='none'; gPending=null; };
function doSwitch(){
  $('swmsg').textContent='Switching…';
  fetch('/json').then(function(r){ return r.json(); }).catch(function(){ return null; }).then(function(j0){
    var sig0=j0?((j0.toy||j0.station||'')+'/'+(j0.rev||'')):'', up0=j0?(j0.uptimeSec||0):-1, t0=Date.now(), down=false, tries=0;
    fetch('/switch',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:''})
    .then(function(r){ return r.text().then(function(t){ return {st:r.status,t:t}; }); })
    .catch(function(){ return {st:0,t:''}; })
    .then(function(res){
      if(res.st===403){ $('swmsg').textContent='Switch refused — settings are locked. Unlock first.'; return; }
      if(res.st>=400){ var m='Switch failed (HTTP '+res.st+').'; try{ m=JSON.parse(res.t).error||m; }catch(e){} $('swmsg').textContent=m; return; }
      $('swmsg').textContent='Switch sent — waiting for the device to come back…';
      var iv=setInterval(function(){
        tries++;
        fetch('/json').then(function(r){ return r.json(); }).then(function(j){
          var sig=(j.toy||j.station||'')+'/'+(j.rev||''), el=Math.round((Date.now()-t0)/1000);
          if(sig!==sig0 || (up0>=0 && j.uptimeSec<up0) || (down && j.uptimeSec<el+20)){
            clearInterval(iv);
            var nm=(j.toy||j.station||'the other firmware')+' rev '+(j.rev||'?'), cd=3;
            $('swmsg').textContent='Switched — now running '+nm+'. Reloading in '+cd+'…';
            var iv2=setInterval(function(){ cd--; if(cd<=0){ clearInterval(iv2); location.reload(); } else $('swmsg').textContent='Switched — now running '+nm+'. Reloading in '+cd+'…'; },1000);
          } else if(tries>=12){ clearInterval(iv); $('swmsg').textContent='Still on this firmware — the switch did not take. Try again.'; }
        }).catch(function(){ down=true; if(tries>=16){ clearInterval(iv); $('swmsg').textContent='The device did not come back — check it on the serial console.'; } });
      },1500);
    });
  });
}
$('swbtn').onclick=function(){
  if(gLocked){ $('swmsg').textContent='Unlock Settings first.'; return; }
  if(!confirm('Switch firmware now? The device reboots into the other firmware.')) return;
  withEscrow(doSwitch);
};
let mpTimer=null, gAutoSwitch=false, mpLoaded=false;
function verNewer(a,b){ const pa=a.split('.'), pb=b.split('.'); for(let i=0;i<4;i++){ const x=parseInt(pa[i]||'0'), y=parseInt(pb[i]||'0'); if(x!==y) return x>y; } return false; }
async function loadToys(){ if(gLocked) return; try{ const j=await (await fetch('/toys')).json(); if(j.error==='locked'){ mpLoaded=false; return; } mpLoaded=true; renderToys(j); }catch(e){} }
function renderToys(j){
  const info=$('mpinfo'), box=$('mptoys'); if(!info||!box) return;
  if(j.error) info.textContent='Catalog: '+j.error;
  else if(j.fetched) info.textContent='Catalog from the MeshToys repo'+(j.updated?(' (updated '+j.updated+')'):'')+'. Downloads are verified (size, SHA-256, structure, marker) and installed into the idle slot; boot it with its Launch button.';
  else info.textContent='No catalog cached yet — tap Refresh catalog (needs internet).';
  const dl=j.download||{state:'idle'};
  const busy=(dl.state==='start'||dl.state==='stream');
  const own=(j.toys||[]).filter(function(t){return t.status==='running'})[0];
  const ol=$('ownline'), ob=$('ownbtn');
  if(own){
    ol.textContent='Currently running '+own.name+' v'+(window.gOwnRev||own.version)+(own.update?(' — update available (v'+own.version+')'):' — up to date');
    ob.style.display=own.update?'':'none'; ob.disabled=busy;
    ob.textContent='Update to v'+own.version;
    ob.onclick=function(){ if(gLocked){ $('mpmsg').textContent='Unlock Settings first.'; return; } if(!confirm('Download and install v'+own.version+', then reboot into it?')) return; withEscrow(function(){ gAutoSwitch=true; dlToy(own.id); }); };
  } else {
    ol.textContent='Currently running Meshtastic Scanner v'+(window.gOwnRev||'—');
    ob.style.display='none';
  }
  box.innerHTML='';
  (j.toys||[]).forEach(function(t){
    const d=document.createElement('div');
    d.style.cssText='border:1px solid var(--line);border-radius:10px;padding:10px 12px;margin-top:8px';
    const h=document.createElement('div');
    const nm=document.createElement('b'); nm.textContent=t.name; h.appendChild(nm);
    const vr=document.createElement('span'); vr.className='ex'; vr.textContent=' v'+t.version+' · '+(t.size/1024).toFixed(0)+' KB'; h.appendChild(vr);
    const st=document.createElement('span'); st.style.cssText='float:right;font-weight:700';
    if(t.status==='running'){ st.textContent='Running now'+(t.update?' · update v'+t.version:''); st.style.color='var(--lime)'; }
    else if(t.status==='installed'){ st.textContent='In the other slot (rev '+t.installedRev+')'+(t.update?' · update v'+t.version:''); st.style.color='var(--cyan)'; }
    else { st.textContent='Not installed'; st.style.color='var(--mut)'; }
    if(t.staged){ st.textContent+=' · staged in store'; }
    h.appendChild(st); d.appendChild(h);
    const ds=document.createElement('p'); ds.className='ex'; ds.textContent=t.desc; d.appendChild(ds);
    const b=document.createElement('button'); b.className='btn'; b.textContent=(t.status==='installed'&&t.update)?'Download update':'Download';
    b.disabled=busy;
    b.onclick=function(){ if(gLocked){ $('mpmsg').textContent='Unlock Settings first.'; return; } dlToy(t.id); };
    d.appendChild(b);
    if(t.status==='installed'){ const lb=document.createElement('button'); lb.className='btn lime'; lb.textContent='Launch'; lb.style.marginLeft='8px'; lb.disabled=busy; lb.onclick=function(){ if(gLocked){ $('mpmsg').textContent='Unlock Settings first.'; return; } if(!confirm('Launch '+t.name+' v'+t.installedRev+'? The board reboots into it; this firmware stays in its slot as the way back.')) return; withEscrow(function(){ $('mpmsg').textContent='Launching '+t.name+'\u2026'; doSwitch(); }); }; d.appendChild(lb); }
    box.appendChild(d);
  });
  const bw=$('mpbarwrap'), bar=$('mpbar');
  if(busy){ bw.style.display=''; const pct=dl.total?Math.floor(100*dl.received/dl.total):0; bar.style.width=pct+'%'; $('mpmsg').textContent='Downloading '+(dl.id||'')+' … '+pct+'%'; if(!mpTimer) mpTimer=setInterval(loadToys,2000); }
  else { bw.style.display='none'; if(mpTimer){ clearInterval(mpTimer); mpTimer=null; }
    if(dl.state==='error'){ $('mpmsg').textContent='Download failed: '+(dl.error||'unknown'); gAutoSwitch=false; }
    else if(dl.state==='done'){ if(gAutoSwitch){ gAutoSwitch=false; $('mpmsg').textContent='Update installed in the other slot — switching…'; doSwitch(); } else $('mpmsg').textContent='Downloaded, verified and installed in the other slot — its Launch button boots it.'; } }
}
async function dlToy(id){ $('mpmsg').textContent='Starting download…'; try{ const r=await mpPost('/toy-download',{id:id}); if(r.ok){ if(!mpTimer) mpTimer=setInterval(loadToys,2000); loadToys(); } else $('mpmsg').textContent=r.error||'Could not start the download.'; }catch(e){ $('mpmsg').textContent='Request failed.'; } }
$('mprefresh').onclick=async function(){ $('mpmsg').textContent='Fetching catalog…'; try{ const r=await mpPost('/toys-refresh',{}); if(r.ok){ $('mpmsg').textContent='Catalog refreshed.'; loadToys(); } else $('mpmsg').textContent=r.error||'Refresh failed.'; }catch(e){ $('mpmsg').textContent='Request failed — the device did not answer. Try again.'; } };
stats(); traffic(); loadToys(); setInterval(stats,2000); setInterval(traffic,2500);
// Noise floor history graphs (Multipass station rev 0.8.0; scanner 0.1.1)
let nfRange={1:24,2:24}, nfFull={1:[],2:[]}, nfFetched=0;
function drawNf(n){
  const cv=$('nfg'+n); if(!cv) return;
  const dpr=window.devicePixelRatio||1;
  const w=cv.clientWidth, h=cv.clientHeight;
  if(!w) return;
  if(cv.width!==Math.round(w*dpr)){ cv.width=Math.round(w*dpr); cv.height=Math.round(h*dpr); }
  const g=cv.getContext('2d'); g.setTransform(dpr,0,0,dpr,0,0);
  g.clearRect(0,0,w,h);
  const full=nfFull[n]||[];
  const data=full.slice(-nfRange[n]*60);
  let lo=-125, hi=-55;
  data.forEach(v=>{ if(v!==null&&v!==undefined){ if(v-4<lo)lo=v-4; if(v+4>hi)hi=v+4; } });
  g.strokeStyle='rgba(143,163,200,.18)'; g.fillStyle='rgba(143,163,200,.8)';
  g.font='9px sans-serif'; g.lineWidth=1;
  [-70,-90,-110].forEach(t=>{ if(t>lo&&t<hi){ const y=h-(t-lo)/(hi-lo)*h; g.beginPath(); g.moveTo(0,y); g.lineTo(w,y); g.stroke(); g.fillText(t+'',3,y-2); } });
  if(data.length<2){ g.fillText('collecting...',8,14); return; }
  const col = n===1 ? '#A9D92B' : '#2BB7C6';
  g.beginPath();
  let started=false;
  data.forEach((v,i)=>{ if(v===null||v===undefined){ started=false; return; } const x=i/(data.length-1)*w, y=h-(v-lo)/(hi-lo)*h; if(!started){ g.moveTo(x,y); started=true; } else g.lineTo(x,y); });
  g.strokeStyle=col; g.lineWidth=1.4; g.stroke();
}
function fetchNoise(){
  const need=Math.max(nfRange[1],nfRange[2])*60;
  fetch('/noise?n='+need).then(r=>r.json()).then(j=>{
    nfFull={1:j.r1||[],2:j.r2||[]}; nfFetched=need;
    drawNf(1); drawNf(2);
  }).catch(()=>{});
}
[1,2].forEach(n=>{
  const box=$('nfbtns'+n); if(!box) return;
  box.querySelectorAll('button').forEach(b=>{
    b.onclick=()=>{ nfRange[n]=parseInt(b.dataset.h,10);
      box.querySelectorAll('button').forEach(x=>x.classList.toggle('on',x===b));
      if(nfRange[n]*60>nfFetched) fetchNoise(); else drawNf(n); };
  });
});
fetchNoise();
setInterval(fetchNoise,30000);
window.addEventListener('resize',()=>{ drawNf(1); drawNf(2); });
</script>
</body></html>
)MPAGE";

static void handleRoot()
{
  webServer.send_P(200, "text/html; charset=utf-8", kPage);
}

// ---- WiFi service ---------------------------------------------------------------
static void wifiBegin()
{
  if (wifiSsid.length() == 0)
    return;
  WiFi.mode(WIFI_STA);
  WiFi.setHostname("meshtoy");
  WiFi.begin(wifiSsid.c_str(), wifiPass.c_str());
  lastWifiTryMs = millis();
}

static void wifiService()
{
  if (wifiSsid.length() == 0)
    return;
  if (WiFi.status() == WL_CONNECTED) {
    if (!webRunning) {
      if (!webRoutesSet) {
        webServer.on("/", handleRoot);
        webServer.on("/json", handleJson);
        webServer.on("/log", handleLog);
        webServer.on("/noise", handleNoise);
        webServer.on("/unlock", HTTP_POST, handleUnlock);
        webServer.on("/lock", HTTP_POST, handleLock);
        webServer.on("/settings", HTTP_POST, handleSettings);
        webServer.on("/scan", HTTP_POST, handleScanSet);
        webServer.on("/toys", handleToys);
        webServer.on("/toys-refresh", HTTP_POST, handleToysRefresh);
        webServer.on("/toy-download", HTTP_POST, handleToyDownload);
        webServer.on("/switch", HTTP_POST, handleSwitch);
        webServer.on("/escrow", HTTP_POST, handleEscrow);
        webServer.on("/flash", handleFlashPage);
        webServer.on("/flash-upload", HTTP_POST, handleFlashUploadDone,
                     handleFlashUploadData);
        // Bare 404 for anything else: a leftover dashboard tab from
        // another firmware polling this address otherwise spams the
        // serial log with "request handler not found".
        webServer.onNotFound([]() { webServer.send(404, "text/plain", ""); });
        {
          const char *hdrs[] = {"Cookie"};
          webServer.collectHeaders(hdrs, 1);
        }
        webRoutesSet = true;
      }
      webServer.begin();
      setenv("TZ", "CST6CDT,M3.2.0/2,M11.1.0/2", 1);
      tzset();
      configTime(0, 0, "pool.ntp.org", "time.nist.gov");
      MDNS.begin("meshtoy");
      webRunning = true;
      if (!improvProvisioning) // never mirror unproven Improv creds
        escrowMirrorOnce();
      Serial.print(F("WiFi connected — dashboard at http://"));
      Serial.print(WiFi.localIP());
      Serial.println(F("/ (or http://meshtoy.local/)"));
    }
    webServer.handleClient();
  } else {
    webRunning = false;
    if (millis() - lastWifiTryMs > 30000) {
      Serial.println(F("WiFi reconnecting..."));
      WiFi.disconnect();
      WiFi.begin(wifiSsid.c_str(), wifiPass.c_str());
      lastWifiTryMs = millis();
    }
  }
}

// Idle-channel RSSI sampling, ~every 10 s per radio. getRSSI(false,
// true) reads the instantaneous channel RSSI while leaving the radio
// in RX. Smoothed with an EMA; 0 means the read failed and is ignored.
static void noiseService()
{
  if (millis() - lastNoiseMs < 10000)
    return;
  lastNoiseMs = millis();
  float r;
  if (!flag1) {
    r = radio1.getRSSI(false, true);
    if (r != 0.0f)
      noiseFloor1 = (noiseFloor1 == 0.0f) ? r : noiseFloor1 * 0.7f + r * 0.3f;
  }
  if (!flag2) {
    r = radio2.getRSSI(false, true);
    if (r != 0.0f)
      noiseFloor2 = (noiseFloor2 == 0.0f) ? r : noiseFloor2 * 0.7f + r * 0.3f;
  }
  if (millis() - lastNfHistMs >= 60000) {
    lastNfHistMs = millis();
    nfHistPush();
  }
}

// ---- Reception -------------------------------------------------------------------
// Handle one flagged reception on a radio. Any header-valid packet
// (CRC ok, >= 17 bytes) counts as activity on the tuned preset: it
// feeds the per-preset stats and enters/refreshes the scan hold.
// Hash-matching packets are also decoded into the terminal; unknown
// hashes appear as metadata-only lines.
static void handleRx(LR1121 &radio, SideConfig &cfg, Counters &cnt,
                     const char *side, int sideNum)
{
  uint8_t buf[256];
  size_t len = radio.getPacketLength();
  if (len == 0) {
    // Spurious trigger with an empty buffer — never a real packet.
    radio.startReceive();
    return;
  }
  if (len > sizeof(buf))
    len = sizeof(buf);
  int state = radio.readData(buf, len);
  if (state == RADIOLIB_ERR_CRC_MISMATCH) {
    cnt.crcFail++;
    colStart(kColWarn);
    Serial.print(side);
    Serial.print(F(" CRC mismatch (packet heard, CRC failed)"));
    colEnd();
    Serial.println();
  } else if (state != RADIOLIB_ERR_NONE) {
    Serial.print(side);
    Serial.print(F(" readData FAILED, code "));
    Serial.println(state);
  } else {
    cnt.rx++;
    ledRxEvent(sideNum);  // green blink(s): a packet was received
    if (len < 17) {
      cnt.tooShort++;
      colStart(sideNum == 1 ? kColR1Rx : kColR2Rx);
      Serial.print(side);
      Serial.print(F(" too short: "));
      Serial.print(len);
      Serial.print(F(" bytes"));
      colEnd();
      Serial.println();
    } else {
      uint32_t to = le32(&buf[0]);
      uint32_t from = le32(&buf[4]);
      uint32_t id = le32(&buf[8]);
      uint8_t flags = buf[12];
      uint8_t hash = buf[13];
      uint8_t hopLimit = flags & 0x07;
      uint8_t hopStart = (flags >> 5) & 0x07;
      bool match = (hash == cfg.hash);
      float rssi = radio.getRSSI();
      float snr = radio.getSNR();

      PresetStat &ps = pstats[sideNum - 1][cfg.presetId];
      ps.count++;
      ps.lastMs = millis();
      ps.rssi = rssi;
      ps.snr = snr;
      scanOnPacket(sideNum);  // any valid packet holds the scan here

      char tag[28];
      snprintf(tag, sizeof(tag), "[%s %s]", side, cfg.preset);
      colStart(match ? (sideNum == 1 ? kColR1Rx : kColR2Rx) : kColWarn);
      Serial.print(side);
      Serial.print(match ? F(" MATCH  ") : F(" hash?  "));
      Serial.print(F("from=0x"));
      printHex32(from);
      Serial.print(F(" id=0x"));
      printHex32(id);
      Serial.print(F(" to=0x"));
      printHex32(to);
      Serial.print(F(" hash=0x"));
      if (hash < 0x10)
        Serial.print('0');
      Serial.print(hash, HEX);
      Serial.print(F(" hop="));
      Serial.print(hopLimit);
      Serial.print('/');
      Serial.print(hopStart);
      Serial.print(F(" len="));
      Serial.print(len);
      Serial.print(F(" RSSI="));
      Serial.print(rssi);
      Serial.print(F(" SNR="));
      Serial.print(snr);
      colEnd();
      Serial.println();

      if (match) {
        cnt.valid++;
        LastPkt &lp = (sideNum == 1) ? lastPkt1 : lastPkt2;
        lp.valid = true;
        lp.from = from;
        lp.id = id;
        lp.hop = hopLimit;
        lp.hopStart = hopStart;
        lp.len = len;
        lp.rssi = rssi;
        lp.snr = snr;
        lp.atMs = millis();
        decodeAndLog(tag, from, to, id, buf + 16, (size_t)(len - 16));
      } else {
        cnt.hashMiss++;
        String line = clockStamp() + " " + tag + " !" ;
        char hb[48];
        snprintf(hb, sizeof(hb), "%08x id=0x%08x hash=0x%02x unknown channel (%u B)",
                 (unsigned)from, (unsigned)id, hash, (unsigned)len);
        line += hb;
        logPush(line);
      }
    }
  }
  // Back to listening immediately.
  radio.startReceive();
}

// ---- Serial console -----------------------------------------------------------------
static void printStats()
{
  Serial.println(F("--- scanner ---"));
  for (int s = 0; s < 2; s++) {
    int sideNum = s + 1;
    SideConfig &cfg = cfgOf(sideNum);
    ScanState &sc = scanOf(sideNum);
    Counters &c = (sideNum == 1) ? c1 : c2;
    Serial.print(cfg.label);
    Serial.print(F(" "));
    Serial.print(cfg.preset);
    Serial.print(sc.mask == 0 ? F(" IDLE") : (sc.holding ? F(" HOLD") : F(" SCANNING")));
    Serial.print(F(": rx="));
    Serial.print(c.rx);
    Serial.print(F(" valid="));
    Serial.print(c.valid);
    Serial.print(F(" hashMiss="));
    Serial.print(c.hashMiss);
    Serial.print(F(" crcFail="));
    Serial.print(c.crcFail);
    Serial.print(F(" short="));
    Serial.println(c.tooShort);
    Serial.print(F("  heard:"));
    bool any = false;
    for (uint8_t i = 0; i < NUM_PRESETS; i++) {
      if (pstats[s][i].count) {
        Serial.print(F(" "));
        Serial.print(kPresets[i].name);
        Serial.print(F(" x"));
        Serial.print(pstats[s][i].count);
        any = true;
      }
    }
    if (!any)
      Serial.print(F(" (nothing yet)"));
    Serial.println();
  }
  Serial.print(F("settings: dwell="));
  Serial.print(dwellSec);
  Serial.print(F(" s, hold="));
  Serial.print(holdSec);
  Serial.print(F(" s, max hold="));
  Serial.print(maxHoldSec);
  Serial.print(F(" s, masks R1=0x"));
  Serial.print(setMask1, HEX);
  Serial.print(F(" R2=0x"));
  Serial.println(setMask2, HEX);
}

static void printHelp()
{
  Serial.println(F("commands: s = scan state + counters, "
                   "a = ANSI colour on/off, "
                   "w = WiFi setup (scan-and-pick), "
                   "p = reset web settings code to 1234, h = help"));
}

// Persist wifiSsid/wifiPass to the scanner NVS + meshtoy escrow.
// Called only once a credential trial has connected.
static void wifiPersist()
{
  prefs.begin("scanner", false);
  prefs.putString("wssid", wifiSsid);
  prefs.putString("wpass", wifiPass);
  prefs.end();
  escrowWrite(wifiSsid, wifiPass);
}

// ---- WiFi scan (shared: 'w' pick list + Improv scan RPC) ---------------
// Blocking scan (~seconds; LoRa RX flags wait), deduped by SSID
// keeping the strongest AP, strongest first, capped at 15.
// Hidden (empty-SSID) networks are skipped — pick them by typing
// the SSID manually in the 'w' prompt. Mirrors the MeshCore
// scanner 0.1.3, plus the Meshtastic station's link restore:
// scanning drops any live link, so re-begin the current creds
// (e.g. prompt cancelled, or an Improv scan while online).
struct ScanNet {
  char ssid[33];
  int16_t rssi;
  bool auth; // true = secured (anything but open)
};
static ScanNet scanNets[15];
static uint8_t scanNetCount = 0;

static void wifiScanCollect()
{
  scanNetCount = 0;
  WiFi.mode(WIFI_STA);
  int n = WiFi.scanNetworks(false, false);
  if (n > 0) {
    for (int i = 0; i < n; i++) {
      String ssid = WiFi.SSID(i);
      if (ssid.length() == 0)
        continue;
      if (ssid.length() > 32)
        ssid = ssid.substring(0, 32);
      int16_t rssi = (int16_t)WiFi.RSSI(i);
      bool auth = WiFi.encryptionType(i) != WIFI_AUTH_OPEN;
      int slot = -1;
      for (int j = 0; j < scanNetCount; j++)
        if (ssid == scanNets[j].ssid) {
          slot = j;
          break;
        }
      if (slot >= 0) {
        if (rssi > scanNets[slot].rssi) {
          scanNets[slot].rssi = rssi;
          scanNets[slot].auth = auth;
        }
        continue;
      }
      if (scanNetCount < 15) {
        slot = scanNetCount++;
      } else {
        slot = 0; // weakest entry; replace only if this AP is stronger
        for (int j = 1; j < scanNetCount; j++)
          if (scanNets[j].rssi < scanNets[slot].rssi)
            slot = j;
        if (rssi <= scanNets[slot].rssi)
          continue;
      }
      ssid.toCharArray(scanNets[slot].ssid, sizeof(scanNets[slot].ssid));
      scanNets[slot].rssi = rssi;
      scanNets[slot].auth = auth;
    }
    WiFi.scanDelete();
    for (int i = 0; i + 1 < scanNetCount; i++)
      for (int j = i + 1; j < scanNetCount; j++)
        if (scanNets[j].rssi > scanNets[i].rssi) {
          ScanNet t = scanNets[i];
          scanNets[i] = scanNets[j];
          scanNets[j] = t;
        }
  } else if (n == 0) {
    WiFi.scanDelete();
  }
  if (wifiSsid.length() && WiFi.status() != WL_CONNECTED)
    wifiBegin(); // scanning dropped the link; restore it
}

// ---- Serial line prompt (WiFi 'w': scan-and-pick) -----------------------
// 'w' scans and lists networks; enter a number to pick, type an
// SSID manually (hidden networks, or when the scan found none),
// or empty to cancel. Line steps do not echo; the password step
// echoes '*'. Lines end on CR or LF (miniterm CRLF: the paired
// second char is swallowed, CR is never required). The radios
// keep being serviced while typing (state machine, not blocking).
// Saving also mirrors the credentials into the MeshToys escrow.
static uint8_t wifiPrompt = 0; // 1 = pick/SSID, 2 = password
static String promptLine;
static String npSsid;
static char promptSwallow = 0; // paired terminator char to ignore

// Start trying new creds (RAM only), from Improv or serial 'w'.
// A retry mid-trial keeps the true restore point. Caller sends
// Improv state 0x03 first if the trial came from Improv.
// improvService() decides: save on connect, restore on failure.
static void wifiTrialStart(const String &ssid, const String &pass,
                           bool fromImprov)
{
  if (!improvProvisioning) {
    improvOldSsid = wifiSsid;
    improvOldPass = wifiPass;
  }
  wifiSsid = ssid;
  wifiPass = pass;
  improvProvisioning = true;
  improvBootPending = false; // trial verdict announces the state
  trialImprov = fromImprov;
  improvProvStartMs = millis();
  WiFi.disconnect();
  webRunning = false;
  wifiBegin();
}

static void wifiPromptStart()
{
  if (improvProvisioning) {
    Serial.println(F("WiFi setup in progress - try 'w' again shortly"));
    return;
  }
  Serial.println(F("\nScanning for WiFi networks..."));
  wifiScanCollect();
  wifiPrompt = 1;
  promptLine = "";
  promptSwallow = 0;
  if (scanNetCount == 0) {
    Serial.println(F("No networks found."));
    Serial.print(F("SSID (empty to cancel): "));
    return;
  }
  for (int i = 0; i < scanNetCount; i++) {
    Serial.print(F(" "));
    if (i + 1 < 10)
      Serial.print(' ');
    Serial.print(i + 1);
    Serial.print(F(") "));
    Serial.print(scanNets[i].ssid);
    Serial.print(F("  "));
    Serial.print(scanNets[i].rssi);
    Serial.print(F(" dBm  "));
    Serial.println(scanNets[i].auth ? F("secured") : F("open"));
  }
  Serial.print(F("Enter number, type an SSID, or empty to cancel: "));
}
// returns true when the char completed a line
static bool promptLineChar(char ch, bool star)
{
  if (promptSwallow) {
    char sw = promptSwallow;
    promptSwallow = 0;
    if (ch == sw)
      return false; // second half of a CRLF / LFCR pair
  }
  if (ch == '\r' || ch == '\n') {
    promptSwallow = (ch == '\r') ? '\n' : '\r';
    Serial.println();
    return true;
  }
  if (ch == 0x08 || ch == 0x7f) {
    if (promptLine.length())
      promptLine.remove(promptLine.length() - 1);
    return false;
  }
  if (promptLine.length() < 64) // SSID max 32, WPA passphrase max 63
    promptLine += ch;
  if (star)
    Serial.print('*');
  return false;
}

static void wifiPromptChar(char ch)
{
  bool star = (wifiPrompt == 2);
  if (!promptLineChar(ch, star))
    return;
  if (wifiPrompt == 1) {
    String line = promptLine;
    promptLine = "";
    if (line.length() == 0) {
      wifiPrompt = 0;
      promptSwallow = 0;
      Serial.println(F("WiFi setup cancelled."));
      return; // scan already restored any dropped link
    }
    bool allDigits = true;
    for (size_t i = 0; i < line.length(); i++)
      if (line[i] < '0' || line[i] > '9')
        allDigits = false;
    if (allDigits && scanNetCount > 0) {
      long pick = line.toInt();
      if (pick < 1 || pick > scanNetCount) {
        Serial.print(F("No network #"));
        Serial.print(pick);
        Serial.print(F(" - enter 1-"));
        Serial.print(scanNetCount);
        Serial.print(F(", type an SSID, or empty to cancel: "));
        return; // stay on the pick step
      }
      npSsid = scanNets[pick - 1].ssid;
    } else {
      npSsid = line; // manual SSID (also the 0-networks fallback)
    }
    wifiPrompt = 2;
    Serial.print(F("SSID: "));
    Serial.println(npSsid);
    Serial.print(F("Password: "));
    return;
  }
  wifiPrompt = 0;
  promptSwallow = 0;
  Serial.print(F("Trying "));
  Serial.print(npSsid);
  Serial.println(F(" - saved only if it connects"));
  wifiTrialStart(npSsid, promptLine, false);
  promptLine = "";
}

// One non-Improv serial byte: prompt input or a single-char command.
static void serialDispatch(char ch)
{
  if (wifiPrompt) {
    wifiPromptChar(ch);
  } else if (ch == 's') {
    printStats();
  } else if (ch == 'a') {
    colorOn = !colorOn;
    Serial.print(F("ANSI colour "));
    Serial.println(colorOn ? F("ON") : F("OFF"));
  } else if (ch == 'w') {
    wifiPromptStart();
  } else if (ch == 'p') {
    prefs.begin("scanner", false);
    prefs.putString("setpin", "1234");
    prefs.end();
    settingsPin = "1234";
    sessionToken[0] = 0;
    Serial.println(F("Web settings code reset to 1234; "
                     "web sessions locked."));
  } else if (ch == 'h') {
    printHelp();
  }
}

// ---- Improv Wi-Fi serial (https://www.improv-wifi.com/serial/) ----------
// Packet: "IMPROV" + version 0x01 + type + length + data + checksum
// (sum of all preceding bytes & 0xFF). Types: 0x01 current state,
// 0x02 error state, 0x03 RPC command (client->device), 0x04 RPC
// result. The parser scans RX for the header; every non-Improv byte
// reaches serialDispatch() unchanged and in order, so the single-
// char commands and the 'w' prompt keep working on the same wire.
// Credentials are never echoed to the log. (MeshCore scanner 0.1.3,
// live-verified via the meshtoys.shop flasher.)
static void improvSendPacket(uint8_t type, const uint8_t *data, uint8_t len)
{
  uint8_t hdr[9] = {'I', 'M', 'P', 'R', 'O', 'V', 0x01, type, len};
  uint8_t sum = 0;
  for (int i = 0; i < 9; i++)
    sum += hdr[i];
  for (int i = 0; i < len; i++)
    sum += data[i];
  Serial.write(hdr, 9);
  if (len)
    Serial.write(data, len);
  Serial.write(&sum, 1);
}
static void improvSendState(uint8_t s) { improvSendPacket(0x01, &s, 1); }
static void improvSendError(uint8_t e) { improvSendPacket(0x02, &e, 1); }
// 0x02 ready, 0x03 provisioning, 0x04 provisioned (0x00 stopped is
// never sent: this device always accepts provisioning).
static uint8_t improvCurrentState()
{
  if (improvProvisioning)
    return 0x03;
  if (WiFi.status() == WL_CONNECTED)
    return 0x04;
  return 0x02;
}
// RPC result data: command, data length, length-prefixed strings.
static void improvSendResult(uint8_t cmd, const char *const *strs,
                             uint8_t count)
{
  static uint8_t buf[192];
  uint8_t pos = 0;
  buf[pos++] = cmd;
  buf[pos++] = 0; // data length, filled in below
  for (int i = 0; i < count; i++) {
    uint8_t l = (uint8_t)strlen(strs[i]);
    if (pos + 1 + l > sizeof(buf))
      return;
    buf[pos++] = l;
    memcpy(buf + pos, strs[i], l);
    pos += l;
  }
  buf[1] = pos - 2;
  improvSendPacket(0x04, buf, pos);
}
static void improvSendUrlResult()
{
  char url[32];
  snprintf(url, sizeof(url), "http://%s/",
           WiFi.localIP().toString().c_str());
  const char *strs[] = {url};
  improvSendResult(0x01, strs, 1);
}

static void improvHandleRpc(uint8_t cmd, const uint8_t *data, uint8_t len)
{
  switch (cmd) {
  case 0x01: { // send Wi-Fi settings: ssid_len, ssid, pass_len, pass
    if (len < 2 || data[0] < 1 || data[0] > 32 ||
        len < 2 + data[0] || data[1 + data[0]] > 63 ||
        len != 2 + data[0] + data[1 + data[0]]) {
      improvSendError(0x01); // invalid RPC
      return;
    }
    String ssid, pass;
    for (int i = 0; i < data[0]; i++)
      ssid += (char)data[1 + i];
    for (int i = 0; i < data[1 + data[0]]; i++)
      pass += (char)data[2 + data[0] + i];
    wifiPrompt = 0; // provisioning supersedes a half-typed 'w' prompt
    promptSwallow = 0;
    improvSendState(0x03); // provisioning, before the connect attempt
    Serial.print(F("Improv: provisioning WiFi, SSID "));
    Serial.println(ssid); // SSID only, never the password
    // RAM only for now: saved (NVS + escrow) only after a successful
    // connect, previous creds restored on failure (improvService()).
    wifiTrialStart(ssid, pass, true);
    return;
  }
  case 0x02: // request current state
    improvSendState(improvCurrentState());
    if (WiFi.status() == WL_CONNECTED)
      improvSendUrlResult();
    return;
  case 0x03: { // device info; firmware name must match the flasher
               // manifest name exactly
    const char *strs[] = {"Meshtastic Scanner (T-LoRa Dual)", FW_REV,
                          "ESP32-PICO-D4", "meshtoy"};
    improvSendResult(0x03, strs, 4);
    return;
  }
  case 0x04: { // scan networks: one result per network, then empty
    wifiScanCollect();
    for (int i = 0; i < scanNetCount; i++) {
      char rssi[8];
      snprintf(rssi, sizeof(rssi), "%d", scanNets[i].rssi);
      const char *strs[] = {scanNets[i].ssid, rssi,
                            scanNets[i].auth ? "YES" : "NO"};
      improvSendResult(0x04, strs, 3);
    }
    improvSendResult(0x04, nullptr, 0);
    return;
  }
  default:
    improvSendError(0x02); // unknown RPC
    return;
  }
}

static void improvHandlePacket(uint8_t type, const uint8_t *data, uint8_t len)
{
  improvBootPending = false; // a client is talking; boot state is moot
  improvSendError(0x00);     // every RPC starts from a clean error state
  if (type != 0x03) {        // clients only ever send RPC commands
    improvSendError(0x02);
    return;
  }
  if (len < 2 || data[1] != len - 2) {
    improvSendError(0x01); // invalid RPC framing
    return;
  }
  improvHandleRpc(data[0], data + 2, len - 2);
}

// Parser: bytes are held only while they could still be an Improv
// header/packet. A mismatch or a >1 s stall replays the held bytes
// to serialDispatch() in order (so an SSID typed at the 'w' prompt
// survives even if it starts with "IM..."), and the mismatching
// byte is reprocessed fresh.
static uint8_t improvBuf[265]; // 9 header + 255 data + 1 checksum
static uint16_t improvLen = 0;
static uint16_t improvExpected = 0; // total packet bytes, once known
static uint32_t improvLastMs = 0;

static void improvFlush()
{
  uint16_t n = improvLen;
  improvLen = 0;
  improvExpected = 0;
  for (uint16_t i = 0; i < n; i++)
    serialDispatch((char)improvBuf[i]);
}

static void improvFeed(uint8_t b)
{
  if (improvLen == 0) {
    if (b == 'I') {
      improvBuf[0] = b;
      improvLen = 1;
      improvLastMs = millis();
    } else {
      serialDispatch((char)b);
    }
    return;
  }
  improvLastMs = millis();
  if (improvLen < 6) {
    if (b == (uint8_t)"IMPROV"[improvLen]) {
      improvBuf[improvLen++] = b;
    } else {
      improvFlush();
      improvFeed(b); // reprocess fresh (may itself start a header)
    }
    return;
  }
  improvBuf[improvLen++] = b;
  if (improvLen == 7 && improvBuf[6] != 0x01) {
    // "IMPROV" but not version 1: typed text, not a packet. Replay
    // the header, then reprocess the version byte fresh.
    uint8_t v = improvBuf[6];
    improvLen = 6;
    improvFlush();
    improvFeed(v);
    return;
  }
  if (improvLen == 9)
    improvExpected = 9 + improvBuf[8] + 1;
  if (improvExpected && improvLen >= improvExpected) {
    uint8_t sum = 0;
    for (uint16_t i = 0; i + 1 < improvExpected; i++)
      sum += improvBuf[i];
    uint8_t type = improvBuf[7];
    uint8_t dlen = improvBuf[8];
    bool ok = sum == improvBuf[improvExpected - 1];
    improvLen = 0;
    improvExpected = 0;
    if (ok)
      improvHandlePacket(type, improvBuf + 9, dlen);
    else
      improvSendError(0x01); // framing sane, checksum wrong
  }
}

// Non-blocking provisioning watch + boot state + parser stall flush.
// Provisioning is bounded: success needs the new SSID connected
// (after a grace period so a not-yet-dropped old connection cannot
// fake it); failure at 25 s, or sooner on a definitive auth/no-SSID
// status. Creds are saved (NVS + escrow) only on success; on
// failure the previous creds are restored and reconnected, with
// NVS and the escrow untouched (Meshtastic station 0.12.7).
static void improvService()
{
  if (improvLen && millis() - improvLastMs > 1000)
    improvFlush();
  if (improvBootPending) {
    if (WiFi.status() == WL_CONNECTED) {
      improvBootPending = false;
      improvSendState(0x04);
    } else if ((int32_t)(millis() - improvBootDeadlineMs) >= 0) {
      improvBootPending = false;
      improvSendState(improvCurrentState());
    }
  }
  if (improvProvisioning) {
    uint32_t elapsed = millis() - improvProvStartMs;
    wl_status_t st = WiFi.status();
    if (elapsed > 1500 && st == WL_CONNECTED && WiFi.SSID() == wifiSsid) {
      improvProvisioning = false;
      improvOldSsid = "";
      improvOldPass = "";
      wifiPersist(); // NVS + meshtoy escrow, only once it works
      if (trialImprov) {
        improvSendState(0x04); // provisioned
        improvSendUrlResult();
      }
      Serial.print(F("WiFi saved: "));
      Serial.println(wifiSsid);
    } else if (elapsed > 25000 ||
               (elapsed > 10000 &&
                (st == WL_CONNECT_FAILED || st == WL_NO_SSID_AVAIL))) {
      improvProvisioning = false;
      wifiSsid = improvOldSsid;
      wifiPass = improvOldPass;
      improvOldSsid = "";
      improvOldPass = "";
      WiFi.disconnect();
      webRunning = false;
      if (wifiSsid.length())
        wifiBegin(); // back on the previous network
      if (trialImprov) {
        improvSendError(0x03); // unable to connect
        improvSendState(0x02); // ready to retry
      }
      Serial.println(F("WiFi connect failed - previous credentials "
                       "restored, nothing saved"));
    }
  }
}

// ---- Setup / loop ---------------------------------------------------------------------
void setup()
{
  Serial.begin(115200);
  Serial.println(kMeshToyMarker);
  if (SPIFFS.begin(true))
    Serial.println(F("SPIFFS mounted - catalog cache ready"));
  else
    Serial.println(F("SPIFFS mount FAILED - catalog cache unavailable"));
  delay(500);
  Serial.println();
  Serial.println(F("=== Meshtastic Scanner — MeshToys toy — rev " FW_REV " ==="));
  Serial.println(F("Receive-only: this firmware never transmits."));
  randomSeed((uint32_t)(ESP.getEfuseMac() & 0xFFFFFFFFULL));

  loadSettings();
  adoptWifiCreds();
  // Improv: announce state at boot (ESP Web Tools listens ~10 s
  // after install). No credentials -> ready now; with credentials,
  // improvService() announces provisioned once connected, or ready
  // after 8 s if the saved network does not come up.
  if (wifiSsid.length() == 0)
    improvSendState(0x02);
  else {
    improvBootPending = true;
    improvBootDeadlineMs = millis() + 8000;
  }

  // The full preset -> channel-hash table, computed with Meshtastic's
  // generateHash (xorHash of the preset display name XOR xorHash of
  // the default PSK). LongFast MUST read 0x08 and LongTurbo 0x76.
  Serial.println(F("Preset channel hashes (Meshtastic generateHash):"));
  for (uint8_t i = 0; i < NUM_PRESETS; i++) {
    Serial.print(F("  "));
    Serial.print(kPresets[i].name);
    Serial.print(F("  "));
    Serial.print(presetFreqMHz(i), 3);
    Serial.print(F(" MHz  hash 0x"));
    uint8_t h = channelHash(kPresets[i].name);
    if (h < 0x10)
      Serial.print('0');
    Serial.println(h, HEX);
  }
  if (channelHash("LongFast") == 0x08 && channelHash("LongTurbo") == 0x76)
    Serial.println(F("Hash check: LongFast 0x08 / LongTurbo 0x76 as expected."));
  else
    Serial.println(F("WARNING: hash self-check FAILED — name/PSK constants "
                     "are wrong; no packet will ever validate."));

  scan1.mask = setMask1;
  scan2.mask = setMask2;
  scan1.cur = firstEnabled(scan1.mask, PRESET_LF);
  scan2.cur = firstEnabled(scan2.mask, PRESET_LT);
  applyPreset(kSide1, scan1.cur);
  applyPreset(kSide2, scan2.cur);
  kSide1.rxBoost = setRxBoost1;
  kSide2.rxBoost = setRxBoost2;

  pinMode(SW1_TX, OUTPUT);
  pinMode(SW1_RX, OUTPUT);
  pinMode(SW2_TX, OUTPUT);
  digitalWrite(SW1_TX, LOW);
  digitalWrite(SW1_RX, LOW);
  digitalWrite(SW2_TX, LOW);

  radioSPI.begin(LORA_SCK, LORA_MISO, LORA_MOSI, R1_CS);

  char lbl1[28], lbl2[28];
  snprintf(lbl1, sizeof(lbl1), "R1 %s ", kSide1.preset);
  snprintf(lbl2, sizeof(lbl2), "R2 %s ", kSide2.preset);
  bool ok1 = beginRadio(radio1, kSide1, lbl1, false);
  bool ok2 = beginRadio(radio2, kSide2, lbl2, false);
  if (!ok1 || !ok2) {
    Serial.println(F("HALT: a radio failed to init. Note the code above, "
                     "power-cycle, and report back."));
    while (true) {
      delay(1000);
    }
  }

  radio1.setIrqAction(onRx1);
  radio2.setIrqAction(onRx2);

  led.begin();
  led.setBrightness(48);  // clearly visible, not desk-blinding
  led.clear();
  led.show();
  ledQueueEvent(led.Color(255, 255, 255), 1);  // boot: LED alive
  Serial.println(F("LED: 1 blink = Radio 1, 2 blinks = Radio 2; green = RX."));

  startRx(radio1, femRx1, "R1");
  startRx(radio2, femRx2, "R2");
  scan1.dwellEndMs = millis() + (uint32_t)dwellSec * 1000UL;
  scan2.dwellEndMs = millis() + (uint32_t)dwellSec * 1000UL;

  for (int s = 0; s < 2; s++) {
    ScanState &sc = (s == 0) ? scan1 : scan2;
    SideConfig &cfg = (s == 0) ? kSide1 : kSide2;
    int n = 0;
    for (uint8_t i = 0; i < NUM_PRESETS; i++)
      if (sc.mask & (1u << i)) n++;
    Serial.print(cfg.label);
    Serial.print(F(" scanning "));
    Serial.print(n);
    Serial.print(F(" preset(s), starting on "));
    Serial.print(cfg.preset);
    Serial.print(F(" — dwell "));
    Serial.print(dwellSec);
    Serial.print(F(" s, hold "));
    Serial.print(holdSec);
    Serial.print(F(" s (cap "));
    Serial.print(maxHoldSec);
    Serial.println(F(" s)."));
  }
  Serial.println(F("Send s for stats, w to set WiFi, h for help."));

  if (wifiSsid.length() > 0) {
    Serial.print(F("WiFi: connecting to "));
    Serial.println(wifiSsid);
    wifiBegin();
  } else {
    Serial.println(F("WiFi: not configured — press w to set the "
                     "dashboard credentials, or provision via Improv."));
  }
  lastStatsMs = millis();
}

void loop()
{
  dlService();
  improvService();
  // Drain RX through the Improv parser; non-Improv bytes reach the
  // command/'w'-prompt handler unchanged. Budget keeps a serial
  // flood from starving the radios.
  for (int budget = 128; budget > 0 && Serial.available(); budget--)
    improvFeed((uint8_t)Serial.read());
  if (flag1) {
    flag1 = false;
    handleRx(radio1, kSide1, c1, "R1", 1);
  }
  if (flag2) {
    flag2 = false;
    handleRx(radio2, kSide2, c2, "R2", 2);
  }

  ledService();
  scanService(1);
  scanService(2);
  wifiService();
  noiseService();

  if (rebootDueMs && (int32_t)(millis() - rebootDueMs) >= 0) {
    Serial.println(F("Rebooting..."));
    Serial.flush();
    ESP.restart();
  }

  if (millis() - lastStatsMs > 60000) {
    lastStatsMs = millis();
    printStats();
  }
  delay(5);
}
