# Google TV Raw-Protocol Remote Control — Full Recreation Prompt

## Goal
Build a minimal Google TV remote control app in Python with two files:
- `remote.py` — raw-protocol CLI (all bytes visible on wire)
- `gui.py` — tkinter GUI that imports remote.py

This is a **learning project**. Do NOT use any high-level remote control libraries.
All protobuf must be hand-encoded/decoded so every byte sent and received is printed.

---

## Dependencies
`requirements.txt`:
```
cryptography>=42.0.0
zeroconf>=0.132.2
```
No protobuf library. No androidtvremote2 library. Stdlib only beyond the above.

---

## Protocol Overview

### Discovery
- Service type: `_androidtvremote2._tcp.local.`
- Library: `zeroconf` (`ServiceBrowser` + `Zeroconf`)
- mDNS properties: `fn` = friendly name, `md` = model
- Scan for 5 seconds, collect `{name, host (IP), model}`

### Pairing — TCP port 6467, mutual TLS
Called the "Google Polo" protocol. Uses protobuf with **varint length prefix** on every message.

Flow (client drives first message, then server drives):
1. TX `PairingRequest`  → OuterMessage { pairing_request (field 10) { service_name="atvremote", client_name="mDNSRemote" } }
2. RX `PairingRequestAck`
3. TX `Options`         → OuterMessage { options (field 20) { input_encodings=[{type=HEXADECIMAL=3, symbol_length=6}], preferred_role=INPUT=1 } }
4. RX `Options`         (server's capabilities — ignore)
5. TX `Configuration`   → OuterMessage { configuration (field 30) { encoding={HEXADECIMAL=3, 6}, client_role=INPUT=1 } }
6. RX `ConfigurationAck` → TV now shows a 6-char hex PIN on screen
7. User types PIN
8. TX `Secret`          → OuterMessage { secret (field 40) { secret=SHA256(...) } }
9. RX `SecretAck`       → paired

Every OuterMessage must be wrapped with: `protocol_version=2` (field 1) + `status=200` (field 2) prepended.

#### Pairing Secret Calculation
```
secret = SHA-256(
    client_RSA_modulus_bytes        +
    0x00 + client_RSA_exponent_bytes +
    server_RSA_modulus_bytes        +
    0x00 + server_RSA_exponent_bytes +
    bytes.fromhex(pin[2:])           ← last 4 hex chars of the 6-char PIN
)
```
- Extract modulus/exponent from DER-encoded X.509 certs using `cryptography` library
- `pin[0:2]` (first byte of PIN as hex) must equal `secret[0]` — if not, warn user of wrong PIN
- PIN is 6 uppercase hex chars (e.g. `A1B2C3`)

### Remote Control — TCP port 6466, mutual TLS
Uses protobuf with **varint length prefix** on every message. Socket stays open persistently.

Handshake on connect:
1. TX `RemoteConfigure` (field 1): `{ code1=622, device_info={ app_name="mDNSRemote", app_version="mDNSRemote", pkg_ver=1, build="1" } }`
2. RX `RemoteConfigure` response — contains device info (parse via `on_configure` callback)
3. TX `RemoteSetActive` (field 2): `{ active=622 }`
4. RX `RemoteSetActive` response

After handshake, TV pushes messages continuously:
- **Field 8** `RemotePingRequest` → must reply with field 9 `RemotePingResponse { val1=1 }`
- **Field 20** `CurrentApp` → `{ 1: { 12: package_name_bytes } }`
- **Field 40** `PowerState` → `{ 1: 1 }` = ON, `{ 1: 0 }` = STANDBY
- **Field 50** `VolumeInfo` → see below

#### RemoteKeyInject (field 10)
```
RemoteKeyInject { key_code=<int>, direction=SHORT=3 }
```
Direction enum: `START_LONG=1`, `END_LONG=2`, `SHORT=3`

#### VolumeInfo (field 50) — important eARC handling
Sub-fields:
- f1 = TV/native max volume (unreliable when amp is on over eARC)
- f2 = TV/native current volume (unreliable when amp is on over eARC)
- f3 = device name (string)
- f4 = ext_flag (1 = external amp connected via eARC/ARC)
- f6 = amp volume max on 0-100 scale (reliable when amp is in standby)
- f7 = amp volume current on 0-100 scale (reliable when amp is in standby)
- f8 = muted (bool)

**CRITICAL eARC logic:**
```python
amp_on = ext_flag and vol_max >= 10
if ext_flag and not amp_on:
    use_max, use_cur = amp_max, amp_cur   # eARC amp OFF: f6/f7 track reliably
else:
    use_max, use_cur = vol_max, vol_cur   # amp ON or TV speakers: use f1/f2
```
- When amp is ON: f1/f2 are stale (stuck). Show volume as blank "—".
- When amp is OFF (standby) but eARC connected: f6/f7 update on VOL+/- presses.
- When TV speakers (ext_flag=0): f1/f2 update on VOL+/- presses.

**IMPORTANT:** The TV only pushes field 50 on fresh connect, NOT when physical remote buttons are pressed. So the GUI must do **optimistic ±1 updates** on VOL+/VOL- keypresses for TV speakers mode.

---

## Android Keycodes (android.view.KeyEvent)
```
back=4, home=3, menu=82, up=19, down=20, left=21, right=22, select/dpad_center=23,
volup=24, voldown=25, mute=164, power=26, sleep=223, wakeup=224,
play=126, pause=127, playpause=85, next=87, prev=88, stop=86
```

---

## Hand-Encoded Protobuf

Wire types: `0=varint`, `2=length-delimited`
Tag byte = `(field_number << 3) | wire_type`

```python
def _varint(n):
    out = []
    while n > 0x7F:
        out.append((n & 0x7F) | 0x80); n >>= 7
    out.append(n & 0x7F)
    return bytes(out)

def pb_uint(field, n):   return _varint((field << 3) | 0) + _varint(n)
def pb_bytes(field, b):  return _varint((field << 3) | 2) + _varint(len(b)) + b
def pb_str(field, s):    return pb_bytes(field, s.encode())
```

Decoder returns `{field_num: [value, ...]}`:
- Wire type 0 → int value
- Wire type 2 → bytes value
- Wire type 1 → 8-byte raw (64-bit fixed)
- Wire type 5 → 4-byte raw (32-bit fixed)

Message framing (both protocols):
- **Send:** prepend `_varint(len(payload))` then `payload`
- **Recv:** read varint length, then read exactly that many bytes
- Print every TX/RX as hex with a label

---

## TLS / Certificates

```python
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE        # TV uses self-signed cert
ctx.load_cert_chain(certfile, keyfile) # MUST include client cert for mutual TLS
```

Generate a self-signed RSA-2048 cert with `cryptography` library (10 year validity, CN="mDNSRemote").

Cert storage: `<project_dir>/.mdnsremote/<host_ip_with_dots_replaced_by_underscores>/cert.pem` + `key.pem`
Config storage: `<project_dir>/.mdnsremote/devices.json` → `{ "<host_ip>": { "certfile": "...", "keyfile": "..." } }`

---

## remote.py Structure

```
_varint, pb_uint, pb_bytes, pb_str, pb_decode, outer()
_polo_secret(client_cert_der, server_cert_der, pin) → bytes
_generate_cert(certfile, keyfile)
_tls_ctx(certfile, keyfile) → ssl.SSLContext
_recvall(s, n) → bytes
_recv_varint(s) → int
_send(s, data, label)         # prints TX hex
_recv(s, label) → bytes       # prints RX hex
_connect(host, on_configure=None) → ssl.SSLSocket
_send_key(s, keycode, label)
cmd_pair(host)
cmd_send(host, keycode, label)
cmd_shell(host)               # interactive loop with background ping handler thread
cmd_discover() → list[dict]
_load_cfg(), _save_cfg(cfg)
main()                        # argparse: discover / pair / send / shell / keys
```

`on_configure` in `_connect`: an optional `callable(bytes)` called with the raw
`RemoteConfigure` response bytes immediately — before the recv loop starts —
so the GUI can parse device info from the handshake.

---

## gui.py Structure

Single class `RemoteApp(tk.Tk)`.

### Layout
- Top bar: connection status dot (●) + status text + "Device:" label + `ttk.Combobox` (right-aligned)
- Left column: button grid
- Right column: info panel

### Button Grid (label, key_alias, row, col)
```
("⏻ Power", "power",     0, 1)
("▲",        "up",        1, 1)
("◀",        "left",      2, 0)
("  OK  ",   "select",    2, 1)
("▶",        "right",     2, 2)
("▼",        "down",      3, 1)
("⌂",        "home",      4, 0)
("← Back",   "back",      4, 1)
("☰",        "menu",      4, 2)
("VOL +",    "volup",     5, 0)
("🔇 Mute",  "mute",      5, 1)
("VOL −",    "voldown",   5, 2)
("⏮",        "prev",      6, 0)
("⏯",        "playpause", 6, 1)
("⏭",        "next",      6, 2)
```
Power button = dark red bg. Select/OK = red bg. Others = dark blue bg.

### Info Panel Sections
1. **DEVICE**: Model, Vendor, Version, Service (last segment of package name)
2. **POWER**: State (ON=green, STANDBY=amber)
3. **VOLUME**: canvas bar + Level text + Device name + Output mode
4. **CURRENT APP**: Name (friendly) + Package
5. **MESSAGES**: scrolling `tk.Text` log of raw field data (last 200 lines, monospace)

### StringVars
`model, vendor, version, svc_pkg, power, vol_txt, vol_dev, audio_out, app, app_pkg`

### Volume Canvas
`tk.Canvas(height=14, width=160)` — draws two rectangles (background + filled portion).
- Filled colour: `#4caf50` (green) normally, `#ff9800` (amber) when muted
- Background: `#2a2a4a`

### Colour Scheme (dark theme)
```
BG="#1a1a2e", PANEL_BG="#0f1923", BTN_BG="#16213e", BTN_FG="#e0e0e0"
BTN_ACT="#0f3460", OK_BG="#e94560", POWER_BG="#8b0000", DIV="#2a2a4a"
LABEL_FG="#7a8fa6", VALUE_FG="#e0e0e0", GREEN="#4caf50", RED="#e94560"
AMBER="#ff9800", VOL_FILL="#4caf50", VOL_EMPTY="#2a2a4a"
```

### Threading / Safety
- Background `_recv_loop` thread reads TV messages continuously
- `self._lock` (threading.Lock) guards all socket writes
- All UI updates via `self.after(0, lambda: ...)` — never touch tkinter from background thread
- `self._stop` (threading.Event) signals recv loop to exit

### Device Dropdown (Combobox)
- Populated from `remote._load_cfg().keys()` on startup
- On selection change (`<<ComboboxSelected>>`): disconnect, reset all state/StringVars, reconnect to new host

### Power Button Special Behaviour
- If `self._v["power"].get() == "STANDBY"`: spawn `_wake_bg` thread
  - Try to reconnect if socket is None (TV drops connection in standby)
  - Send `KEYCODE_WAKEUP=224`
  - Start new `_recv_loop` thread on reconnected socket
- Otherwise: send `KEYCODE_POWER=26` normally

### Optimistic Volume Update (in `_press`)
Only active when using TV speakers (not eARC):
```python
v = self._vol_state
if not v["ext"] and v["max"] > 0:
    if key == "volup":   v["cur"] = min(v["cur"] + 1, v["max"]); self._redraw_volume()
    elif key == "voldown": v["cur"] = max(v["cur"] - 1, 0);      self._redraw_volume()
```

### `_vol_state` dict
```python
{"cur": 0, "max": 0, "dev": "—", "ext": 0, "amp_on": False, "mute": False}
```

### App Name Lookup
```python
APP_NAMES = {
    "com.google.android.apps.tv.launcherx": "Home (Launcher)",
    "com.google.android.tvlauncher":        "Home (Launcher)",
    "com.netflix.ninja":                    "Netflix",
    "com.netflix.mediaclient":              "Netflix",
    "com.google.android.youtube.tv":        "YouTube",
    "com.amazon.amazonvideo.livingroom":    "Prime Video",
    "com.disney.disneyplus":               "Disney+",
    "com.spotify.tv.android":              "Spotify",
    "com.plexapp.android":                 "Plex",
    "com.google.android.apps.tv.horizon":  "Google TV",
    "com.android.tv.settings":             "Settings",
}
```

---

## Known Limitations / Gotchas

1. **TV must be discoverable/on for initial pair** — cannot pair with standby TV.
2. **Volume not pushed on button press** — TV only sends field 50 on fresh connect, not when TV remote is used. Only fix is optimistic UI update for TV speakers. eARC amp ON volume is fundamentally untrackable this way.
3. **eARC amp ON = blank volume** — f1/f2 freeze when amp is powered on. Show "—" and note "Amp ON (eARC/ARC)".
4. **Cannot wake TV from off** — TCP connection fails when TV is fully off. `KEYCODE_WAKEUP` only works during soft standby while socket stays alive. Wake-on-LAN would be needed for full power-off.
5. **varint length prefix** — NOT a fixed 4-byte prefix. Both port 6467 and 6466 use protobuf varint framing.
6. **Mutual TLS required** — TV rejects connection with `TLSV13_ALERT_CERTIFICATE_REQUIRED` if client cert is not loaded. `ctx.load_cert_chain(certfile, keyfile)` is mandatory.
7. **configure response consumed before recv loop** — use `on_configure` callback in `_connect()` so GUI can parse device info from the handshake before the background recv loop starts.
8. **Ping must be answered** — TV will close connection if `RemotePingRequest` (field 8) is not answered with `RemotePingResponse` (field 9) within a few seconds.

---

## File / Directory Layout
```
<project_dir>/
    remote.py
    gui.py
    requirements.txt
    .mdnsremote/
        devices.json
        <host_ip_with_dots_replaced_by_underscores>/
            cert.pem
            key.pem
```

---

## CLI Usage
```
python remote.py discover
python remote.py pair [--host IP]
python remote.py send <key> [--host IP]
python remote.py shell [--host IP]
python remote.py keys
python gui.py
```
