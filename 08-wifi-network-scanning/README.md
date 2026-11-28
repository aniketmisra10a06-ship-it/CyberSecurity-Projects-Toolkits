# 08 · Wi-Fi Network Scanning

A passive Wi-Fi scanner that lists nearby wireless networks (SSID, signal
strength, channel, security type) using your operating system's own Wi-Fi
scanning tools — `nmcli` or `iwlist` on Linux. No monitor mode, packet
injection, or password capture — this is the same visibility your OS's Wi-Fi
picker already has.

## What this project is about

Before you can analyze or secure a wireless network, you need to be able to
see what's around you: which networks exist, how strong their signal is,
what channel they're on (useful for spotting channel congestion), and what
security protocol they advertise (Open, WEP, WPA2, WPA3). This project wraps
your OS's built-in scan command and formats the result as a readable table.

## How it works

1. Tries `nmcli -t -f SSID,SIGNAL,CHAN,SECURITY dev wifi list` first (modern
   NetworkManager-based distros — no root required).
2. Falls back to `sudo iwlist <interface> scan` and parses its text output if
   `nmcli` isn't available.
3. Prints a simple aligned table of the results.

## Setup

Linux only, using tools that ship with most distributions:
```bash
# Usually already installed. If not:
sudo apt install network-manager   # provides nmcli
sudo apt install wireless-tools    # provides iwlist (fallback)
```
No Python dependencies — standard library only.

## Usage

```bash
# Auto-detect via nmcli
python3 src/wifi_scan.py

# Specify an interface explicitly (also used for the iwlist fallback)
python3 src/wifi_scan.py --interface wlan0
```

Example output:
```
SSID                           Signal   Chan   Security
-----------------------------------------------------------------
HomeNetwork_5G                 78       149    WPA2
CoffeeShop-Guest               55       6      Open
<hidden>                       40       11     WPA2
```

## Project structure

```
08-wifi-network-scanning/
├── src/wifi_scan.py
├── README.md
├── SECURITY.md
├── LICENSE
├── CONTRIBUTING.md
├── CODE_OF_CONDUCT.md
└── .gitignore
```

## Learning extensions

- Add macOS (`system_profiler SPAirPortDataType`) and Windows (`netsh wlan
  show networks`) parsers
- Track signal strength over time to find the best spot for a router
- Flag networks still using WEP or Open security as a simple "risk scan"

## License
MIT — see `LICENSE`.
