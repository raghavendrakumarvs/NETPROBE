# NETPROBE by 0sn1s.in

NETPROBE by 0sn1s.in is a locally run desktop utility for network and port discovery. Scanning is performed on the computer where the application is launched; it is not a website-hosted scanning service.

## Desktop application

- **Brand:** NETPROBE by 0sn1s.in
- **Primary source:** `netprobe-v2.py`
- **Interface:** Python Tkinter
- **Scan capabilities:** ARP host discovery, ICMP/TCP reachability checks, TCP connect scans, and UDP probes.
- **Optional packet features:** Scapy enables ARP discovery and raw-packet ICMP functionality where supported.
- **Reports:** HTML dashboard, JSON, and CSV.
- **Branding:** Master-system NETPROBE app mark in the window and header, 0sn1s.in wordmark in the header, plus reusable SVG assets under `assets/branding/`.

## Desktop builds

The author previously tested the supplied Windows and Linux executables. The branding refresh updates the Python source; new branded executable builds still need to be produced and functionally tested on their respective target operating systems before replacing or publishing those binaries.

Use the [GitHub Releases](https://github.com/raghavendrakumarvs/NETPROBE/releases) page for versioned, validated builds when available.

## Run from source

Python 3 and Tkinter are required. Scapy is optional:

```bash
python -m pip install scapy
python netprobe-v2.py
```

Packet capture and raw-packet features may require elevated privileges and platform-specific packet-driver support. Without Scapy, ARP is unavailable and the ICMP helper uses TCP connectivity fallbacks.

## Interpreting results

A scan result is an observation, not a guarantee that a service is absent or vulnerable. Filtering, host firewalls, timeouts, and network conditions affect results. A UDP timeout is ambiguous and is represented as `open|filtered`.

## Use responsibly

Only scan systems and networks for which you have explicit authorisation. Use approved targets, conservative ranges and concurrency, and follow the engagement's rules of engagement. Generated reports may disclose sensitive network information and should be handled accordingly.

## Repository contents

- `netprobe-v2.py` — primary branded Tkinter desktop source.
- `docs/` — usage, build, security and branding notes.

## Project status

The desktop source branding refresh does not constitute a new binary release or formal certification. Validate builds on each target operating system before distribution.

## Licence

No open-source licence is currently granted by this repository. Public visibility on GitHub does not itself grant permission to reuse, modify, or redistribute the code. A licence can be selected separately.
