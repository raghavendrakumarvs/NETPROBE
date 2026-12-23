# NetProbe

NetProbe is a locally run desktop utility for network and port discovery. Scanning is performed on the computer where the application is launched; it is not a website-hosted scanning service.

## Desktop application

- **Primary source:** `netprobe-v2.py`
- **Interface:** Python Tkinter
- **Scan capabilities:** ARP host discovery, ICMP/TCP reachability checks, TCP connect scans, and UDP probes.
- **Optional packet features:** Scapy enables ARP discovery and raw-packet ICMP functionality where supported.
- **Reports:** HTML dashboard, JSON, and CSV.

## Tested desktop builds

The author has tested the supplied Windows and Linux executables and confirmed that they launch and work.

Download the corresponding build from the [GitHub Releases](https://github.com/raghavendrakumarvs/NETPROBE/releases) page when a release is available. The release should identify platform, architecture, version, build date, and SHA-256 checksum.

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

```
netprobe-v2.py       Primary Tkinter desktop source
docs/                Usage, build and security notes
```

## Project status

NetProbe is a personal, non-commercial utility. The Windows and Linux executables have been tested by the author. This confirmation does not constitute a formal certification or guarantee of compatibility with every operating system, network, or environment.

## Licence

No open-source licence is currently granted by this repository. Public visibility on GitHub does not itself grant permission to reuse, modify, or redistribute the code. A licence can be selected separately.
