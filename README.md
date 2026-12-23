# NetProbe

NetProbe is a locally run desktop utility for network and port discovery. Scanning is performed by the application on the computer where it is launched; this repository does not provide a hosted scanning service or website-based scan execution.

## Current source baseline

- **Primary desktop source:** `netprobe-v2.py`
- **Interface:** Python Tkinter
- **Optional packet features:** Scapy for ARP discovery and ICMP probing
- **Scan methods:** ARP host discovery, ICMP/TCP reachability checks, TCP connect scans, and UDP probes
- **Reports:** HTML dashboard, JSON, and CSV (as implemented by the source)

The source is retained as an exploratory utility. It has not yet undergone a complete cross-platform functional, security, or performance validation. Do not interpret a scan result as a definitive statement that a service is absent: filtering, timeouts, host firewalls, and network conditions can affect observations. In particular, a UDP timeout is ambiguous and is represented as `open|filtered`.

## Requirements

- Python 3.10 or later is a suggested starting point; the exact supported version has not yet been formally pinned.
- Tkinter (often provided by the operating-system Python package).
- Scapy is optional. Without it, ARP scanning is unavailable and the ICMP helper uses TCP reachability fallbacks.
- Packet capture / raw-packet features may require elevated privileges and platform-specific packet-driver support.

Install the optional Python dependency:

```bash
python -m pip install scapy
```

Run from source:

```bash
python netprobe-v2.py
```

## Use responsibly

Only scan systems and networks for which you have explicit authorisation. Start with narrow targets and conservative port ranges. Network discovery and port probing can trigger security monitoring or disrupt fragile systems. Obtain written approval and follow the target organisation's rules of engagement.

## Repository layout

```
netprobe-v2.py       Primary Tkinter desktop source
docs/                Usage, build and security notes
```

## Platform builds

The Windows and Linux executables are distributed separately from the source repository because they are large binary build artifacts. No binary release is published from this documentation update. When a release is prepared, publish versioned assets with SHA-256 checksums and build metadata.

## Licence

No open-source licence is currently granted by this repository. Public visibility on GitHub does not itself grant permission to reuse, modify, or redistribute the code. A licence can be added once the author selects one.
