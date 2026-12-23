# Build and platform notes

The repository currently contains the Python desktop source. Windows and Linux executables supplied separately by the author are not included in this source-only documentation change.

## Source execution

Install a supported Python 3 release with Tkinter, then run:

```bash
python -m pip install scapy
python netprobe-v2.py
```

Scapy is optional in the source. ARP and raw ICMP capabilities depend on platform support, privileges, and (on Windows) a compatible packet-capture driver. The application can still use its TCP reachability fallback without Scapy.

## Reproducible packaging

A future release should record:
- Exact Python and dependency versions.
- Operating-system version and architecture.
- Packaging command and PyInstaller version, if PyInstaller is used.
- Whether Scapy and its platform packet driver are bundled or expected to be installed separately.
- SHA-256 checksum for each executable.
- A smoke-test record for launch, scan, and report export on a clean VM.

Do not describe a binary as reproducible or production-ready until those checks have been completed.
