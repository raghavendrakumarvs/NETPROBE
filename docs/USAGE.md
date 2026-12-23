# NetProbe usage notes

## Before scanning

1. Confirm written authorisation and the approved target scope.
2. Use an IP address, CIDR range, or host target supported by the interface.
3. Begin with a small scope and a limited port selection.
4. Record the scan time, source host, network location, and relevant options when preserving evidence.

## Interpreting results

- **ARP discovery** is limited to the local Layer-2 broadcast domain and requires Scapy plus suitable privileges and interface support.
- **ICMP reachability** can be blocked independently of whether a host is online. The source also attempts TCP connectivity to selected common ports as a fallback; this is not equivalent to an ICMP response.
- **TCP connect scan** reports a successful connection as open. A failed connection can mean closed, filtered, unreachable, or timed out.
- **UDP scan** sends service-oriented or generic probes. A response is evidence of an open service; a timeout is ambiguous and is shown as `open|filtered`.
- **Service labels and risk notes** are heuristics based on port numbers. They do not identify the actual application or establish that a vulnerability exists.

## Output handling

Treat HTML, JSON, and CSV output as potentially sensitive. Reports may disclose internal addressing, exposed services, and host details. Store and share them according to the engagement's evidence-handling requirements.
