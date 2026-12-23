# Network research

Based on one simulated world. Hostnames and addresses change on every range reset.

## Baseline (133,284 Zeek records, Nov 5 to early Nov 12)

Open `network_map.html` in a browser for the interactive map.

- 31 machines: 1 domain controller, 5 servers, 25 workstations.
- All 25 workstations use the same 12 internet services.
- Workstations reach the servers over SMB (445), mostly `SRV-FILE01`.
- Internet visitors only reach `SRV-WEB01`.
- 17 outside addresses first appear on Nov 12, before the attack started. They have no
  recorded DNS lookup, have a median size of 512 bytes sent / 148 received, and are used by
  8 to 25 workstations each. They look like background noise.

## During the attack

Spread, seen as `dce_rpc` connections on port 135:

| Simulated time | From | To |
|---|---|---|
| Nov 12, 22:51 | `QA-WS-612` | `IT-LT-368` |
| Nov 13, 02:06 | `IT-LT-368` | `SRV-FILE01` |
| Nov 13, 07:23 | `SRV-FILE01` | `DC01-1` |

Likely C2 used two addresses that are also normal services: `20.190.159.0`
(`login.microsoftonline.com`) and `104.16.85.20` (`cdn.jsdelivr.net`).

| | Baseline (5,956 connections) | Suspicious (25 connections) |
|---|---|---|
| Sent | 400 to 9,000 bytes | mostly 10,000 to 57,000 bytes |
| Received | at least 807 bytes | always 148 bytes |

Possible second route: Sysmon on `IT-LT-368` shows `svchost.exe` looking up
`raw.githubusercontent.com` and making 6 connections to `140.82.112.3`. Zeek did not record them.

## Reproduce

Needs `starter_kit/.env`. Output goes to `range_data/`, which is git-ignored. The map script also
needs `range_data/hosts.json`, a saved copy of `RangeClient.hosts()`.

    python3 tools/download_logs.py network
    python3 tools/network_map.py
    python3 tools/live.py
