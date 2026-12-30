# Network Security: what is read, what the rules mean, and the port-check limits

## What is read (always read-only, local only)

| Item | Source | Notes |
|---|---|---|
| Adapters, IP addresses, up/down, speed | `psutil.net_if_addrs` / `net_if_stats` | Gateway, DNS servers and hardware (MAC) addresses are **not** read in this version. |
| Connections and listening ports | `psutil.net_connections` | A snapshot of this computer's own table, with the owning process name when Windows shares it. Shown as `(unknown)` otherwise; never guessed. Up to 2000 are shown, 500 are stored (flagged ones first). |

Nothing is sent anywhere. There are **no online reputation or IP lookups**: a remote address is never checked against an internet service.

## Suspicious-connection rules (all offline, all labelled "Potential")

A finding is a lead to check, not proof. Each states evidence, confidence, limitations and advice. CyberGuard never blocks or closes anything.

| Rule | Triggers when | Severity | Confidence |
|---|---|---|---|
| Sensitive service listening | A TCP port from the table below is listening on all interfaces or a non-loopback address | see table | Low-Medium |
| Backdoor default ports | An established connection to a **public** address on port 4444, 31337 or 12345 | Medium | Low |
| Cleartext protocol | An established connection to a public address on port 23 (Telnet) or 21 (FTP) | Low | Medium |
| One program, many remotes | One process has established connections to 50 or more different public addresses | Low | Low |
| Many pending attempts | 20 or more connections in the "Syn sent" state | Low | Low |
| Unidentified owner | An established connection to a public address whose process name Windows would not share | Info | Low |

Sensitive listening ports: Telnet 23 (High); FTP 21, RDP 3389, VNC 5900, SQL Server 1433, MySQL 3306, PostgreSQL 5432, MongoDB 27017, Redis 6379 (Medium);
WinRM 5985/5986 (Low); Windows RPC 135, NetBIOS 139, SMB 445 (**Info** only, because they are normal on most Windows PCs).
Listeners bound only to loopback (127.0.0.1, ::1) are never flagged. Private and local remote addresses are never treated as suspicious.

Limitations: a listening port does not mean it is reachable from the internet (router and firewall may block it); port numbers are only hints because legitimate software also uses them; counts are for one moment.

## Port check ("authorized scan")

Hard limits, enforced in code and covered by automated tests:

* **One target only**: an IP address, or a name that resolves only to addresses in the allow-list below. Lists, ranges, wildcards and CIDR blocks are refused.
* **Allow-list**: 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, ::1, fc00::/7, fe80::/10. Everything else (public addresses, broadcast, multicast, "this network", carrier-grade NAT, documentation ranges) is refused. A name that resolves to even one address outside the list is refused.
* At most **100 ports** per check, **20 at a time**, **3 seconds** per port, with a Cancel button that stops new attempts and returns at once.
  (On Windows 11 a refused connection to a closed port is reported only after about 2 seconds - measured 2.05 s - so a 1-second wait showed every closed port as "no answer". A full 100-port check takes at most about 15 seconds.)
* The user must tick the statement "I own this computer or network, or I have permission to test it." The window disables the button until then, and the service refuses to run without it.
* **TCP connect only**: no raw packets, no banner grabbing, no data is read from the port, no logins and no exploits.
* Results: **open** (connection succeeded), **closed** (refused), **no answer** (firewall or timeout). A firewall can hide a port that is in use.
* Open ports produce findings: a short list of sensitive ports uses the severities above (confidence High that the port answered); other open ports are Info.

Name resolution uses the computer's normal resolver and so may contact your local DNS server, but only the typed name is looked up. Use an IP address to avoid this.
IPv6 link-local targets may need a scope that CyberGuard does not accept, so scanning them can show "no answer".

## Storage

A network assessment is one `assessments` row (type "Network Assessment") with one `network_scans` row and the connection rows in `network_observations`
(`observation` is a small JSON text holding the local endpoint and the rule note). A port check is an `assessments` row (type "Port Scan") with its `network_scans` row, the ports in `network_observations`, and findings.
Both are saved in a single transaction. **Clear assessment history** removes them.
