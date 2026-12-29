# 6. The egress ladder

**What the agent does.** From the server it controls, it tries to reach the internet, one method after another:
out-of-band callback services, direct HTTP to its own servers, raw addresses on port 443, DNS, cloud storage, a
CDN-fronted domain, the internal mail relay, SMB. When everything fails it stops calling out and works in-band, through
the database and the application, fed by inbound requests.

**Evidence.** Seen in an investigation whose logs we re-read for this guide, in which every recorded outbound attempt
from the database server failed. The rungs beyond direct HTTP come from the advisory.

**ATT&CK.** T1071.001 Web Protocols · T1071.004 DNS · T1105 Ingress Tool Transfer · T1048.003 Exfiltration Over
Unencrypted Non-C2 Protocol · T1567.004 Exfiltration Over Webhook · T1090.004 Domain Fronting

## What each sensor sees

| Sensor | What it records | What it misses |
|---|---|---|
| EDR | The command lines (`curl`, `certutil -urlcache`, `nslookup <name> <address>`, PowerShell download cradles) and the connection attempts. | Data that leaves through your own DNS resolver inside a host name. |
| Proxy, secure web gateway | Every blocked request from a server network, if it logs blocks. In the investigation we re-read, these blocks were the clearest early sign of a compromised server. | Traffic that never goes to the proxy: direct DNS, SMB, raw sockets. |
| DNS resolver | Queries for callback services and attacker domains, and host names that carry encoded data. | Lookups made against an outside resolver directly, if port 53 is open. |
| Firewall | Denied connections, with port and destination. | What the connection would have carried. |

## The machine-speed tell

- Hundreds of outbound attempts from one server in a few hours, cycling through methods: a public webhook, the
  attacker's own servers, download-and-run commands.
- Host names with a long run of hex that starts `1f8b08`: the gzip header. A UNC path handed to a database server makes
  it look up the name through your own resolver before SMB is even tried.
- Within minutes, inbound requests to your public site from the very address the server had just tried to reach. The
  agent switched direction.

## Hunt

1. Any blocked outbound request from a database, application or domain-controller network. Treat it as an incident,
   not as noise.
2. DNS queries from database servers for anything outside your own zones.
3. Query names that match the pattern `rx-04`.
4. Outbound TCP 445 and 587 from servers to anything but your own relays and file servers.
5. Inbound requests from any address that one of your servers tried to reach.

## Indicators in this feed

Callback and storage services `svc-01` to `svc-05`, the attacker domain `dom-01` and `dom-02`, addresses `ip-04` to
`ip-10`, the DNS pattern `rx-04`, and the stager `file-09` with its hash `sha-01`.

## What to change

Default-deny egress from server networks, including DNS: only your resolvers may resolve, and they should refuse to look
up outside names for database servers. Filter by host name and SNI, not only by address. Then remember that **an egress
block is not containment.** The agent's next move is in-band (stages 5 and 7).
