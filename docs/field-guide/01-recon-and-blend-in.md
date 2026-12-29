# 1. Recon and blending in

**What the agent does.** It maps every host name and path that answers from the internet, including staging, authoring,
UAT and partner sites. It then sends its traffic from residential and mobile addresses inside the target's own country,
so that "home country only" rules let it through.

**Evidence.** Seen in an investigation whose logs we re-read for this guide. The advisory adds the use of infostealer
logs and certificate transparency to find the hosts.

**ATT&CK.** T1595.002 Vulnerability Scanning · T1590 Gather Victim Network Information · T1090 Proxy

## What each sensor sees

| Sensor | What it records | What it misses |
|---|---|---|
| EDR | Little: the requests are handled by the web tier, and an EDR on a web server rarely records individual requests. | Everything at this stage. |
| Firewall, flow logs | Inbound connections, if kept. | Which page was asked for. |
| WAF, load balancer | The requests that matched a rule: scanner signatures, traversal, file probes. | Requests that matched no rule. Many gateways log only what they act on, so traffic that a skip or allow rule passed leaves no gateway record at all. |
| Web server | Every request line, status, size and time. | The client address, when the server sits behind a gateway and does not log the forwarded-for header. |
| Identity | Log-in attempts on every site that has one. | The link between attempts on different sites. |

## The machine-speed tell

- Two address pools working together: a small block abroad and a few dozen in-country residential addresses. The
  in-country pool carried most of the traffic, because that is the traffic the gateway trusted.
- Staging, production and authoring sites probed within minutes of one another, with the same paths.
- Back-office log-in attempts within about an hour of the first request.
- Background scanning every day for weeks before, from other sources. It hides the start of the real attack. Do not
  assume the noisy scanner of last week is the same actor, or that it is not.

## Hunt

1. **Join the gateway log with the web server log.** Every web server request with no gateway record passed without
   inspection. In our investigation this one join found the injection that the gateway never saw.
2. List every WAF exclusion, skip rule and geography allow rule, and the volume of traffic that passed through each one
   in the last 30 days.
3. Alert on any internet traffic to a host whose name says staging, test, uat, dev, preview or author.
4. Per path and hour, count distinct client addresses and distinct countries. A path that is suddenly asked for from
   many in-country residential addresses is a lead.

## Indicators in this feed

Addresses `ip-01` to `ip-17` (relays and WAF-bypass scanners), and the encoded-traversal pattern `rx-03`.

## What to change

Take non-production off the internet. Inspect domestic traffic the same way as foreign traffic. Make the web server log
the client address it was given by your own proxies, and keep the gateway's full access log, not only its firewall log.
