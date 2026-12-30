# 8. Burying the evidence and surviving containment

**What the agent does.** After quiet, targeted work it sends a burst of junk that rolls small local logs and takes the
evidence with them. It writes a second web shell with a bland name beside the first one. On Windows it deletes
firewall-platform filters to undo host isolation. And it waits for responders to make one of a handful of mistakes that
hand it back its access.

**Evidence.** Service logs that rolled over on the busiest days were seen in an investigation whose logs we re-read for
this guide; whether that was deliberate was not established. The deliberate log flood, re-entry after isolation, the
second shell and the removal of isolation come from the advisory.

**ATT&CK.** T1070 Indicator Removal · T1505.003 Web Shell · T1562.004 Disable or Modify System Firewall

## What each sensor sees

| Sensor | What it records | What it misses |
|---|---|---|
| EDR | Isolation state, and calls to `FwpmFilterDeleteById0` from unexpected callers. | That isolation no longer holds, unless you test it. |
| WAF, proxy, database | Their own records of the period the local logs lost. Scope from these. | Whatever the local application log alone held. |
| Local application logs | The flood. | The hours before the flood, once the files have rolled. |

## The machine-speed tell

- Hours of quiet, targeted requests, then tens of thousands of Base64 fuzzing requests in under two hours.
- Local logs whose first line is later than the incident began.
- After the first shell is found and removed, a request to a new, short, innocent-looking name in a neighbouring folder.
- After an address is blocked, the same requests from a fresh address against a sibling endpoint.

## Containment traps

| Trap | What goes wrong | Do instead |
|---|---|---|
| Importing an alert export's hashes into the EDR block list | Exports hold the hashes of genuine system binaries. Blocking them takes servers down. | Block only verified implants, such as `sha-01` to `sha-04`. |
| Blocking a CDN's or a cloud provider's ranges | Breaks payment, SaaS and mobile dependencies. | Block the host name and SNI. |
| Blackholing a domestic ISP range | Locks out real customers behind carrier-grade NAT. | Inspect domestic traffic; rate-limit per address, session and device. |
| Blocking at one edge only | Traffic through a cloud WAF or CDN can reach cloud origins without crossing the on-premises firewall. | Block at every edge that sees the client address, then confirm in each one's logs that the hits stopped. |
| Failing over the database first | If the entry point is open and the standby holds the planted objects, the agent is back at once. | Do not fail over until the standby is checked. With the incident commander's approval: close the web route, preserve and then disable the planted jobs, and clean objects and grants on every node before any failover. |
| Restoring a pre-incident snapshot | The snapshot holds the same keys and secrets the attacker already took, so the restore brings back credentials that are known to the attacker. | Rotate every key and secret before or with the restore, never after. |
| Blocking one path with a pattern rule | Sibling endpoints of the same service keep answering. In a cloud case one of them returned success on every code path, its error handler included, so its replies proved nothing. | List every route the service exposes, test each after the rule goes in, and read the handler before trusting its replies. |
| Lifting containment before collecting logs | The local logs that rolled are gone; the off-host copies are all you have. | Collect before you lift containment. If isolation is urgent, isolate first and record what that cost in evidence. Stream logs off the host in real time from now on. |

## Hunt

1. ⚠ After every isolation, with approval, test it: try a connection out from the isolated host to a destination you
   control, and record the test.
2. Compare every web root and upload folder with the deployed release.
3. For every source of local logs, note the first line's time and compare with the start of the incident.

## Indicators in this feed

The firewall-platform helper `sha-03` and its API call `str-01`, the second-shell names `file-03` and `file-04`, and the
MSBuild runner `cmd-01` with its hash `sha-04`.

## What to change

Stream every log off the host as it is written. Write a containment runbook that puts collection first and failover
last, and rehearse it.
