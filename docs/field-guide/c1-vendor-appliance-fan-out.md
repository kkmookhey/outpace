# C1. Vendor appliance break-in and tenant fan-out

**What the operator does.** A vendor runs one internet-facing management appliance per customer, each in its own cloud
project. An endpoint on it that needs no log-in, an enrolment or management API, passes a value from the request into
a shell command, and the command runs as root. The operator sends the same request to the edge of one tenant after
another, then works a few of them by hand, one command at a time, through the same endpoint.

**Evidence.** Seen on Google Cloud in an investigation whose logs we re-read for this guide. The AWS and Azure rows
below come from the providers' documentation and our practice, not from that investigation.

**ATT&CK.** T1190 Exploit Public-Facing Application · T1059.004 Unix Shell · T1199 Trusted Relationship

## What each sensor sees

| Sensor | What it records | What it misses |
|---|---|---|
| EDR | Little: vendor appliances often run no agent, and the customer cannot install one. | Everything on the appliance. |
| Cloud load balancer and edge policy | Each request line, the client address, status and the edge's status detail, on backends where logging is on. | The request body, so the injected command. Requests on backends with logging off, and the share a sample rate drops. |
| Host syslog forwarded off the VM | One row per command the shell ran, if command logging is configured. | Commands run in a way the logger does not see. Rows the collector dropped or stored twice. |
| Cloud audit log | Little: the request is application traffic, not a call to the cloud's own APIs. | The whole break-in. It records what the operator does next with the VM's identity ([C2](c2-shell-to-cloud-identity.md)). |
| Flow logs | Connections to and from the VM, sampled and aggregated. | Content, and traffic allowed by an organisation or folder rule the project's own rules do not show. |

## The same logs on each cloud

The edge's request log is the record of the break-in, and on every cloud it is something somebody had to turn on.
Check each cell on the customer's own setup.

| | Google Cloud | AWS | Azure |
|---|---|---|---|
| Edge request log | External Application Load Balancer logging, set per backend service, with a sample rate | ALB access logs (off by default, written to S3); CloudFront standard logs | Application Gateway or Front Door access logs, held only where a diagnostic setting sends them |
| Edge policy decision | Cloud Armor outcome, in the same record, enforced and preview | AWS WAF logs (off by default) | WAF logs on Application Gateway or Front Door (diagnostic setting) |
| Network flows | VPC Flow Logs, per subnet, sampled | VPC Flow Logs | Virtual network or NSG flow logs |
| Command log off the VM | Ops Agent or another forwarder | CloudWatch agent or another forwarder | Azure Monitor Agent or another forwarder |

## The tempo

- On the two tenants worked hardest, several hundred commands each, with a median gap of 11 to 13 seconds between
  them, sustained for six to seven hours.
- Half a dozen other tenants were first touched inside one 90-second window and last touched inside one 40-second
  window.
- One user agent on every request.

That is scripted fan-out with a person or a program choosing each next command. It does not show an AI agent: rate and
synchronized windows alone prove neither way (see [the note on "the agent"](README.md#a-note-on-the-agent)).

## Hunt

1. The same request line (method and path) reaching the edges of many tenants, or many projects, inside two minutes.
2. Requests to management, enrolment or diagnostic paths from addresses that are not the vendor's own.
3. Host rows from a web or API service account that start a shell, `curl`, `wget` or an interpreter.
4. Edge requests with no matching host row, and host rows with no matching request. Say how many of each: a request
   with no row is unrecovered, not absent.
5. Status details such as a client disconnect or a backend timeout on these paths. The edge stopped waiting; the
   command may still have run to completion. Join to the host rows by time interval.

## Indicators in this feed

None in this release.

## What to change

Ask every vendor whose appliance you run for the list of routes it exposes, and which of them answer without a log-in.
Put the appliance's management paths behind an allow-list of the vendor's own addresses. Turn on load-balancer logging
for every backend at a sample rate of one, and forward the appliance's command log off the VM.
