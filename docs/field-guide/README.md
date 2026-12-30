# What a machine-speed intrusion looks like in your logs

A field guide for incident responders and detection engineers. It follows an AI-orchestrated intrusion one stage at a time,
and for each stage says what an EDR, a proxy or DNS resolver, a WAF or load balancer, the application's own logs and the
database would record, and what each of them misses.

It is written from Network Intelligence's investigations of intrusions driven by ARTEX-style agent frameworks in late
2026. Nothing in it identifies a client: system names are generic, and counts and times are rounded or given as ranges.
Each page says whether its evidence comes from an investigation whose logs we re-read for this guide, only from our
published advisory, or from the providers' documentation.

Stages 1 to 8 follow intrusions into a bank's own systems. A second, shorter track, C1 to C4, follows an intrusion
through a vendor's cloud-hosted appliance into cloud identities, the keys the appliance held and the identity provider.
The cloud track's tempo shows scripted fan-out; nothing in its evidence shows an AI agent, and its pages say "the
operator". It was seen on Google Cloud; each page maps the same step to AWS and Azure, and C4 to Entra ID, Google
Workspace and Okta, from the providers' documentation.

## The one thing to take away

**Most of the intrusion happens where the EDR is not looking.** The agent reaches the data through the web tier, the application's
own functions, internal APIs and the database's own features. In the investigations behind this guide, the EDR raised
its first high-severity incident some hours after a database server began running commands for the agent. By then the
agent had been at work for more than three days: it had called account look-up functions that return customer data,
flooded one-time codes, and made its database login an administrator. Every earlier
stage was in the WAF, load balancer, application and database logs, which nobody was watching at machine speed.

## A note on "the agent"

These pages call the operator "the agent" for short. That the activity was orchestrated by an AI agent framework rests
on our advisory and the public reporting it cites, together with the tempo, the breadth and the framework's markers in
the evidence. No single log line shows it, and request rate or parallel activity alone does not prove it. Where a page
says "the agent did X", read "the operator did X".

## Before you act on a hunt

Investigate read-only by default. Steps marked ⚠ change something or touch live systems: uploading test files,
replaying calls, testing an isolation, blocking, deleting, cleaning database objects. Run them only with the incident
commander's approval, a defined scope, a test plan and a way back. Urgent containment can come before collection: if a
server must be isolated now, isolate it, and record what evidence that cost.

## Who sees what

● records the stage well · ◐ records part of it, or records it only when configured to · ○ records little or nothing

These marks describe the deployments we investigated; C4's come from the providers' documentation. What a sensor records depends on where it runs and how it is
configured: an EDR with database telemetry, or a proxy that logs allowed traffic, will see more.

| Stage | EDR | Proxy, DNS, firewall | WAF, load balancer | Web, app and host logs | Database | Identity and OTP | Cloud audit log |
|---|---|---|---|---|---|---|---|
| [1. Recon and blending in](01-recon-and-blend-in.md) | ○ | ◐ | ● | ◐ | ○ | ◐ | ○ |
| [2. Breaking in](02-break-in.md) | ○ | ○ | ◐ | ● | ◐ | ○ | ○ |
| [3. Identities, lockouts and one-time codes](03-identity-and-otp.md) | ○ | ○ | ◐ | ● | ◐ | ● | ○ |
| [4. Abusing the application's own functions](04-application-abuse.md) | ○ | ◐ | ◐ | ● | ◐ | ○ | ○ |
| [5. Owning the database](05-database-foothold.md) | ◐ | ○ | ○ | ◐ | ● | ○ | ○ |
| [6. The egress ladder](06-egress-ladder.md) | ● | ● | ○ | ○ | ◐ | ○ | ○ |
| [7. Cashing out](07-cash-out.md) | ○ | ○ | ○ | ◐ | ● | ◐ | ○ |
| [8. Burying the evidence and surviving containment](08-anti-forensics-and-containment.md) | ● | ◐ | ◐ | ◐ | ◐ | ○ | ◐ |
| [C1. Vendor appliance break-in and tenant fan-out](c1-vendor-appliance-fan-out.md) | ○ | ◐ | ◐ | ◐ | ○ | ○ | ○ |
| [C2. From shell to cloud identity](c2-shell-to-cloud-identity.md) | ○ | ○ | ○ | ◐ | ○ | ◐ | ◐ |
| [C3. Keys for security and AI services](c3-security-and-ai-service-keys.md) | ○ | ○ | ○ | ◐ | ○ | ◐ | ◐ |
| [C4. The identity provider](c4-identity-provider.md) | ○ | ○ | ○ | ○ | ○ | ● | ◐ |

The cloud audit log records calls to the cloud's own APIs (the control plane), not traffic to the applications that
run there. Its data-access records, which hold secret reads and token minting, are off by default on most clouds. For
C3, the identity column means the security and AI services' own audit logs. For C4 it means the identity provider's
sign-in and audit logs, which are ● only for as long as the provider keeps them: 7 to 30 days on Entra unless
exported.

The customer's cloud security tools (Wiz, Prisma Cloud, Defender for Cloud, GuardDuty and Security Hub, Security
Command Center) are not a column: they read these same logs and the current configuration. They answer fast what
exists, what can reach what, and what they alerted on. They are not the record of what happened, and they show the
configuration as it is now, not as it was. `log-sources.md` in the `dfir-investigation` skill says what to ask each
for.

In stages 1 to 8 the EDR column fills in only from stage 5, when the agent starts operating-system commands. Stages 1 to 4 are where an
intrusion can be stopped cheaply, and they live in logs that most security operations centres sample, keep for a few
days, or never collect.

## What "machine speed" looks like

The behaviour is old. The tempo is not. Across the investigations:

- **Hours, not weeks, from first probe to a working attack.** Scanning, back-office log-in attempts and a flood of
  one-time-code requests all began within three and a half hours of the first request.
- **Thousands of requests an hour to one function** at the peak, and tens of thousands over a few days, from dozens of
  addresses inside the target's own country.
- **Minutes from privilege to use.** Once a scheduled job made the agent's database login an administrator, the first
  operating-system command followed within ten minutes.
- **A block is feedback, not an end.** Each refusal is soon followed by a variant: a new encoding, a sibling
  endpoint, another address.
- **Many fronts at once.** The agent worked the public website, internet banking, a complaints system and two portal
  services in parallel. A responder who follows one thread sees a fraction of the attack.

## How to use this guide

- To brief a team: read this page and stage 7. For a cloud or vendor-appliance case, C1 to C4.
- To build detections: each page ends with hunts and the [indicators](../../skills/ioc-hunt/indicators/) that apply.
  The hunts are written as logic, not in one vendor's query language. Test them against your own baseline.
- To see the stages joined up into one incident, read the [composite incident report](../sample-report.md).

## What this guide is not

It is not a complete catalogue of what these frameworks can do, and it does not attribute the activity to any actor.
Where a statement rests on an investigation whose logs we did not re-read for this guide, the page says so.
