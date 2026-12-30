# C4. The identity provider

**What the operator does.** With a cloud foothold or a stolen credential, the operator turns to the identity provider
(Microsoft Entra ID, Google Workspace, Okta). It signs in as users and as apps. It adds its own secret or certificate to
an app that already has the access it wants, grants an app consent to read mail or files, registers its own MFA
method, adds a federated domain or changes single sign-on trust so it can mint its own sign-ins, and loosens an access
policy. Each of these outlives a password reset.

**Evidence.** General practice and the providers' documentation. This page does not come from an investigation whose
logs we re-read for this guide.

**ATT&CK.** T1078.004 Cloud Accounts · T1098.001 Additional Cloud Credentials · T1556.006 Multi-Factor
Authentication · T1484.002 Trust Modification · T1528 Steal Application Access Token

## The logs, and how long they last

This is the page where retention decides the case. Retention, licence tiers and event names change; check each on
the customer's tenant.

| | Microsoft Entra ID | Google Workspace | Okta |
|---|---|---|---|
| Sign-ins | Four separate logs: interactive user, non-interactive user, service principal, managed identity | Login events (User log events), OAuth token events | System Log (`user.session.start`, `user.authentication.*`) |
| Changes | Audit log: app credentials, consent and permission grants, role membership, domain and federation settings, security info, Conditional Access | Admin log events: roles, users, security and SSO settings | System Log (`application.*`, `user.mfa.*`, `policy.*`, `system.idp.*`) |
| Kept by the provider | Sign-in and audit logs: 7 days on the free tier, 30 days with P1 or P2. Risky sign-ins: 7, 30 or 90 days by tier | About 6 months for most activity reports | 90 days |
| To keep it longer | A diagnostic setting to a workspace or storage account. Exporting sign-in logs needs P1 or higher. Upgrading does not bring back older data | Export through the Reports API, or to Google Cloud logging or BigQuery where the edition allows it | Export or stream to a SIEM |
| How to pull it | Microsoft Graph (`auditLogs/signIns`, `auditLogs/directoryAudits`) or the diagnostic-settings export | Admin SDK Reports API (`activities` for `login`, `token`, `admin`) | System Log API (`/api/v1/logs`) |

## What each sensor sees

| Sensor | What it records | What it misses |
|---|---|---|
| Identity provider sign-in logs | Each token issued: who, which app, from which address (not for Entra managed identities), the result, and on Entra which of the four kinds it was. | Every later use of that token. A stolen session cookie or refresh token used against a service shows up in that service's logs, if anywhere. |
| Identity provider audit log | Changes to users, apps, roles, trust and policies, with who made them. | Changes older than its retention. Changes made inside an app the provider only signs users into. |
| Cloud audit log | What the identity then does in the cloud ([C2](c2-shell-to-cloud-identity.md)). | The sign-in. |
| Mail, file and collaboration audit logs | What a consented app or a signed-in user read or sent, where the service logs reads. | Reads the service does not log, or logs only on a higher licence. |
| EDR, proxy, WAF | Little: this happens between the identity provider and cloud services. | Almost all of it. |
| The customer's identity and cloud security tools | Risk detections (unfamiliar sign-in properties, impossible travel), and which apps hold which permissions today. | The state at the time of the incident, if anything has since changed. Their own look-back limits. |

## The tell

- A service principal or app signing in from an address that is not one of its workload's own. Managed identity
  sign-ins carry no IP address (Microsoft leaves it out because the request starts inside Azure): for those, read the
  target resource's logs and the Activity Log.
- A credential added to an app or service principal outside a change, especially to one that already holds broad
  permissions. On Entra the change shows as two audit entries, one for the application and one for its service
  principal.
- A consent or permission grant to an app nobody in the organisation recognises, soon after a user signed in from a
  new address.
- An MFA method registered, or all methods reset, shortly before a sign-in from a new address or country.
- A new or changed federated domain or identity provider, or a changed SSO certificate. Treat it as a way to sign in as
  anyone until proved otherwise.
- An access policy switched to report-only or given a new exclusion.

## Hunt

1. Non-human identities (service principals, apps) with sign-ins from public addresses that are not their workload's
   own external, NAT or egress addresses.
   `scripts/idp_log_read.py` in the `dfir-investigation` skill counts them for Entra, Okta and Google Workspace
   exports, and counts the audit events below.
2. Every credential added to an app or service principal in the period, with who added it and what the app can reach.
3. Every consent and delegated or application permission granted in the period, and the app's publisher.
4. MFA and sign-in method registrations and resets, joined by user to the next sign-in and its address.
5. Federation, domain and SSO trust changes, and changes to access policies, in the whole retention window, not only
   the suspected period: a change made before the period you are looking at is still in force.
6. Entra sign-in kinds you hold against the four that exist. A missing kind was not exported; it is not evidence that
   nothing happened.

## In the first hour

Export what the provider will delete first, before you analyse anything:

- Entra: all four sign-in logs, the audit log, risky users and risky sign-ins, and the list of apps and service
  principals with their credentials and permission grants as they stand now.
- Google Workspace: login, token and admin activity, and the list of third-party apps with access.
- Okta: the System Log for the whole 90 days.
- The settings that decide what you can see: licence tier, diagnostic settings or streaming targets, and how long each
  is kept.

Pull them read-only, with an account the customer creates for the investigation.

## Indicators in this feed

None in this release.

## What to change

Send the identity provider's logs to a store you control, kept for at least a year, and check that all four Entra
sign-in kinds are in it. Require admin approval for app consent. Alert on credentials added to apps, on federation and
SSO trust changes, and on any non-human identity signing in from an address that is not its own. During an incident,
revoke sessions and refresh tokens as well as resetting passwords, and remove credentials the operator added to apps:
a password reset alone leaves both in place.
