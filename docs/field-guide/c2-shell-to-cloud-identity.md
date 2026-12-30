# C2. From shell to cloud identity

**What the operator does.** From a shell on a VM it asks the instance metadata service for an access token for the
identity the VM runs as. Within minutes that token is in use from the operator's own address, off the VM. With it the
operator lists what the identity can reach, reads the secret store, and looks for a more privileged identity the first
one is allowed to impersonate or assume.

**Evidence.** Seen on Google Cloud in an investigation whose logs we re-read for this guide. The AWS and Azure columns
below come from the providers' documentation and our practice, not from that investigation.

**ATT&CK.** T1552.005 Cloud Instance Metadata API · T1078.004 Cloud Accounts · T1555.006 Cloud Secrets Management
Stores · T1528 Steal Application Access Token

## The same step on each cloud

Defaults change; treat every cell as something to check on the customer's tenant.

| | Google Cloud | AWS | Azure |
|---|---|---|---|
| The VM's identity | Service account | IAM role, through an instance profile | Managed identity (system- or user-assigned) |
| Where the token comes from | Metadata server | Instance metadata service (IMDSv2 needs a session token first; IMDSv1 does not) | Instance metadata service, managed identity token endpoint |
| Is the token request logged? | No | No | Entra records managed identity sign-ins in their own sign-in log (a separate export; needs P1 or higher to export), without an IP address: the request starts inside Azure |
| Control-plane audit log | Cloud Audit Logs, admin activity: on by default | CloudTrail management events: on by default, 90 days in event history; a trail keeps them longer | Activity Log: on by default, kept 90 days; a diagnostic setting keeps it longer |
| Secret reads and other data-plane calls | Data-access audit logs: off by default | Secrets Manager calls, `GetSecretValue` included, are recorded by CloudTrail: read `eventCategory` on the records, and check the trail's selectors, accounts, regions and retention for each service. Object-level data events (S3 reads, Lambda invocations) are off by default | Key Vault and storage resource logs: off until a diagnostic setting sends them somewhere |
| Token use from elsewhere | A service-account principal with a caller address that is not the VM's own internal, external or egress address | A role session's calls from an address that is not the instance's own or its NAT's; GuardDuty has a finding for instance credentials used outside AWS | Calls by the managed identity in the Activity Log or the target resource's logs from an unexpected address. Its Entra sign-ins have no address to compare |
| Impersonation | Token-creator and act-as rights on another service account, granted in IAM policy bindings: read each `SetIamPolicy` request | `sts:AssumeRole` into roles whose trust policy allows it. `iam:PassRole` is a permission with no event of its own: read the call that attached the role | Role assignments on another identity; app credentials added in Entra ([C4](c4-identity-provider.md)) |

## What each sensor sees

| Sensor | What it records | What it misses |
|---|---|---|
| Host syslog or EDR on the VM | The command that called the metadata service, if command logging is on. | The token itself, and what was done with it once it left the VM. |
| Cloud audit log, control plane | Calls that change or list resources, with the principal, the caller address and any delegation or session chain. On by default on all three. | Reads of data, and on Google Cloud and AWS the token request itself. |
| Cloud audit log, data plane | Secret reads, token minting, object reads. | Everything, when it is off, which is the default for most services. Then a secret the identity could read must be treated as exposed. |
| Identity provider | On Azure, managed identity and service principal sign-ins. On every cloud, the human and federated sign-ins that follow ([C4](c4-identity-provider.md)). | Token use against services that do not sign in through it. |
| The customer's cloud security tools | Their own detections (an identity used from outside the cloud is a common one), and the current map of who can reach what. | What their data sources do not hold, anything older than their look-back, and the state at the time of the incident if the configuration has since changed. See `log-sources.md` in the `dfir-investigation` skill. |

## The tell

- A workload identity that normally calls from its VM appears with a caller address that is not the VM's. A VM with an
  external address, or behind a NAT gateway, can call the cloud's APIs from a public address of its own, so match each
  address to the workload's own addresses first; a public address alone does not show a stolen token. Read the caller
  address and the delegation or session chain on every record.
- In our investigation the first off-host use came within minutes of the metadata query on the host.
- Calls that enumerate (list projects or subscriptions, list secrets, read the IAM policy) in a burst, from the outside
  address.

## Hunt

1. Workload identities (service accounts, role sessions, managed identities) with a public caller address, matched
   against each workload's own external, NAT and egress addresses; what is left over is the lead.
   `scripts/cloud_log_read.py` in the `dfir-investigation` skill counts them for Google Cloud, AWS and Azure exports;
   `scripts/idp_log_read.py` does the same for Entra service principal sign-ins (managed identity sign-ins carry no
   address).
2. A token-minting, role-assumption or secret-access call within minutes of a metadata query in the host log.
3. Who can impersonate or assume whom, and what each target can reach. An identity that can become a more privileged
   one puts that identity's whole reach in scope. The customer's cloud security tool usually answers this fastest:
   ask for its attack-path or identity-graph view, read-only.
4. Projects, accounts and subscriptions that hold a target identity but that your team cannot read, such as build and
   deployment projects. Their status is unknown, never isolated.

## Indicators in this feed

None in this release.

## What to change

Turn on data-plane logging for the secret store and the token service before you need it, and keep the control-plane
log longer than the provider's default. Require IMDSv2 on AWS. Give VMs identities with the least reach they need, and
remove impersonation and assume-role rights nobody uses. Keep a list of each workload's own addresses, and alert on any
workload identity used from an address that is not on it.
