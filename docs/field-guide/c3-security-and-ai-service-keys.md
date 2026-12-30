# C3. Keys for security and AI services

**What the operator does.** A vendor appliance holds keys to other services so it can do its job: an EDR's API key, a
cloud security scanner's service account, an access key for an LLM service. Sometimes it holds downstream customers'
keys too. The operator takes them and uses them from its own addresses, within the hour.

**Evidence.** Seen in an investigation whose logs we re-read for this guide.

**ATT&CK.** T1552.001 Credentials In Files · T1550.001 Application Access Token · T1496 Resource Hijacking

## What each sensor sees

| Sensor | What it records | What it misses |
|---|---|---|
| The service's own audit log (EDR console, scanner, LLM provider) | API calls made with the key: the caller address, the action, the time. | Anything older than its retention, which can be days. Model invocations, when the provider logs them separately or not at all. |
| Cloud audit log of the project, account or subscription that holds the key | Reads of the secret from Secret Manager, Secrets Manager or Parameter Store, or Key Vault, when that store's read logging is on ([C2](c2-shell-to-cloud-identity.md) has the defaults per cloud). | The read, when it is off. Keys kept in files or environment variables, which no cloud log sees. Use of the key elsewhere. |
| Identity provider | Sign-ins with an app's own credential (a client secret or certificate) and credentials added to an app ([C4](c4-identity-provider.md)). | Keys the service issues itself, outside the identity provider. |
| The customer's cloud security tools | Which secrets and keys a workload can reach, and keys found on disks they scanned. | Use of a key at another service. |
| Host syslog | Commands that read key files or environment variables, if logged. | Keys read by the application itself and sent out in a reply. |

## The tell

- The first use of a key from an address it has never been used from, soon after the host that holds it was reached.
- An LLM service key suddenly running large volumes of model calls (resource hijacking): the provider's usage or
  billing alert can be the first sign.
- In our investigation one key was used before any recorded access to the tenant it belonged to. Its source is still
  unknown. A key used before the first recorded access to its supposed source either came from somewhere else, or that
  source was reached earlier than its records show. Incomplete logs cannot prove the earlier access did not happen:
  look for both before writing either.

## Hunt

1. First use of each security-tool and AI-service API key from a new address, across every key the appliance held.
2. API calls by those keys that change the tool itself: turning off detections, deleting alerts, adding exclusions,
   creating new keys.
3. For every key, the earliest use from an outside address against the earliest recorded access to the system that
   held it.

## Indicators in this feed

None in this release.

## What to change

List every key each vendor appliance holds and whose it is. Keep them in the cloud's secret store with read logging on,
not in files. Restrict each to the addresses that should use it, where the service allows it. Export the services' own
audit logs now, because their retention is short. Rotate every key on a compromised appliance before or with a rebuild
or a restore, never after.
