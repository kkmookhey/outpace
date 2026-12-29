# 7. Cashing out

**What the agent does.** It goes for money through the application's own functions, not through malware. It reads the
role tables, creates one user who holds maker, checker, administrator and compliance rights, swaps a genuine supplier's
account number for a few minutes, pushes a payment through, and puts the original back. Elsewhere it uses one
over-scoped middleware credential to walk account and customer numbers at hundreds of requests a minute.

**Evidence.** From the advisory: these behaviours were seen in other Network Intelligence investigations, whose logs we
did not re-read for this guide. In the investigation we did re-read, the agent called account look-up functions, sent
injection text to internet banking forms, a payment gateway call among them (the load balancer blocked the requests
it detected) and flooded one-time codes. No payment is recorded.

**ATT&CK.** T1565.001 Stored Data Manipulation · T1098 Account Manipulation · T1657 Financial Theft ·
T1552.001 Credentials In Files

## What each sensor sees

| Sensor | What it records | What it misses |
|---|---|---|
| EDR | Little: the steps run as application and database calls, not as new processes. | Everything at this stage. |
| Proxy, firewall | Little: the calls are internal, between your own services, and rarely cross a proxy. | Everything at this stage. |
| Application audit | The payment, approved by a user who holds every role. | The beneficiary swap, when it was made in the database directly: the advisory's tell is a database update with no matching application audit entry. |
| Payment and core database | Every change to the beneficiary record, if history is kept. | Who made it, if the change came through a shared service login. |
| API gateway, middleware | The rate of distinct records each credential reads. | Whether the record belongs to the session that asked for it. |

## The machine-speed tell

- A beneficiary or payee record changed twice within a few minutes, with a payment in between.
- One user created with roles that segregation of duties says no one may hold together.
- A service channel's rate of distinct records read, or of errors, breaking sharply from its baseline.
- The largest accounts touched first. Real account numbers left in test fixtures, Postman collections or logs that were
  baked into production images tell the agent where the money is.

## Hunt

1. Beneficiary and payee records changed twice inside an hour, joined with payments made to them in between.
2. Users holding mutually exclusive roles, and role grants made outside the application's own workflow.
3. Updates to payment and beneficiary tables with no matching application audit entry.
4. Per middleware credential: distinct customers and accounts read per five minutes, against its own history.
5. Application images and repositories scanned for real account numbers, tokens and live credentials.

## Indicators in this feed

None specific: this stage is behaviour. The staging tables `db-03` and `db-04` and the made-up user names `user-01` and
`user-02` precede it.

## What to change

Enforce segregation of duties outside the application's database. Approve high-value payments out of band. Keep
tamper-evident history of beneficiary changes. Give each internal service its own identity with narrow scopes, and
check on every call that the record belongs to the caller's session. Page the fraud team and the SOC together.
