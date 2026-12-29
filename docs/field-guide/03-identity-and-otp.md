# 3. Identities, lockouts and one-time codes

**What the agent does.** It learns the lockout threshold with made-up user names, then tries real identifiers just
under it from many addresses. It calls one-time-code (OTP) functions at machine speed, asks for password resets, and
walks account look-up functions by customer number.

**Evidence.** Seen in an investigation whose logs we re-read for this guide. The advisory adds reading one-time codes
from the messaging database, and the made-up user names and staging tables listed below.

**ATT&CK.** T1201 Password Policy Discovery · T1110.003 Password Spraying · T1110.004 Credential Stuffing ·
T1087 Account Discovery

## What each sensor sees

| Sensor | What it records | What it misses |
|---|---|---|
| EDR | Little: the activity is in the application and identity services. | Everything at this stage. |
| WAF, load balancer | The requests a brute-force or injection signature flagged. | Whether a log-in that passed succeeded: in our investigation the load balancer held no reply code for most of the log-in requests it passed. |
| Application | Log-in results, reset requests, OTP requests, look-ups, if it logs them. | The caller. Two portal services in our investigation did not record who called them, so attack and genuine use could not be told apart. |
| OTP service | Every code created. This was the fullest record we had. | Whether the code was then used, unless the verify step is logged too. |

## The machine-speed tell

- Tens of thousands of codes created over a few days, thousands in the busiest hour, with no matching rise in
  completed log-ins or payments.
- Thousands of replies of the form "server error, code created". The caller saw a failure; the side effect happened.
  Status codes do not tell you what a function did.
- Log-in waves of several hundred requests from dozens of addresses in dozens of countries, in ten to twenty minutes.
- Back-office password resets accepted in their hundreds. Each one takes effect only if the e-mailed link is used, so
  the question is whether any link was.

## Hunt

1. Per channel and hour: codes created divided by codes verified. Alert when it breaks from its baseline.
2. Per session or token: distinct customer or account numbers read. The advisory's starting threshold is more than 15
   in five minutes for one customer session. Treat a shared service channel differently: alert, do not auto-revoke.
3. Log-ins for user names that cannot exist, followed by real identifiers at one below the lockout threshold.
4. Password resets requested against resets completed, per day.
5. New tables near the code store whose names begin `zzcap` or `zzsnap`.

## Indicators in this feed

`user-01` to `user-03` (made-up and throwaway user names), `mail-01` to `mail-03`, and the staging tables `db-03`,
`db-04`.

## What to change

Never store one-time codes readably: use a keyed hash with the key in an HSM or KMS. Rate-limit code creation per
customer, per device and per channel. Log the caller of every internal service. Move customers to app-bound,
phishing-resistant authentication.
