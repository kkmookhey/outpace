# 4. Abusing the application's own functions

**What the agent does.** It uses what the application already offers to anyone: token functions, contact and complaint
forms, registration, message sending, document upload. It finds which fields the caller controls and what each one
changes on the server. No exploit is needed, and nothing it does looks like malware.

**Evidence.** Seen in an investigation whose logs we re-read for this guide.

**ATT&CK.** T1190 Exploit Public-Facing Application · T1585.002 Establish Accounts: Email Accounts · T1036 Masquerading ·
T1565.001 Stored Data Manipulation

## What each sensor sees

| Sensor | What it records | What it misses |
|---|---|---|
| EDR | Little: the functions run inside the application. | Everything at this stage. |
| WAF, load balancer | Form values that hold injection or script text, when a signature matches. Our load balancer's export held its violations and only a sample of the requests it passed. | Calls between your own servers, when the web tier relays a form to a back-end system. |
| Application | What the function did, if it logs results rather than requests. | Results it reports wrongly: a reply of 200 does not mean a record was written, and an error does not mean nothing was. |
| Mail gateway, messaging log | Every message the bank's systems were asked to send. In our investigation this log, not the web logs, showed what the form abuse achieved. | Delivery, unless the gateway's own log is kept. |

## The machine-speed tell

- A token function answering anonymous callers hundreds of times, each answer followed by a form submission and, within
  two minutes, by the registration e-mail that the submission set off.
- Hundreds of records registered for disposable mailboxes or for reserved domains such as `example.com` and
  `example.invalid`, which no real customer can own. The bank's own systems then sent hundreds of acknowledgement and
  survey e-mails to them: the attacker used the bank as its mailer.
- A field the caller should never control, such as the prefix of a reference number, sent with quote marks and SQL
  text. One such value stopped registration for eight hours. Later values made the ticket numbering jump,
  then set it back to a number already issued.
- Values sent to the server that name an internal folder, source file and function which the public address does not
  show. The service had most likely disclosed them in an error reply.
- Cover text in free-text fields saying the activity is an authorised security test.

## Hunt

1. Records created with an e-mail address at a reserved domain (`example.com`, `example.net`, `example.org`, any
   `.invalid`, `.test` or `.example` name) or a disposable-mail service, in any system that takes registrations,
   complaints or applications.
2. Outbound mail per template and per recipient domain per hour. Alert on a new recipient domain receiving more than a
   handful of messages from one template.
3. Gaps and jumps in any sequence the business relies on: ticket numbers, reference numbers, case numbers.
4. Free-text and reference fields that hold `'`, `--`, `<script`, `${`, `../` or a loop-back address.
5. ⚠ With approval, using test accounts you control: replay each function that answers without a session with no
   token, and with a second test user's token.

## Indicators in this feed

`mail-01` to `mail-03`, the cover text `text-01`, the probe token `rx-02`, and the markers `mark-01` to `mark-03`.

## What to change

Set every identifier on the server. Never let a caller write a prefix, a counter or a status. Validate the e-mail domain
of every registration. Rate-limit and authenticate every function that sends a message. Return a generic error to the
caller and keep the detail in your own log.
