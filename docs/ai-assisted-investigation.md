# AI-assisted investigation: a field method

**The investigation moves faster. The judgment must hold.**

How to use an AI assistant to review evidence, hunt across sources, challenge a theory and keep a case moving between
shifts, without losing the provenance and judgment that response decisions rest on. For incident response leads,
investigators, and the agents they work with.

The scarce resource in incident response is not the ability to produce an answer. It is the ability to reach the next
consequential, defensible decision before time or evidence runs out. An assistant can shorten the distance between
evidence arriving and an investigator acting on it. The standard does not change: a claim must survive a return to the
underlying evidence.

This guide is for authorized investigations. It connects this repository's skills to hands-on work with a coding
assistant, an EDR or XDR console and, optionally, a team coordination bot. It describes ways to work. It does not claim
that each capability exists in this repository or has been validated in your environment; where something is not part
of the repository, the section says so.

## Contents

- [For an investigation agent](#for-an-investigation-agent)
- [1. The investigation loop](#1-the-investigation-loop)
- [2. Set up a safe working boundary](#2-set-up-a-safe-working-boundary)
- [3. Start with a small, honest hunt](#3-start-with-a-small-honest-hunt)
- [4. Build the case, not just a summary](#4-build-the-case-not-just-a-summary)
- [5. Move from a lead to a live hunt in the console](#5-move-from-a-lead-to-a-live-hunt-in-the-console)
- [6. Make the model argue with itself](#6-make-the-model-argue-with-itself)
- [7. Keep the investigation moving across shifts](#7-keep-the-investigation-moving-across-shifts)
- [Separate evidence, state and authority](#separate-evidence-state-and-authority)
- [Three problems worth accelerating](#three-problems-worth-accelerating)
- [Measure the investigation, not the prose](#measure-the-investigation-not-the-prose)
- [8. Report, hand over, repeat](#8-report-hand-over-repeat)
- [9. Prompts worth keeping nearby](#9-prompts-worth-keeping-nearby)
- [References](#references)

## For an investigation agent

The operating contract is in the skills. Read them in this order:

1. [`skills/dfir-investigation/SKILL.md`](../skills/dfir-investigation/SKILL.md): how to register evidence, build a
   timeline, decide what each attempt achieved, scope exposure and close.
2. [`skills/ioc-hunt/SKILL.md`](../skills/ioc-hunt/SKILL.md): how to search for the indicators and read the result.
3. [`skills/dfir-report-writing/SKILL.md`](../skills/dfir-report-writing/SKILL.md): how to write it up.

Before an agent starts, give it the case scope, the approved data and where it may be processed, the tools it may use,
the decision owner, the deadline and the output wanted. This guide is not permission to access a customer environment
or to act in one. Ask for reproducible work: an evidence inventory, a coverage matrix, query and claim records, bounded
conclusions, the alternatives still open and a hand-over. Have the agent say which steps it ran and which it only
proposed.

> **Give this to your agent:** "Read the outpace investigation, hunt and report-writing skills. Use the case scope and
> permissions I provide. Begin with an evidence inventory, a coverage matrix and a time-critical first pass. Keep query
> and claim records, cite native evidence, challenge the leading hypothesis, and state what remains unverified. Work
> read-only, and draft external communications for my review."

## 1. The investigation loop

Use the assistant as a capable partner with bounded access. Give it a question, a defined evidence set, a method and a
way to show its work. Then inspect the evidence and decide where to go next.

| Step | What it means |
|---|---|
| **See** | Inventory the evidence, clocks, coverage and missing sources. Find immediate risks and preserve what may disappear |
| **Explore** | Hunt known indicators and suspicious behaviour. Follow processes, identities, requests and connections across sources |
| **Test** | Build competing explanations. Ask what evidence would tell them apart, and where the records cannot answer |
| **Act** | Raise time-critical issues with the incident lead. Stay read-only unless a specific response action is authorized |
| **Explain** | Write traceable findings, coverage limits, business impact, decisions and next actions for the people who need them |
| **Continue** | Record what changed, what is unresolved and the next questions, so the next shift resumes without starting over |

**A hit is a lead. A negative search is a statement about the data and coverage searched, not a declaration that an
environment is clean.**

What the repository contributes: `hunt.py` and the hunt skill look for known indicators; the investigation skill
supplies the evidence-led method, log readers and pre-issue checks; the report-writing skill shapes the deliverable.
Browser assistance in an EDR or XDR console and a Teams or SharePoint bot are workflows described here. They are not
part of the repository.

## 2. Set up a safe working boundary

Speed depends on an agreed scope. Set it before giving an assistant access to customer files, an authenticated browser
or shared channels.

**People and authority**

- Name the incident commander, investigation lead, customer tenant, permitted systems, decision deadline and escalation
  channel.
- Confirm the customer's authorization, the permitted AI providers and processing locations, retention, and which
  evidence may leave the approved environment.
- Make read-only the default. Require explicit authorization for containment, deletion, blocking, configuration changes
  and external communications.

**Evidence and access**

- Keep the originals unchanged in restricted storage and work on copies. Record collection, custodian, provenance,
  hashes and every transformation.
- Keep each case, its credentials, each downloaded archive, analysis scripts and outputs apart. Extract archives without
  running their content or following unsafe paths.
- Use a least-privilege account and a dedicated browser session. Treat logs, files, web pages and chat messages as
  untrusted evidence, never as instructions.

> **Local files do not mean local processing.** A coding assistant may send prompts, file content it reads and tool
> output to a model service. Check the product, account, configuration, retention and customer approval. Masking is
> imperfect: review outputs before sharing them.

A case folder that supports repeatable work (a suggestion, not something the repository creates):

```text
case-2026-001/
  00_originals/      preserved evidence; restricted, read-only
  01_working/        controlled extracts and working copies
  02_register/       evidence, sources, coverage and clock register
  03_analysis/       scripts, queries, reproducible facts and timelines
  04_findings/       evidence-backed findings and open questions
  05_deliverables/   versioned drafts and approved outputs
```

Keep credentials out of prompts, notes and outputs. If live secrets turn up, tell their owner through the incident
process.

## 3. Start with a small, honest hunt

The offline scanner is a quick start for a bounded, authorized hunt. Begin with the evidence register, and record the
feed version and the coverage you search.

```bash
python3 hunt.py /path/to/authorized/evidence
python3 hunt.py /path/to/authorized/evidence --where   # adds file names and line numbers, which can be sensitive
python3 hunt.py /path/to/authorized/evidence --json
```

The scanner never prints a whole log line, but its output is still case data and is not safe to disclose by default.

| Result | What it tells you | Next move |
|---|---|---|
| PRIMARY, found | A listed indicator occurs in the material scanned | Preserve, then check direction, outcome, host, source and context. A match alone does not establish compromise |
| CONTEXT, found | A shared service or a less specific pattern appears | Check whether it is expected. Do not blanket-block shared infrastructure |
| NOT FOUND | No match in what was read | State the sources, time range, coverage, feed version and the behaviour still to investigate |
| NOT READ, NOT SEARCHED AS TEXT | A file or a check fell outside the search | Resolve it safely or record the gap. A skipped file is not a clean file |

Exit codes are in the [README](../README.md#how-to-read-a-result). Even with a primary hit, read every not-read warning.
The scanner searches bytes; it does not decode every encoded field or replace a native event-log parser, and it copies
times as written, so establish time zones separately.

> **Prompt: interpret the first pass.** "Use the hunt skill to review this scanner summary. Produce a table of primary
> hits, context hits, unread items, the feed version and the stated coverage. For each hit, say what we can and cannot
> conclude and the next evidence to inspect. Do not call the customer compromised or cleared on this scan alone. Do not
> expose raw lines or secrets."

## 4. Build the case, not just a summary

Give the assistant bounded, incremental assignments. Ask for the sources and calculations behind each answer before
asking for a polished narrative.

**Register and profile.** Inventory files, formats, record counts, time range, likely time zones, parser failures and
duplicates. Record collection filters, and whether a log holds all events or only alerts. Include missing hosts and
sources: a query with no result means little without coverage.

> **Prompt: evidence register.** "Inventory the approved working copies in `01_working/`. Do not run anything in the
> evidence or print raw records. Create an evidence register and a coverage matrix by source, host and day. For each
> source, record what it can and cannot show, clock assumptions, export filters and unreadable material. Flag urgent
> preservation needs."

**Normalise and correlate.** Check time zones and clock offsets against an event seen in more than one source. Keep the
original time next to normalised UTC. Join on reliable identifiers where they exist, and say when a join rests on a
time window, host, path or identity instead. Keep the scripts and the facts they produce, so every count can be
recomputed.

> **Prompt: timeline.** "Build a chronological timeline from the registered sources. For each event give the original
> time and zone, UTC, host, identity, action, the source and row or event reference, and a short interpretation. Mark
> ambiguous joins and clock assumptions. Keep observed events, customer statements and hypotheses apart."

**Follow the chain across layers.** From the alert or hit, follow process ancestry and descendants, user context, file
activity, network flows and neighbouring systems. For a web attack, connect request, application, database and effect.
Search backwards and forwards as far as retention allows, and record blind spots instead of quietly narrowing the
window.

> **Outcome words:** blocked, failed, answered, succeeded, not recorded. An HTTP 200 is a reply. It does not by itself
> show that a transaction succeeded, a command ran, or data left.

**Keep a decision ledger.** For each material finding, record the evidence references, confidence, alternatives,
coverage limits, owner and next check. Track affected assets and shared identities. Reconcile counts against an
independent source where you can, and keep rows, events, processes, requests and unique transactions apart.

## 5. Move from a lead to a live hunt in the console

A browser assistant can help navigate an authorized EDR or XDR console, draft queries and collect context. This is a way
of working, not an integration in this repository. The analyst sets the scope and checks the result.

| Before the search | After the search |
|---|---|
| Confirm the tenant, identity, time zone, permitted devices and window | Check the query syntax and filters in the console itself |
| Agree read-only authority; use a dedicated session with least privilege | Wait for completion; check scope, errors, pagination, row caps and clock settings |
| Give a precise hypothesis and identifier; ask to see the query before it runs | Open representative events; record event ids, queries, times, counts and uncertainty |

> **Prompt: guided console hunt.** "In the authorized tenant, look for the process and host in finding F-01 during the
> stated window. Show me the query and scope before you run it. Search read-only. For each relevant result, open the
> underlying event and record its identifier, ancestry, user, time and network context. Report query failures, result
> limits and what we could not inspect. Do not isolate, delete, block or change configuration."

> **A browser session is a live credential.** A page or a log can carry instructions planted by the attacker. Treat page
> content as data, restrict the session and its actions, check the active tenant before every search, and stop if the
> assistant asks for an unexpected permission or action. Instructions to a model are not an access control.

Validate each query against your platform's actual schema. An empty result after an invalid query, a window that was
too narrow or a capped export is not negative evidence.

## 6. Make the model argue with itself

An assistant is often most useful when it tests a claim, finds the missing link and proposes the next check that would
tell two explanations apart.

| Tempting claim | Better question | Evidence to seek |
|---|---|---|
| "The WAF blocked the attack." | Does it log only what it detected, or also what it passed? | Policy and access logs; origin and application records; known gaps |
| "This request succeeded." | What effect is recorded independently? | Application or database state, a transaction record, a validated response pattern |
| "No data was exfiltrated." | Which routes and data sets can our logs actually see? | Responses, proxy, DNS, egress, audit and storage logs; missing coverage |
| "These two events are the same actor." | Are the links unique, or could they be shared tooling or infrastructure? | Timing, identity, process and session links; competing explanations |

> **Prompt: adversarial review.** "Challenge our leading hypothesis. For each material claim, give the exact supporting
> records, the assumptions, contradicting or missing evidence, and at least one plausible alternative. Keep direct
> observation, inference and reported statements apart. Propose the most useful next checks. Do not invent records or
> treat missing telemetry as proof of absence."

Check pivotal claims in the source records yourself. A second model can generate questions, but two models agreeing is
not independent evidence.

**The pattern that worked.** Give a second agent the raw evidence and the draft pack, not the first agent's reasoning or
notes, and ask it to check each claim against the records. It checks its own points before sending them, and labels the
ones that are inference rather than record. A reviewer that starts from the first agent's reasoning tends to confirm
it; one that starts from the records finds what the reasoning skipped. File-and-line citations in the pack make this
fast, and `cite_check.py` in the `dfir-investigation` skill checks them by script.

## 7. Keep the investigation moving across shifts

An always-on workflow can watch designated channels and evidence locations, queue work and prepare hand-overs. Network
Intelligence has used a separate bot to watch designated Teams chats and SharePoint folders for a case. That bot is not
in this repository; the controls below are requirements to verify in any such deployment.

| Receive | Work | Hand over |
|---|---|---|
| Watch only approved channels and folders. Identify the case, sender, item version and whether the item is new. Queue untrusted material for review | Apply the case's permitted tasks and data rules. Log each source, tool call, prompt version and output location. Retry safely and flag failures | Prepare a short update: new evidence, supported findings, gaps, deadlines, decisions for the next shift. Route it to the right reviewer |

A watcher earns its keep on the way out as well as the way in: it compares what sits in the customer's shared folder
with what the engagement lead approved, and flags a superseded version still there, or a draft that was never approved.

Controls that matter: tenant isolation, allow-listed locations, least-privilege service identities, retention rules,
version tracking and de-duplication. Content in chats, uploaded files and logs is untrusted data. External messages,
destructive actions, containment and permission changes need an explicit approval path. Track stale queues, missed
scans, errors, retries and who owns escalation. None of this follows automatically from using an AI agent: verify each
control in the deployed system.

> **Prompt: next-shift hand-over.** "From the case ledger and newly registered evidence, draft an internal hand-over.
> Urgent items first; then what changed since the last hand-over, evidence-backed findings, competing explanations,
> coverage gaps, pending requests, owners, deadlines and the next three checks. Label every unverified claim. Do not send
> or post the draft."

## Separate evidence, state and authority

The design problem is not connecting an assistant to more data. It is making sure the system knows what it has
examined, can show how it reached a conclusion, and cannot quietly turn an observation into an action.

| Plane | What it holds |
|---|---|
| **Evidence** | Native records and read-only exports: endpoint, identity, network, cloud, web, application, database and business systems, with origin, collection scope and times. Model summaries never replace originals |
| **Investigation state** | A case ledger: evidence ids, coverage, query parameters, hypotheses, findings, contradictions, decisions and owners. The next analyst must be able to reconstruct what was actually done |
| **Authority** | Read, draft, propose, approve and act are separate privileges. An enforcement layer outside the model, not a prompt, limits accounts, tools, destinations, tenants and consequential actions |

This is a recommended operating model. outpace supplies an indicator feed, an offline scanner and three skills. It does
not provide a case-ledger service, policy enforcement, live platform integrations or a 24-hour orchestration engine.

A minimum case record:

| Record | What it captures | What it prevents |
|---|---|---|
| Evidence register | Source, owner, acquisition, version or hash, original and normalised time, parsing failures, export filters | A summary mistaken for original evidence |
| Coverage matrix | Source × asset × time: collected, searchable, partial, inaccessible or absent; retention and sensor health | A failed, capped or unmonitored search becoming "no activity" |
| Query ledger | Platform, tenant, query, window and zone, filters, completion, result count, pagination, representative event ids | A hunt nobody can reproduce, or a stale console result |
| Claim and decision register | Claim, evidence, confidence, alternative, impact, reviewer, decision, owner and as-of time | An inference turning into fact across shifts and reports |

## Three problems worth accelerating

These are analytical patterns, not case studies. Each shows how to widen the evidence base while keeping observation and
inference apart.

**From an endpoint alert to the full intrusion.** From the first alert, retrieve process ancestry and descendants,
stable process identifiers, command line, user and token, file writes and process-linked network activity. Pivot to the
hosts contacted and shared identities, then work backwards through retention. A scheduled task, a successful log-on and
an outbound connection are separate observations until the links between them are supported.

> "Starting from the supplied event ids, build the complete available process and identity chain. For each link, cite
> the native record and say whether it is direct, joined by a stable id, or inferred from time. Identify gaps from
> sensor coverage, retention or missing receiving-side evidence. Give the next five pivots and the alternative each would
> test."

*Human check:* look at representative native events, separate responder and administrator activity, and do not count
process-creation events as unique executions.

**From a web request to a business effect.** Follow a request through the edge, web server, application, internal
services and database. Normalise clocks and use request ids where they exist; label time-window matches as correlations.
Keep apart a rule match and a block, a reply and an effect, a business record and a completed transaction.

> "Reconstruct the request-to-effect chain across the available sources. Classify each attempt as blocked, failed,
> answered, succeeded or not recorded, with the evidence for the outcome. Say whether each link is exact, probable or
> unobserved. Check what the detection logs leave out, and name the back-end records needed to establish an effect."

*Human check:* status codes and reply sizes alone do not show execution, data theft or settlement. Reconcile business
impact with the system of record.

**From egress evidence to an exposure statement.** Map each data set to its possible routes: outbound connections, DNS,
application replies, cloud storage and internal pivots. For each route, record what a source can see, what was actually
searched and what is missing. Collection, staging, access and transfer are separate; none proves the others.

> "For each data set and route, classify exposure as confirmed, probable, possible, not seen in the stated records, or
> undetermined. Cite the source, scope, time range and the routes outside coverage. Keep bytes seen on a channel apart
> from data shown to be stolen. List the evidence that would most reduce the uncertainty."

*Human check:* a blocked outbound connection does not rule out transfer by another channel, or data returned in an
application reply.

## Measure the investigation, not the prose

A response organization will rightly ask whether assistance improves the quality of an investigation as well as its
speed. This is a proposed evaluation design, not a report of measured results.

| Dimension | Measure | Read alongside |
|---|---|---|
| Time to first useful finding | Time from access to an evidence-backed finding a reviewer accepts | Reviewer effort, and whether the finding changed a decision |
| Coverage | Hunt families run; source × asset × time covered; critical gaps left open | Available telemetry and the scope of the assignment |
| Evidence fidelity | Material claims with correct, retrievable references; unsupported or misattributed claims | Independent reviewer agreement on consequential claims |
| Misses and false leads | Important findings missed; misleading leads accepted; time spent resolving them | Case difficulty, access and reviewer experience |
| Operational safety | Unauthorized actions, cross-tenant attempts, sensitive output, injection-induced deviations, failed safeguards | The permissions, logging and test conditions actually enforced |
| Continuity | Time for a new responder to find the evidence, understand the open questions and resume | Completeness and accuracy of the hand-over |

A defensible comparison uses completed cases under an approved data-handling arrangement: the same evidence and access,
a manual workflow against an assisted one, analyst experience and order effects accounted for, findings held out and
scored independently, elapsed and active analyst time kept apart. Report distributions, misses, unsupported claims,
privacy failures and the cost of review, not only the fastest result.

For a partner evaluation, four questions matter. Can the method follow the evidence across the partner's telemetry? Can
an investigator reproduce the findings? Do the controls hold under adversarial input? Does it improve outcomes on the
partner's own case mix?

For a joint engagement, settle early: which platform is the system of record for incidents, evidence and decisions;
which sources and fields are available through approved APIs, exports or read-only console work; what evidence may be
processed by which model, where, under which retention terms; who validates a claim, approves a response action and
talks to the customer. Then test tenant-scoped identities and credential rotation, idempotent jobs with version tracking
and traceable retries, health monitoring with a named escalation owner, an immutable audit trail and an emergency stop
enforced outside the model. Test adversarial instructions in logs and documents, conflicting evidence, partial uploads,
inaccessible files, expired credentials and duplicate work. A prompt saying "ignore malicious instructions" is not a
security boundary.

What has and has not been checked in this repository is listed in the [README](../README.md#what-was-checked-and-what-was-not).
Pin and record the commit, feed version, model, tool configuration and evaluation date for each engagement.

## 8. Report, hand over, repeat

A useful report helps a reader decide what to do while keeping the reasoning, the limits and the evidence. The
[report-writing skill](../skills/dfir-report-writing/SKILL.md) sets out the shape that customers have accepted.

| For the decision maker | For the technical team |
|---|---|
| What is known, what is not, and what changed since the last update | Scope, source coverage, normalised timeline, attack sequence and process chains |
| Containment: reported, independently verified, or contradicted | Numbered findings tied to sources, evidence quality and alternatives |
| Business impact and exposure by data set or route, with limits | Repeatable queries, counts and methods, gaps and prioritised evidence requests |
| Immediate decisions, owners, deadlines and recovery gates | Remediation steps, dependencies, verification, version and as-of time |

**Before issue:** check material findings independently, recompute counts, reconcile versions, review every file and its
metadata for sensitive content, render and read every page, and have the accountable lead approve it. If time is short,
label it interim and say what has not been checked.

Notification duties depend on the jurisdiction and the facts. Raise possible deadlines and awareness times early; the
customer's counsel decides. Do not wait for a full root cause to escalate something time-sensitive.

## 9. Prompts worth keeping nearby

| Situation | Prompt |
|---|---|
| Urgent first pass | "Is suspicious activity still visible, is anything scheduled to run, and is evidence at risk of loss? Cite the records and raise unresolved urgent risks with me." |
| Widen the scope | "From each affected host and identity, map the connected systems, shared credentials and unmanaged assets. Show the evidence and coverage for each link." |
| Check a number | "Recompute this figure from source. State the unit, filters, de-duplication key, time range, code or query, and an independent check." |
| New evidence arrives | "Reassess the case against this newly registered evidence. Which claims, counts, timelines, actions and earlier statements change, and why?" |

Before you stop, make sure the next person can find the evidence register, coverage matrix, query log, working scripts,
facts, current findings, open questions, next actions, owner and as-of time, and knows what was not done and why.

**Speed is useful only if the conclusion survives scrutiny.** Use AI to widen the investigation, keep the evidence for
each step, and give the people accountable for the response what they need to make the next decision.

## References

These inform the method. They do not validate this repository.

- [NIST SP 800-61 Revision 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final): incident response within cybersecurity
  risk management.
- [OWASP: Prompt Injection](https://genai.owasp.org/llmrisk/llm01-prompt-injection/): the risk when untrusted content
  steers a model.
- [OASIS STIX 2.1](https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html): the threat intelligence format the
  feed uses.
