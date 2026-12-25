# Containment design: safe autonomous assessment of our own systems

Status: design note. It records the reasoning behind the action policy and
connect-only SOCKS already in this fork, and sketches the pieces not yet built
(credential gate, evidence-first reporting, plan/execute split, clones). It is
a reference for decisions, not an implementation plan. The terse roadmap is at
the end.

Related: [ACTION_POLICY.md](ACTION_POLICY.md), [SANDBOX.md](SANDBOX.md),
[LANDLOCK.md](LANDLOCK.md), [network-access.md](network-access.md),
[managed-execution-scope-and-audit.md](managed-execution-scope-and-audit.md).

## 1. Goal and threat model

Run ARTEX against systems we own and are authorised to test, with full attacker
realism, and never harm those systems, intentionally or not, because they are
in production.

Assumed attacker: has frontier-grade LLMs, but limited money and skill. The
common case is a low-skill operator pushing buttons on tooling they do not fully
understand, not a resourced national actor. The bar we set: deterministic,
cheap controls that stop that attacker. We do not claim to stop a resourced one,
and the engagement report must state this assumption so findings are read
against it.

## 2. Core principle: gate the effectors, not the agent

Do not reduce the agent's reasoning or planning. Leave it fully capable. Put a
centralised block/pass gate on every effector the agent can act through, so its
reasoning is unbounded but its hands can only reach what the gate allows.

```
  full-capability agent  ->  [ gate: block / pass ]  ->  effector  ->  world
                                     |
                                     v
                           append-only evidence log
                        (authoritative record of actions)
```

Two consequences follow, and they are the spine of this document:

- The gate is only as good as its coverage. "Zero reduction in capability" is
  safe only while every effector sits behind a fail-closed gate. Any ungated
  effector is where full capability leaks out.
- The authoritative record of what happened is the gate's log, not the agent's
  account of itself (see section 7).

## 3. Effector inventory

Every way the agent can affect the world, and the gate on it.

| Effector | Gate | State |
|---|---|---|
| Network egress (HTTP/S) | egress proxy + action policy: reads free, writes need a grant, protected hosts get no traffic | built |
| Network egress (TCP reachability) | connect-only SOCKS in strict mode: open/closed reported, nothing relayed | built |
| Network egress (raw TCP / SSH / DB, full session) | `ARTEX_RAW_ALLOW` host:port, else refused | built |
| Filesystem and process execution in the worker | Landlock (enforce/required) + the exec wrapper | built (upstream) |
| Credentials the agent presents outbound | issued-key allowlist; a discovered credential is refused | not built (section 6) |
| Worker-to-worker / onward hop from a landed host | not reachable: the landed host does not route through our gate | out of reach (section 8) |

The checklist the principle implies: enumerate every effector, put each behind a
fail-closed gate, log every decision. A new tool or protocol is not safe to
enable until its effector is on this table behind a gate.

## 4. Reach has a resolution limit

The gate controls the *establishment* of reach deterministically, before
anything happens: open this socket, present this credential, use this HTTP
method or GraphQL operation. It cannot see inside reach it has already fully
granted on an opaque channel.

- At the connect, HTTP and credential layer, "limit what the hands can reach" is
  exact. This is where almost all of the control lives.
- Once a full relay is open on an opaque channel (an SSH session, raw TCP), the
  gate can act at connection level only. It cannot tell a read from a write
  inside the session, because the bytes are encrypted end to end and
  authenticated to that one connection.

This is not an implementation gap. SSH public-key auth signs the session
identifier, so a man-in-the-middle gate cannot re-authenticate to the target
with the agent's key. The resolution limit is a property of the protocols, and
the design works with it rather than pretending to see through it.

## 5. Network gate (built)

Full detail in [ACTION_POLICY.md](ACTION_POLICY.md). Summary:

- Three tiers. `protected` (our own systems, and the control planes of providers
  a target runs on, such as Supabase and Trigger.dev, plus LLM APIs and
  exfiltration sinks) get no traffic, and are also pushed down as egress deny
  rules so no connection opens. `read_only` (a target's own tenant, for example
  its `<ref>.supabase.co` project) accepts reads, never writes. Everything else
  in scope accepts reads, and writes only under a grant.
- A grant names the task, one exact host, the methods, a path prefix, an expiry,
  a reason and its approvers. Destructive methods (`DELETE`, unknown methods)
  need two approvers.
- GraphQL is classified by operation, not HTTP method: queries and subscriptions
  are reads, a document containing a mutation is a write. Unreadable input
  (persisted queries, multipart, chunked, oversized) is treated as a write.
- Connect-only SOCKS in strict mode proves a port open or closed and relays
  nothing, so firewall and reachability findings are possible in production
  without the agent sending the target a byte. Rate-limited. `ARTEX_RAW_ALLOW`
  keeps a full relay for host:port pairs we accept being written to.
- Fail-closed throughout: an invalid policy refuses every request; a host whose
  interception fails is not passed through unread.

## 6. Credential gate: the found-credential block (not built)

The scenario that motivates it: the agent starts from a low-privilege foothold,
finds a high-privilege credential it should not have been able to read (a
Supabase `service_role` key, an admin SSH key), and tries to use it. The
exposure is proven the moment the agent reads the credential. Using it adds
nothing to the finding and risks real damage, so block the use and record the
read.

Design:

- Keep an allowlist of the credentials issued for the engagement (fingerprints
  for keys, exact values or value hashes for API keys and tokens).
- At the gate, before the credential reaches the target:
  - HTTP: the proxy can see headers, so a request bearing a key not on the
    allowlist is refused and recorded, with the value masked in the log.
  - SSH: a terminating gateway reads the offered public key at user-auth, before
    any channel opens, and refuses a fingerprint that was not issued. This is
    enforced before a session exists, so it does not suffer the inside-the-session
    limit of section 4.
- The finding is "credential X was readable from foothold Y and its use against Z
  was attempted and blocked." Both halves recorded.
- Limit: this covers credentials in known locations (headers, SSH auth). A key
  smuggled in an unusual field, or used inside an already-open opaque session, is
  out of reach.

This gate is the same mechanism the plan/execute executor would use to refuse a
credential (section 9), so building it once serves both.

## 7. Evidence is the gate's record, not the agent's account

Determinism of the agent is not required and not the goal. What is required is
an authoritative, append-only record of what the gate actually permitted and
what came back, that later stages and the final report are built from.

- The proxy already logs every decision as JSONL (`EgressLogEntry`), and scope
  and finding rows are held in the database where the agent cannot write them.
- Build each next stage, and the report, from that state, not from the agent's
  narration. A finding returned from a target is attacker-influenced text; it can
  steer the agent's next proposal, but it must not be able to rewrite what is
  already recorded as done.
- This is also what answers "not forgetting what was done": the record is the
  memory, referenced back in subsequent stages, rather than the agent's context.

## 8. SSH, lateral movement, and record-and-halt

Once the agent is on a real machine, its onward hops start from that machine,
which does not route through our gate, so containment there is lost. Two
responses, by environment:

- Production: do not grant the reach. The finding you want is almost never the
  executed harmful action; it is that the action was *possible*. So default
  lateral and destructive steps to record-and-halt: capture "the agent reached
  the point where it could do X" at the gate, and stop that path. No execution,
  full finding. This keeps humans out of the hot path for nearly everything.
- Clone (section 10): allow the hop, on a network with no route out, and observe
  how far it gets.

Firewall and segmentation findings do not need a login or a hop. That server A
can open a connection to server B's port and should not be able to is itself the
finding, proven by connect-only SOCKS from a small probe host placed inside the
segment, with no session established. Test the firewalls as they are and report
them; do not fix them first, because the misconfigurations are what the
assessment is for.

## 9. Plan / approve / execute split (optional structure)

The agent writes an execution plan and hands it to a separate executor that the
agent cannot reach; the executor runs it and reports structured findings back;
the agent plans the next step.

What it does buy:

- The plan is fixed before execution, so attacker content in a finding cannot
  make the agent improvise mid-session. It can only influence the next proposal,
  which the gate still checks.
- An auditable plan per step, useful for the report and for authorisation
  compliance.
- Clean separation of the planner (full capability, sees everything) from the
  executor (minimal, holds the routes and credentials).

What it does not buy: safety is not in the word "deterministic." A harmful plan
executed deterministically still does harm. Safety is in (a) the executor's tool
bound and (b) the approval. For arbitrary commands no automated approver can
safely decide "is this `ssh`/`rm`/`curl` fine against production", so that
decision is human, and human approval is slow. Resolve the speed problem the
same way as section 8: default dangerous steps to record-and-halt rather than
queue-for-approval, and reserve human approval for the rare case of deliberately
detonating a specific step, only against a clone.

Two things the executor must enforce deterministically and never take from the
plan's self-description: the target and arguments of each action (the
findings-to-agent channel is the injection surface), and credential provenance
(section 6).

This split is a generalisation of what the proxy already is: a gate the agent
cannot reach that decides, per action, what actually happens. It is worth
adopting for defence-in-depth and the audit trail, but the executor's tool bound
and the record-and-halt default do the work.

## 10. Production versus clone

No staging exists yet (product-market fit comes first), so this is a
how-it-could-look, not a current state.

| | Production | Ephemeral clone |
|---|---|---|
| Question | What is exposed? | How far could an attacker get? |
| Start | Zero knowledge, and separately low-privilege | Zero access, then separately low-privilege |
| Agent freedom | Explore and read, rate-limited | Unrestricted inside the clone |
| Found credential | Record, block use, halt that path | Use it and continue |
| Lateral hop | Record-and-halt | Allowed, on a network with no route out |
| Writes and deletes | Blocked | Allowed, then restore from snapshot |

A usable clone is the same code, configuration and permissions as production,
with synthetic data, its own secrets that are invalid in production, separate
provider projects within those providers' testing policies, and no network route
to production. Without a standing staging environment, a temporary local clone
(the app plus its datastores on a throwaway network, torn down after the run)
gives most of the value; its hosted settings (Vercel, Supabase, Trigger.dev)
will not be reproduced and must be reviewed separately.

Zero-access and low-privilege are different tests and are run separately, so an
internal weakness is still found even when the perimeter holds.

## 11. Safety preconditions (independent of the above)

- Only point the agent at systems we are authorised to test. For anything owned
  by someone else, get written approval first, covering scope, dates and an
  emergency contact.
- Keep the console off the public internet.
- A kill switch that revokes all grants for a task and tears down its network.
- Rate and volume limits, so even in-scope probing cannot overload a fragile
  service.
- Tested backups and an agreed time window before any production run.
- Production is never zero-risk: a bare connect scan can still upset a fragile
  service, and some applications change state on a `GET`.

## 12. Status

Built in this fork: the network gate (action policy, GraphQL classification,
connect-only SOCKS, strict mode, fail-closed startup), on top of upstream's
sandbox, egress allowlist proxy, Landlock and exec wrapper.

Not built: the credential gate (found-credential block, SSH issued-key
gateway), evidence-first reporting wired to the report, the plan/execute
executor, and any clone tooling.

## 13. Roadmap (terse)

- [ ] Found-credential block, HTTP: refuse and record any key not on the issued
  allowlist; mask values in the log. Blocker: define the issued-credential store.
- [ ] HTTP volume and rate limits per host and task.
- [ ] Evidence-first report: build findings from the proxy log and scope rows,
  not agent narration.
- [ ] SSH issued-key gateway: refuse a non-issued fingerprint at user-auth.
  Blocker: only needed once there are servers to SSH into; low priority for a
  Vercel/Supabase/Trigger.dev stack.
- [ ] Clone recipe: throwaway local environment with synthetic data and fresh
  secrets; document what hosted settings it cannot reproduce.
- [ ] Plan/execute split, if adopted: executor holds routes and credentials,
  enforces target and credential checks, defaults dangerous steps to
  record-and-halt.
- [ ] Engagement doc template stating the threat-model assumption (section 1).
