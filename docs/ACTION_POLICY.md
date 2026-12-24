# Action policy

Reads are free. Writes need a grant. Protected hosts get no traffic.

The egress allowlist decides which hosts an agent may reach. The action policy decides what it may do there.

## Tiers

| Tier | Example | Reads | Writes |
|---|---|---|---|
| `protected` | your systems; `supabase.com`, `trigger.dev`; LLM APIs; paste sites, webhooks | refused | refused |
| `read_only` | the target's own tenant, e.g. `<ref>.supabase.co` | allowed | refused, grants ignored |
| everything else in egress scope | the target's app and API | allowed | only under a grant |

- Protected entries are also egress deny rules: no connection to them is opened.
- `read_deny_paths`: reads on paths containing these substrings need a grant (for apps that change state on `GET`).

## Method classes

- Read: `GET`, `HEAD`, `OPTIONS`.
- Write: `POST`, `PUT`, `PATCH`, `WEBSOCKET` (a WebSocket upgrade).
- Destructive: `DELETE`, WebDAV methods, `TRACE`, any unknown method. A grant for these needs two approvers.
- The class is the most harmful of: the method, `X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`, `?_method=`.

## Grants

- Required: `id`, `task_id` (or `"*"`), one exact `host`, `methods`, `path_prefix`, `expires_at`, `approved_by`, `reason`.
- `path_prefix` matches on segment boundaries, after resolving `..`. Paths with encoded `/`, `.` or `\` never match a grant.
- Expired grants stop matching. No restart needed.
- No wildcard hosts. A grant on a protected host is a load error.

## Setup

1. `cp policy/action-policy.example.json policy/action-policy.json`
2. Replace the `REPLACE` entries: your own domains and ranges, the target's provider tenants.
3. Keep the target's provider tenant as an exact host in the task scope. Never put a provider suffix such as `supabase.co` in scope: that is every other customer's project.
4. `docker compose up -d`. Compose defaults to `ARTEX_ACTION_POLICY=enforce` for the panel and the runner.
5. Check the panel log for `[action-policy] mode=enforce`.

## Fail-closed behaviour

- Panel refuses to start if: the file is missing or invalid; `ARTEX_SANDBOX` is not `required`; the recording proxy is off.
- Runner refuses to start if: enforce without `ARTEX_CAPTURE_UPSTREAM`; Kubernetes backend.
- Egress proxy refuses to start if enforce without capture.
- File becomes invalid while running: every request refused until fixed. Tasks get no egress scope.
- Interception fails on a host: the request fails. No passthrough fallback.

## What the egress proxy enforces in strict mode

- CONNECT tunnels must start with a TLS handshake or an HTTP/1.x request line. Anything else is closed before the target is dialled.
- SOCKS5 refused.
- `https://` absolute URLs on the plain proxy port refused (they would skip the recording proxy).
- The capture direct leg (`:3129`) accepts only the recording proxy's address.
- Exceptions: `ARTEX_RAW_ALLOW=host:port,...` pass as raw TCP. Scope-checked, not action-checked.

## Modes

- `enforce`: refuse.
- `monitor`: log `[action-policy] refused` lines, refuse nothing. Use to tune grants before enforcing.
- `off`: no checks.

## Limits

- Raw-allowed `host:port` pairs are not action-checked.
- `POST` used for reads (search, GraphQL queries) needs a grant.
- The policy file is read by the panel only. Keep it out of `data/` and mounted read-only.
- `docker-compose.ghcr.yml` pulls upstream images, which do not contain this feature. Build from this repository.
