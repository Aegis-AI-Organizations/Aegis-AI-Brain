# Agent registration token: 20-minute expiry + clearer Dashboard explanation

## Intent and why

The Dashboard's "Agents" page lets an owner/admin generate an `ag_...`
deployment token used to register a new agent (`POST /agents/register`).
Today this token never expires: once shown, it stays valid until someone
manually rotates or revokes it. Two problems follow from that:

1. **Security**: a token that leaks (screenshot, shell history, log) stays
   exploitable indefinitely.
2. **Clarity**: the Dashboard doesn't explain that this token is a
   throwaway, single-purpose credential for onboarding one agent — people
   read it as a persistent API key, which it structurally isn't (see
   `agent.py::RegisterAgent`: each agent gets its own long-lived
   `agent_secret` at registration and never reuses the deployment token
   again).

This change makes the token self-expire 20 minutes after it's generated,
and makes the Dashboard show that lifetime explicitly instead of
implying the token is always valid.

## Goals

- A freshly generated/rotated deployment token stops being accepted by
  `/agents/register` 20 minutes after generation, even if never revoked.
- The Dashboard shows the token's remaining validity live (counting down),
  and reflects "expired" on its own once the 20 minutes pass, without
  waiting for a failed registration attempt to find out.
- The copy on every screen that shows this token makes clear it's a
  one-time *registration* token, not a permanent credential, and that
  already-registered agents are unaffected by it expiring, rotating, or
  being revoked.
- The same behavior applies uniformly everywhere a deployment token is
  minted and shown to a human, not just the rotate button on the Agents
  page. There are two such places, both writing to the same
  `workspaces.deployment_token` column:
  1. `RotateAgentToken` (owner's "Régénérer"/"Générer un token" on the
     Agents page, and the equivalent admin/client flow — both already
     share `_rotate_agent_token_db_sync`).
  2. `_setup_password_db_sync` (`auth.py`): the owner's very first token,
     generated and shown once at account activation
     (`SetupPassword.tsx`).
  Both need to set the new expiry column when they mint a token, and
  `SetupPassword.tsx` needs the same live countdown treatment as the
  Agents page, or the goal only holds for one of the two places a token
  can appear.
  `OnboardCompany`/`_onboard_company_db_sync` (`workspace.py`) is
  deliberately **not** in this list: it always returns
  `deployment_token=""` today (the comment in the code explains why — the
  token is intentionally deferred to owner activation so the customer
  sees it exactly once). Verified end-to-end: `CreateCompanyModal.tsx`
  posts to `/companies/onboard`, and `SuccessModal.tsx`'s
  `data.deployment_token` branch is unreachable with real data as a
  result. Nothing to change there for this feature.

## Non-goals

- Per-agent or per-installation tokens, multiple concurrently valid
  tokens, or a history/audit log of previously issued tokens. (This was
  discussed and intentionally dropped in favor of the narrower ask: one
  active token, auto-expiring, better explained.)
- Changing how an already-registered agent authenticates (`agent_secret`
  flow is untouched).
- A configurable TTL per workspace/company. 20 minutes is a fixed
  constant for now.

## Anti-goals

- Don't make an expired-but-unused token behave differently from a
  manually revoked one at verification time — both must simply fail
  `/agents/register` the same way (`UNAUTHENTICATED` / "invalid or
  inactive deployment token"), so there is no new error path to add to
  the Rust agent or the Gateway.
- Don't add a background job/cron to clean up expired tokens. Expiry is
  enforced by a timestamp comparison at verification time, not by
  proactively clearing the column.

## Constraints

- `Aegis-AI-Proto` is the source of truth for the gRPC contract and is
  consumed by both `Aegis-AI-Brain` (Python) and `Aegis-AI-Api-Gateway`
  (Go), each vendoring generated code into their own tree. Any field
  addition has to land in the proto repo first, then be regenerated and
  picked up by both consumers, following each repo's existing codegen
  process (`buf.gen.yaml` / their own Makefiles) — this doc does not
  reverse-engineer that pipeline, it's assumed the builder follows the
  existing one.
- The raw deployment token is never stored server-side, only
  `hash_token(token)` (see `Workspace.deployment_token`,
  `_verify_token_db_sync`). Expiry has to be a sibling column compared at
  verify time, not something derived from the token itself.
- `_verify_token_db_sync` currently does a single `SELECT id FROM
  workspaces WHERE deployment_token = %s`. Adding the expiry check here
  is a one-line `AND` with no behavior change to callers.
- `RotateAgentToken`/`RevokeAgentToken` are already shared by the owner
  route and the admin/client route (same `_rotate_agent_token_db_sync` /
  `_revoke_agent_token_db_sync`), so the new expiry naturally applies to
  both without extra branching. `_setup_password_db_sync` (see Goals) is
  a separate function and needs its own one-line addition to set the
  expiry column.
- The target environment's database will be reset as part of shipping
  this change (confirmed by the project owner), so there is no existing
  `workspaces` data to migrate or backfill. The new column can be added
  with whatever constraints make sense for a fresh table (e.g.
  `NOT NULL` wherever `deployment_token` is itself set, no need to handle
  legacy `NULL` rows).
- The Dashboard currently renders the token/command card entirely from
  local React state (`rotatedOwnerToken` / client-side equivalent in
  `AgentTokenCard`) set once from the rotate response. There is no
  polling of the backend to know if a token is still valid.

## Approaches considered

**A. Add an expiry column to the existing single-token model (chosen).**
Add `deployment_token_expires_at` to `workspaces`, set it to `now() + 20
minutes` wherever a token is minted (`RotateAgentToken`,
`_setup_password_db_sync`), and check it alongside the hash in
`_verify_token_db_sync`. Minimal migration, minimal code change, and it
matches exactly what was asked: one active token at a time, now with a
lifetime. Each of the two response messages that carry a raw token
(`RotateAgentTokenResponse`, `SetupPasswordResponse`) gets the same new
`expires_at` field, and each of the two Dashboard screens that show one
runs a local countdown off of it.

**B. A new `agent_registration_tokens` table tracking every token ever
issued (its own expiry, used/unused, revoked state).** This is what would
be needed for the earlier, broader ask (list every issued token, revoke
one without touching the others, keep history). Rejected for this round:
it's real schema and API surface nobody asked for anymore once the ask
narrowed down to "one token, auto-expiring, clearly explained." Flagging
it here so it's a deliberate call, not an oversight, and because
Approach A doesn't foreclose building B later if the per-agent-token
need comes back.

## Decided

- TTL is a fixed **20 minutes**, defined once as a constant in
  `Aegis-AI-Brain` (not configurable per workspace for now).
- Rotating always grants a fresh full 20-minute window from that moment,
  same as today's "rotate always replaces the previous token" behavior.
- Revoke remains available and still takes effect immediately (no reason
  to wait out the 20 minutes if someone wants to invalidate it sooner).
- The Dashboard shows a live, self-updating indicator next to the
  token/command (e.g. "Expire dans 18:42"), which flips to an "Expiré,
  générez-en un nouveau" state on its own at zero — this is a client-side
  timer purely for UX; the server-side check at verify time is the only
  real enforcement and is authoritative regardless of what the client
  displays (e.g. after a laptop sleep/wake, a stale client countdown
  catching up is a cosmetic issue only, never a security one).
- Copy on every screen that shows a raw token (the Agents page's merged
  owner card, the shared `AgentTokenCard`, and `SetupPassword.tsx`) is
  updated to describe it as a one-time, time-limited registration
  credential, and to state plainly that already-registered agents keep
  working regardless of this token's state.
- The database is reset before this ships, so the migration just adds
  the column; there is no backfill step and no decision needed about
  what to do with pre-existing rows.

## Left to the builder

- Exact proto field number/name for the new expiry field (e.g.
  `expires_at` as `google.protobuf.Timestamp` or an RFC3339 string —
  match whatever convention the rest of `company.proto` already favors
  for timestamps), added consistently to `RotateAgentTokenResponse` and
  `SetupPasswordResponse`.
- Alembic migration filename/date, following the existing
  `YYYYMMDD_000N_<slug>.py` convention in `Aegis-AI-Brain/alembic/versions`.
- Exact countdown display format and copy wording in French, following
  the Dashboard's existing tone (see `Agents.tsx` / `AgentTokenCard.tsx`
  for precedent).
- Whether the countdown re-synchronizes from the server if the Agents
  page is left open and re-fetches agents in the background, versus
  purely relying on the client clock since generation — a reasonable
  default is purely local, since the authoritative check is server-side
  regardless.
