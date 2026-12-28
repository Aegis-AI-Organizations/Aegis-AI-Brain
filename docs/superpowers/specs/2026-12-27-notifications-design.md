# In-app notifications (bell popover) and invitation emails

Date: 2026-12-27. Repos: Aegis-AI-Brain (data, events, gRPC), Aegis-AI-Api-Gateway (REST), Aegis-AI-Dashboard (UI).

## Intent and why
Today an owner who invites someone only gets a link, and nobody is told when something happens in their workspace
(a scan finishing, an agent going offline, a member joining). The owner wants a notification bell in the top bar,
like the Epitech intranet: a small popover listing recent events, with Accept / Refuse buttons directly on invitations.
Invitations must also arrive by email (that already works, but the mail is a bare one-liner and should be properly formatted).

## Goals
- Bell icon at the top right of the Dashboard header, with an unread badge, opening a popover (no dedicated page).
- Each row: relative age, short text, optional action buttons; clicking the row navigates to the related page.
- Read state, not disappearance: unread rows are highlighted (accent bar) and counted by the badge; read rows are dimmed, stay at the bottom of the list
  for 30 days, then are purged. Rows shown are marked read when the popover closes or when the row is clicked; "Tout marquer comme lu" clears the badge.
  A pending invitation always stays active (Accept / Refuse) until accepted, refused or expired, whatever its read state.
- Invitation rows carry Accept / Refuse. Clicking the row opens `/workspace-invitation` (the existing "Invitation
  à un espace partagé" page), which must work from an invitation id (no token in the URL) and gain a "Refuser" button.
- Events in v1, with recipients:
  - Invitation received: the invitee, if an account with that email exists (otherwise created at registration, see below).
  - Invitation accepted / refused: the inviting owner.
  - Role changed / removed from the workspace: the affected member.
  - Scan finished / failed, critical vulnerability found: members who can see scans of that workspace.
  - Report ready: the user who requested it.
  - Agent connected / disconnected: owners and admins of the workspace.
  - Low token balance (billing tokens): the owner.
- Invitation email rendered with the app's styling (reuse `utils/email_utils.py` rendering), French copy.

## Non-goals
- No push / websocket / browser notifications; the Dashboard polls every 30 s while the tab is visible.
- No notification about the agent registration token: it is only a one-time linking token (20 min), shown live on the Agents page.
- No per-user preferences / muting, no email digests of notifications (only invitations are emailed).
- No cross-workspace aggregation beyond the user's own notifications.

## Anti-goals
- The owner must never learn whether an invited *non-member* email already has an account (same API response and email in both cases). Inviting someone who is already a member keeps returning ALREADY_EXISTS: the owner can see the member list anyway.
- A notification must never leak data from a workspace the recipient no longer belongs to.
- No second source of truth: accepting/refusing from the bell and from the emailed link must end in the same state.

## Constraints
- Stack: Python gRPC Brain (SQLAlchemy, Alembic as sole schema source, regenerate `tests/fixtures/production_schema.txt`),
  Go Gateway (REST over gRPC), React/Panda Dashboard. Existing invitation code: `grpc_services/workspace.py`,
  table `workspace_invitations` (token stored hashed only, 72 h TTL, accept requires the invitee's email to match).
- Commit format `[TYPE] message`; each repo gets its own PR; Brain first, then Gateway, then Dashboard.
- Notifications are retained 30 days (purged lazily or by a scheduled cleanup).

## Approaches considered
- A. Treat pending invitations as the notifications (no table): cheap but only works for invitations; rejected because
  the bell must carry scans, agents, billing, etc.
- B. A real `notifications` table (chosen): `id, user_id, workspace_id, type, payload JSON, created_at, read_at`,
  one row per recipient; actionable types reference their object (e.g. invitation id) and the UI resolves state from it.
  More work, extensible, natural unread state.
- C. Frontend only: impossible, the invitee never receives the token and the backend cannot list invitations by user.

## Design
**Data (Brain).** New `notifications` table as above (index on `user_id, created_at desc`, and `user_id` where `read_at is null`).
Add `declined_at` to `workspace_invitations`. A small service `notify(user_ids, type, payload, workspace_id)` called by producers.
Invitation notification payload holds the invitation id and workspace name; its actionable state (pending / accepted / declined / expired)
is read live from the invitation row so a stale notification never offers a dead action.

**API (Brain gRPC + Gateway REST, identity = caller).**
`GET /notifications?limit&cursor` (+ unread count), `POST /notifications/read` (ids or all),
`GET /workspaces/invitations/{id}`, `POST /workspaces/invitations/{id}/accept`, `POST /workspaces/invitations/{id}/decline`.
Accept/decline by id check that the invitation email equals the caller's email and apply the same rules as the token flow
(shared workspace, not expired, not consumed); the token accept endpoint stays for the emailed link.

**Producers.** Invite -> notify invitee if user exists; on user registration, create notifications for pending invitations of that email.
Accept/decline/role change/removal in `workspace.py`; scan completion and critical findings in the scan/finding activities; report completion in
`reports/engine.py` or its caller; agent online/offline in `agent.py` and `services/agent_watcher.py`; low balance where tokens are debited
(`grpc_services/billing.py`, `scans.py`), once per threshold crossing (default 10 % of the last top-up or a fixed floor; builder picks, document it).
Agent flapping: debounce offline/online notifications (at most one per agent per 10 min).

**Dashboard.** `NotificationBell` in the layout header next to `UserMenu`; popover modelled on `WorkspaceSwitcher`/`UserMenu` behaviour
(outside click, Escape, focus return). Polling hook with 30 s interval, paused when hidden. Rows typed by `type` with an icon, text and optional actions;
unknown types render a generic row. "Tout marquer comme lu" button; the badge counts unread rows. Empty and error states in French. `/workspace-invitation` accepts an id and offers Rejoindre / Refuser.

**Email.** Replace the inline HTML in `InviteWorkspaceMember` with a rendered template from `email_utils.py`
(subject "Invitation à {espace}", button "Accepter l'invitation", same link as today).

## Decisions taken while writing (builder check; these are our calls, easy to change)
- **Bell scope:** a user-level feed. It shows notifications of the active workspace plus user-level ones (invitations,
  role changed, removed). Rows tied to a workspace the user no longer belongs to are hidden at read time (invitations and
  "removed from workspace" rows are exempt); no deletion on removal. Clicking a row of another workspace switches to it first.
- **"Admin" for agent events** means the workspace owner(s) only, never global `admin`/`superadmin` accounts that are not members.
- **Scan / critical-finding / report-ready fan-out:** every workspace member who can see scans (viewers included), one row per
  recipient per event; no aggregation in v1.
- **After a decline** the owner can invite the same email again; decline by id is idempotent.
- **`/workspace-invitation?id=`** resolves through `GET /workspaces/invitations/{id}`; the response still returns `invitation_token`
  to the owner (the Dashboard shows the link as a fallback), identical for existing and new accounts.

- **"Seen"** means displayed in a popover that is then closed (or the row clicked); opening it and leaving it open does not mark rows read.
  Hiding read rows after 24 h instead of 30 days is a possible later tweak, not v1.

## Left to the builder
Exact table/column names and migration id, gRPC message shapes, pagination details, thresholds for low balance and
which roles count as "can see scans", icon choices, test layout, and purge strategy for the 30-day retention.

## Out of scope for v1, possible later
Preferences, push, email digests, notifications for finding status changes, an "all notifications" page.
