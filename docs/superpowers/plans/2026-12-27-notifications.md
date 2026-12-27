# In-app notifications Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A notification bell with popover in the Dashboard, backed by a `notifications` table, with invitation Accept/Refuse, 12 event types, and a formatted invitation email.

**Architecture:** Proto defines `NotificationService` and three id-based invitation RPCs. The Brain stores one row per recipient, producers insert rows next to the state change they report, the Gateway proxies REST to gRPC, the Dashboard polls every 30 s and renders rows by `type` (French copy lives in the Dashboard, rows carry only `type` + `payload_json`).

**Tech Stack:** Protobuf/buf, Python gRPC + SQLAlchemy + Alembic + psycopg (Brain), Go/Gin (Gateway), React/Panda/vitest (Dashboard).

**Spec:** `docs/superpowers/specs/2026-12-27-notifications-design.md` (Brain repo).

## Global Constraints
- Commit format `[TYPE] message in English`; one PR per repo, merged in order Proto → Brain → Gateway → Dashboard.
- Alembic is the only schema source: after the migration, regenerate `tests/fixtures/production_schema.txt` (throwaway Postgres, see `tests/test_schema_matches_production.py`).
- Run `ruff format` (Brain), `gofmt` (Gateway), `npx prettier --write` + `pre-commit run --from-ref origin/main --to-ref HEAD` (Dashboard) before each push.
- Notification types, exact strings: `invitation_received`, `invitation_accepted`, `invitation_declined`, `role_changed`, `removed_from_workspace`, `scan_completed`, `scan_failed`, `critical_vulnerability`, `report_ready`, `agent_connected`, `agent_disconnected`, `low_balance`.
- Retention 30 days (lazy purge inside ListNotifications); poll interval 30 s; agent online/offline debounce 10 min per agent; low-balance threshold constant `LOW_BALANCE_THRESHOLD = 50` tokens, fired only when a debit crosses from `>= 50` to `< 50` (our call).
- Never reveal whether a non-member email has an account; already-member invite keeps `ALREADY_EXISTS`.
- "Admin" in agent events = workspace members with role `owner`. Scan/finding/report fan-out = all workspace members (viewers included).
- Bell shows: rows whose `workspace_id` equals the caller's active workspace, plus user-level types (`invitation_received`, `role_changed`, `removed_from_workspace`) regardless of workspace. User-level rows link to `/workspace-invitation?id=…` or `/workspace`, never switching workspace.

## Review Focus
- Invitee clicks Accept twice / accepts then clicks the emailed link: second attempt returns the same final state, no duplicate membership (tests in Task 4).
- Invitation expires or is revoked while the bell still shows it: `action_state` is `expired`/`declined`, buttons disappear (Task 4, Task 11).
- Invitee registers after being invited: pending invitations appear in the bell at first login (Task 4).
- A member removed from a workspace stops seeing its scan/agent rows but still sees the removal row (Task 3).
- Notification flood: a scan with 200 findings creates one `critical_vulnerability` row per recipient, not one per finding (Task 6).
- Polling hidden tab / failing API: no error toast loop, badge keeps last value (Task 10).

---

## File Structure
- Proto: `aegis/v2/notification.proto` (new), `aegis/v2/company.proto` (3 RPCs).
- Brain: `alembic/versions/20261227_0001_notifications.py`, `src/models/notification.py`, `src/services/notifications.py` (insert helpers + fan-out), `src/grpc_services/notifications.py` (service), edits in `workspace.py`, `auth.py`, `scans.py`, `agent.py`, `agent_watcher.py`, `billing.py`, `activities/db_activities.py`, `utils/email_utils.py`, `grpc_server.py` (register service).
- Gateway: `internal/api/handlers/notification_handlers.go` (new), edits in `workspace_handlers.go`, `internal/agrpc/client.go`, `internal/api/server.go`.
- Dashboard: `src/hooks/useNotifications.ts`, `src/components/layout/NotificationBell.tsx`, `src/components/layout/NotificationRow.tsx`, `src/lib/notifications.ts` (type → icon/text/link), edit `AdminLayout.tsx`, `src/pages/AcceptWorkspaceInvitation.tsx`.

---

### Task 1: Proto contract and generated code
**Files:** Create `Aegis-AI-Proto/aegis/v2/notification.proto`; modify `company.proto`; regenerate with `buf generate`; copy generated Python to Brain `src/aegis/v2/` and Go to Gateway `internal/grpc/aegis/v2/` and `internal/agrpc/aegis/v2/` the same way the previous proto change was done (compare file names/paths with `git log -- internal/agrpc` in the Gateway).
**Produces (exact):**
- `service NotificationService { rpc ListNotifications(ListNotificationsRequest) returns (ListNotificationsResponse); rpc MarkNotificationsRead(MarkNotificationsReadRequest) returns (MarkNotificationsReadResponse); }`
- `ListNotificationsRequest{int32 limit=1; string before=2;}` (`before` = RFC3339 `created_at` cursor, empty = newest; limit default 30, max 100).
- `Notification{string id=1; string type=2; string workspace_id=3; string payload_json=4; google.protobuf.Timestamp created_at=5; bool read=6; string action_state=7;}` — `action_state` is `""` except for `invitation_received` where it is `pending|accepted|declined|expired`.
- `ListNotificationsResponse{repeated Notification notifications=1; int32 unread_count=2;}`; `MarkNotificationsReadRequest{repeated string ids=1; bool all=2;}`; `MarkNotificationsReadResponse{int32 unread_count=1;}`.
- In `WorkspaceService`: `GetWorkspaceInvitation(GetWorkspaceInvitationRequest{string invitation_id=1;}) returns (GetWorkspaceInvitationResponse{string id=1; string workspace_id=2; string workspace_name=3; string role=4; string invited_by_email=5; string state=6; google.protobuf.Timestamp expires_at=7;})`, `AcceptWorkspaceInvitationById(AcceptWorkspaceInvitationByIdRequest{string invitation_id=1;}) returns (AcceptWorkspaceInvitationResponse)` (reuse existing response), `DeclineWorkspaceInvitation(DeclineWorkspaceInvitationRequest{string invitation_id=1;}) returns (DeclineWorkspaceInvitationResponse{})`.
- [ ] Add messages/RPCs; [ ] `buf lint && buf generate` passes; [ ] commit `[ADD] Add notification service and id-based invitation RPCs`; [ ] copy generated code into Brain and Gateway (separate commits in their branches); [ ] open and merge the Proto PR.

### Task 2: Brain — table, model, migration
**Files:** Create `alembic/versions/20261227_0001_notifications.py` (revises `20261224_0008`), `src/models/notification.py`; modify `src/models/workspace_invitation.py` (+`declined_at: Mapped[datetime | None]`), `src/models/__init__.py`; regenerate `tests/fixtures/production_schema.txt`.
**Produces:** `Notification(id uuid pk default uuid4, user_id FK users.id ondelete CASCADE, workspace_id FK workspaces.id ondelete CASCADE nullable, type String(40), payload JSONB server_default '{}', created_at timestamptz default CURRENT_TIMESTAMP, read_at timestamptz nullable)`; indexes `ix_notifications_user_created (user_id, created_at DESC)` and `ix_notifications_unread (user_id) WHERE read_at IS NULL`.
- [ ] Test in `tests/test_models.py`: insert a Notification and a declined invitation, read them back. [ ] Run, FAIL. [ ] Model + migration. [ ] `tests/test_schema_matches_production.py` passes after regenerating the fixture. [ ] Commit `[ADD] Add notifications table and invitation declined_at`.

### Task 3: Brain — notification service and gRPC API
**Files:** Create `src/services/notifications.py`, `src/grpc_services/notifications.py`; modify `src/grpc_server.py`; test `tests/test_notifications_service.py` (follow `test_workspace_company.py` fixtures).
**Interfaces (produces):**
- `notify_users(db, user_ids: Iterable[UUID], type: str, payload: dict, workspace_id: UUID | None = None) -> None` (SQLAlchemy session, caller commits).
- `notify_workspace_members(cur, workspace_id: UUID, type: str, payload: dict, roles: set[str] | None = None, exclude_user_id: UUID | None = None) -> int` (psycopg cursor for the raw-SQL worker paths; `roles=None` = all members).
- `NotificationService.ListNotifications` / `MarkNotificationsRead` with `@with_identity(verified_only=True)`.
**Behavior to test:** list returns newest first, filtered by the visibility rule in Global Constraints (active workspace + user-level types); rows older than 30 days are deleted lazily; `unread_count` counts only visible unread rows; rows are returned in strict `created_at DESC` order with their `read` flag (the Dashboard puts unread first); `MarkNotificationsRead(ids)` only touches the caller's rows; `all=true` marks every visible row; another user's id is ignored; invitation rows get `action_state` from the invitation (`pending` unless consumed/declined/expired).
- [ ] Tests for each behavior above (name them `test_list_hides_other_workspace_rows`, `test_list_keeps_removed_row_after_leaving`, `test_mark_read_ignores_foreign_ids`, `test_purges_older_than_30_days`, `test_action_state_for_expired_invitation`). [ ] FAIL. [ ] Implement. [ ] PASS. [ ] Commit `[FEAT] Add the notification service and gRPC API`.

### Task 4: Brain — invitations by id, email, registration hook
**Files:** modify `src/grpc_services/workspace.py`, `src/grpc_services/auth.py` (registration), `src/utils/email_utils.py` (+`render_workspace_invitation_email(workspace_name, inviter_email, url)` and `send_workspace_invitation_email(...)`, same style as `render_user_invitation_email`); tests in `tests/test_workspace_company.py`, `tests/test_email_utils.py`, `tests/test_auth_service.py`.
**Behavior:**
- `InviteWorkspaceMember`: unchanged response; after creating the invitation, if a user with that email exists, `notify_users(..., "invitation_received", {"invitation_id", "workspace_name", "role", "invited_by_email"}, workspace_id)`; email now sent through `send_workspace_invitation_email` (subject `Invitation à {workspace}`, button `Accepter l'invitation`, same URL as today).
- Registration: after creating a user, create `invitation_received` rows for every unconsumed, undeclined, unexpired `workspace_invitations` of that email.
- `GetWorkspaceInvitation(id)`, `AcceptWorkspaceInvitationById(id)`, `DeclineWorkspaceInvitation(id)`: caller email must equal invitation email (`PERMISSION_DENIED` otherwise, `NOT_FOUND` for unknown id); accept applies the same rules and error codes as `AcceptWorkspaceInvitation` (extract a shared `_accept(db, invitation, user)`); decline sets `declined_at`, idempotent; both notify the inviter (`invitation_accepted` / `invitation_declined`, payload `{"invitation_id","workspace_name","member_email"}`). Accepting an already-accepted invitation by the same member returns the workspace with no duplicate membership and no second notification.
- [ ] Tests: `test_invite_creates_notification_for_existing_user`, `test_invite_unknown_email_creates_no_notification`, `test_register_backfills_pending_invitations`, `test_accept_by_id_wrong_email_denied`, `test_accept_by_id_twice_is_idempotent`, `test_decline_notifies_owner_and_allows_reinvite`, `test_invitation_email_has_button_and_link`. [ ] FAIL. [ ] Implement. [ ] PASS. [ ] Commit `[FEAT] Invitation notifications, id-based accept/decline and formatted email`.

### Task 5: Brain — membership events
**Files:** `src/grpc_services/workspace.py` (`UpdateWorkspaceMember`, `RemoveWorkspaceMember`), tests in `tests/test_workspace_company.py`.
- Role change → `role_changed` to the member, payload `{"workspace_name","role"}`; removal → `removed_from_workspace`, payload `{"workspace_name"}`, `workspace_id` set (user-level, so it stays visible).
- [ ] Tests `test_role_change_notifies_member`, `test_removal_notifies_member_and_hides_workspace_rows`. [ ] Implement. [ ] Commit `[FEAT] Notify members of role changes and removal`.

### Task 6: Brain — scan, finding and report events
**Files:** `src/activities/db_activities.py` (`_execute_status_update`, `_execute_save_vulnerabilities`, `_execute_generate_and_store_pdf_report`), `src/grpc_services/scans.py` if the cancel path updates status; tests in `tests/test_activities.py`.
- On terminal status `COMPLETED`/`FAILED` (not `CANCELLED`): `notify_workspace_members(cur, workspace_id_of_scan, "scan_completed"|"scan_failed", {"scan_id","target"})` in the same transaction as the update, once (guard with `cur.rowcount` and the previous status ≠ new).
- In `_execute_save_vulnerabilities`: if any saved finding has severity `CRITICAL`, one `critical_vulnerability` per recipient, payload `{"scan_id","count"}`.
- Report generation success → `report_ready` to members, payload `{"scan_id"}`; (requester-only targeting is dropped: the activity has no requester, so all members; our call).
- [ ] Tests `test_scan_completed_notifies_members_once`, `test_cancelled_scan_does_not_notify`, `test_200_findings_one_critical_notification`, `test_report_ready_notifies`. [ ] Implement. [ ] Commit `[FEAT] Notify members of scan, critical finding and report events`.

### Task 7: Brain — agent events
**Files:** `src/grpc_services/agent.py` (status transitions at lines ~174/217), `src/services/agent_watcher.py` (`_handle_agent_offline`); tests `tests/test_agent_service.py`.
- Transition into online (`IDLE`/`ONLINE`) from `OFFLINE`/new → `agent_connected`; `_handle_agent_offline` → `agent_disconnected`; recipients = members with role `owner`; payload `{"agent_id","agent_name"}`; skip if a notification of the same type for the same `agent_id` exists in the last 10 min.
- [ ] Tests `test_agent_offline_notifies_owner`, `test_agent_flapping_is_debounced`, `test_viewer_not_notified`. [ ] Implement. [ ] Commit `[FEAT] Notify owners when agents connect or disconnect`.

### Task 8: Brain — low balance
**Files:** `src/grpc_services/billing.py` (adjust at line ~126-130) and the scan debit path in `src/grpc_services/scans.py` (~218) if it bypasses `billing.py`; `src/config/config.py` (+`LOW_BALANCE_THRESHOLD = 50`); tests `tests/test_billing_service.py`.
- When a debit moves balance from `>= threshold` to `< threshold`: `low_balance` to the workspace owner(s), payload `{"balance"}`; credits and further debits below the threshold do not notify.
- [ ] Tests `test_low_balance_fires_once_on_crossing`, `test_no_notification_when_already_below`. [ ] Implement. [ ] Commit `[FEAT] Notify the owner when the token balance runs low`. [ ] Brain full pytest + ruff + schema test green, open Brain PR.

### Task 9: Gateway — REST
**Files:** create `internal/api/handlers/notification_handlers.go`; modify `workspace_handlers.go`, `internal/agrpc/client.go` (+`NotificationService` field, methods `ListNotifications(ctx, limit int32, before string)`, `MarkNotificationsRead(ctx, ids []string, all bool)`, `GetWorkspaceInvitation(ctx, id)`, `AcceptWorkspaceInvitationByID(ctx, id)`, `DeclineWorkspaceInvitation(ctx, id)`), `internal/api/server.go`; tests next to handlers (follow existing handler tests).
- Routes (all `middleware.RequirePermission(middleware.ScopeAuthRead)`): `GET /notifications` → `{notifications:[{id,type,workspace_id,payload,created_at,read,action_state}], unread_count}` (`payload` is the parsed JSON object); `POST /notifications/read` body `{ids?:[string], all?:bool}` → `{unread_count}`; `GET /workspaces/invitations/:id`; `POST /workspaces/invitations/:id/accept` → same body as the token accept; `POST /workspaces/invitations/:id/decline` → 204. Errors through the existing `workspaceErrorStatus`.
- [ ] Handler tests with a fake gRPC client: 200 mapping, bad body 400, `PERMISSION_DENIED` → 403, `NOT_FOUND` → 404. [ ] Implement. [ ] `go test ./... && gofmt -l .` clean. [ ] Commit `[FEAT] Expose notifications and id-based invitation routes` and open PR.

### Task 10: Dashboard — data hook
**Files:** create `src/hooks/useNotifications.ts`, `src/lib/notifications.ts`; tests `src/test/useNotifications.test.tsx`.
**Produces:** `useNotifications(): { notifications: AppNotification[]; unreadCount: number; markRead(ids: string[]): Promise<void>; markAllRead(): Promise<void>; refresh(): Promise<void>; error: boolean }`; `AppNotification = { id; type: NotificationType; workspaceId: string; payload: Record<string, unknown>; createdAt: string; read: boolean; actionState: "" | "pending" | "accepted" | "declined" | "expired" }`; `describeNotification(n): { icon: LucideIcon; text: string; tone: "info"|"success"|"danger"|"warning"; href: string }` (French copy, one entry per type in Global Constraints; unknown type → generic "Nouvelle notification" row).
- Polls `GET /notifications` every 30 s only while `document.visibilityState === "visible"`; on error keeps the previous list and sets `error`; no polling when logged out.
- [ ] Tests `polls every 30s`, `pauses when hidden`, `keeps last value on error`, `describeNotification covers every type`. [ ] Implement. [ ] Commit `[FEAT] Add the notifications polling hook`.

### Task 11: Dashboard — bell, popover, rows, layout
**Files:** create `NotificationBell.tsx`, `NotificationRow.tsx`; modify `src/components/layout/AdminLayout.tsx` (the desktop layout has **no top bar** today: add a slim top-right bar on `md+` holding the bell, and put the bell right-aligned in the existing mobile header); tests `src/test/NotificationBell.test.tsx`, `src/test/AdminLayout` existing tests updated.
- Bell: `aria-label="Notifications"`, badge with `unreadCount` (capped `9+`, hidden at 0), popover modelled on `WorkspaceSwitcher` (outside click, Escape, focus return). Title "Notifications", button "Tout marquer comme lu". Row: relative age ("il y a 2 h"), text, accent bar when unread, dimmed when read, unread rows first then read rows by `createdAt`. Invitation rows with `actionState==="pending"` show "Accepter" / "Refuser" (calls `POST /workspaces/invitations/:id/accept|decline`, then refresh and, on accept, refetch workspaces); clicking the row navigates to `href` and marks it read. Closing the popover marks the shown unread rows read. Empty state "Aucune notification". Error state keeps rows and shows a muted "Actualisation impossible".
- [ ] Tests `shows badge count`, `closing marks shown rows read`, `accept button calls accept and refreshes`, `expired invitation shows no buttons`, `empty state`, `Escape closes`. [ ] Implement. [ ] Commit `[FEAT] Add the notification bell and popover`.

### Task 12: Dashboard — invitation page by id
**Files:** `src/pages/AcceptWorkspaceInvitation.tsx`, `src/test/AcceptWorkspaceInvitation.test.tsx`.
- Accept `?id=` (new) in addition to `?token=` (kept for emailed links); with `id`: `GET /workspaces/invitations/:id` to show workspace name, role, inviter, state; buttons "Rejoindre l'espace" / "Refuser"; non-pending states show a plain message ("Cette invitation a expiré", "Vous avez déjà rejoint cet espace", "Invitation refusée") and a link to the dashboard.
- [ ] Tests `loads by id`, `decline calls endpoint and redirects`, `expired state hides actions`, `token flow unchanged`. [ ] Implement. [ ] Commit `[FEAT] Open workspace invitations by id and allow refusing`.

### Task 13: End-to-end check and PRs
- [ ] Restart `aegis-brain`, run the migration; with Playwright (two browser contexts): owner shares workspace and invites an existing user → email in Mailpit, invitee bell shows the invitation, Accept → owner's bell shows `invitation_accepted`; decline path; badge count and marking read on close.
- [ ] Open the Gateway and Dashboard PRs, wait for green CI, merge in order Proto → Brain → Gateway → Dashboard (ask before `--admin`).
