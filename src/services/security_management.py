"""Who may an owner reset the security of?

`users.workspace_id` is the mutable ACTIVE workspace, so it says nothing about
who manages an account. A user is "managed" by workspace X iff:
  (a) a WorkspaceMembership(user, X) exists,
  (b) the user is not X's owner,
  (c) the user owns no private workspace (self-registered accounts always own
      one; accounts created through an owner invitation never do).
"""

from collections.abc import Iterable
from uuid import UUID

from models.workspace import Workspace
from models.workspace_membership import WorkspaceMembership


def security_managed_ids(db, workspace: Workspace, user_ids: Iterable[UUID]) -> set:
    """Subset of `user_ids` managed by `workspace` (one query, no N+1).

    Membership (a) is the caller's job when it already holds the rows; this
    checks (b) and (c) for the given ids.
    """
    candidates = {u for u in user_ids if u != workspace.owner_id}
    if not candidates:
        return set()
    independent = {
        row[0]
        for row in db.query(Workspace.owner_id)
        .filter(Workspace.owner_id.in_(candidates), Workspace.visibility == "private")
        .all()
    }
    return candidates - independent


def is_security_managed_by(db, target_id: UUID, workspace_id: UUID) -> bool:
    workspace = db.get(Workspace, workspace_id)
    if workspace is None:
        return False
    if db.get(WorkspaceMembership, (target_id, workspace_id)) is None:
        return False
    return target_id in security_managed_ids(db, workspace, [target_id])
