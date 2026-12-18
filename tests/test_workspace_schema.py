from alembic.config import Config
from alembic.script import ScriptDirectory
from models import Base, Workspace, User


def test_workspace_metadata_supports_multiple_memberships():
    memberships = Base.metadata.tables["workspace_memberships"]
    invitations = Base.metadata.tables["workspace_invitations"]

    assert {"user_id", "workspace_id", "role"} <= set(memberships.columns.keys())
    assert {column.name for column in memberships.primary_key.columns} == {
        "user_id",
        "workspace_id",
    }
    assert {
        "workspace_id",
        "email",
        "role",
        "token_hash",
        "expires_at",
        "consumed_at",
        "invited_by",
    } <= set(invitations.columns.keys())
    assert not Workspace.__table__.c.name.unique
    assert Workspace.__table__.c.visibility.server_default.arg.text == "'private'"
    assert User.owned_workspace.property.uselist is True


def test_workspace_migration_follows_actual_head():
    script = ScriptDirectory.from_config(Config("alembic.ini"))
    assert len(script.get_heads()) == 1
    ancestors = {
        revision.revision
        for revision in script.iterate_revisions(script.get_current_head(), None)
    }
    assert "20260525_0001" in ancestors
