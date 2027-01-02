from pathlib import Path


def test_base_schema_creates_scan_debug_bundle_column():
    migration = Path("alembic/versions/20260525_0001_schema_v2_2.py").read_text()

    assert 'sa.Column("debug_bundle", sa.Text(), nullable=True)' in migration


def test_base_schema_creates_scan_crew_report_columns():
    migration = Path("alembic/versions/20260525_0001_schema_v2_2.py").read_text()

    assert 'sa.Column("crew_report_json", sa.Text(), nullable=True)' in migration
    assert 'sa.Column("crew_report_markdown", sa.Text(), nullable=True)' in migration


def test_vulnerabilities_migration_adds_remediation_column():
    migration = Path(
        "alembic/versions/20261106_0003_vulnerability_remediation_field.py"
    ).read_text()

    assert 'sa.Column("remediation", sa.Text(), nullable=True)' in migration


def test_scan_proto_exposes_crewai_fields_on_get_scan_status():
    proto = Path("src/aegis/v2/scan.proto").read_text()

    assert "string crew_report_json = 8;" in proto
    assert "string crew_report_markdown = 9;" in proto


def test_scan_estimated_cost_migration_adds_column():
    migration = Path(
        "alembic/versions/20261217_0003_scan_estimated_cost.py"
    ).read_text()

    assert '"estimated_cost"' in migration
    assert "sa.Integer()" in migration


def test_token_ledger_refund_unique_index_migration():
    migration = Path(
        "alembic/versions/20261217_0004_token_ledger_refund_unique.py"
    ).read_text()

    assert '"ix_token_ledger_scan_id_reason_unique"' in migration
    assert "unique=True" in migration


def test_session_indexes_migration():
    migration = Path("alembic/versions/20261224_0008_session_indexes.py").read_text()

    assert 'down_revision = "20261224_0007"' in migration
    assert '"ix_user_sessions_user_id", "user_sessions", ["user_id"]' in migration
    assert (
        '"ix_refresh_tokens_session_id", "refresh_tokens", ["session_id"]' in migration
    )


def test_user_totp_migration_adds_columns():
    migration = Path("alembic/versions/20261228_0001_user_totp.py").read_text()

    assert 'down_revision = "20261227_0001"' in migration
    assert '"totp_secret_encrypted", sa.LargeBinary(), nullable=True' in migration
    assert '"totp_enabled_at", sa.DateTime(timezone=True), nullable=True' in migration
    assert '"totp_last_used_step", sa.Integer(), nullable=True' in migration


def test_recovery_codes_migration_creates_table():
    migration = Path("alembic/versions/20261229_0001_recovery_codes.py").read_text()

    assert 'revision = "20261229_0001"' in migration
    assert 'down_revision = "20261228_0001"' in migration
    assert '"recovery_codes"' in migration
    assert '"code_hash", sa.String(64), nullable=False' in migration
    assert '"used_at", sa.DateTime(timezone=True), nullable=True' in migration
    assert 'ondelete="CASCADE"' in migration
    assert '"ix_recovery_codes_user_hash"' in migration
    assert "unique=True" in migration


def test_webauthn_credentials_migration_creates_table():
    migration = Path(
        "alembic/versions/20261230_0001_webauthn_credentials.py"
    ).read_text()

    assert 'revision = "20261230_0001"' in migration
    assert 'down_revision = "20261229_0001"' in migration
    assert '"webauthn_credentials"' in migration
    assert '"credential_id", sa.String(512), nullable=False' in migration
    assert '"public_key", sa.LargeBinary(), nullable=False' in migration
    assert '"sign_count", sa.BigInteger()' in migration
    assert 'ondelete="CASCADE"' in migration
    assert '"ix_webauthn_credentials_credential_id"' in migration
    assert '"ix_webauthn_credentials_user_id"' in migration
    assert "unique=True" in migration


def test_support_tickets_migration_creates_tables():
    migration = Path("alembic/versions/20261231_0003_support_tickets.py").read_text()

    assert 'revision = "20261231_0003"' in migration
    assert 'down_revision = "20261231_0002"' in migration
    assert '"support_tickets"' in migration
    assert '"support_ticket_messages"' in migration
    assert '"support_ticket_attachments"' in migration
    assert 'name="support_ticket_status"' in migration
    assert '"open"' in migration
    assert '"in_progress"' in migration
    assert '"resolved"' in migration
    assert '"closed"' in migration
    assert '"workspace_id"' in migration
    assert 'ForeignKey("workspaces.id", ondelete="CASCADE")' in migration
    assert 'ForeignKey("users.id", ondelete="CASCADE")' in migration
    assert 'ForeignKey("support_tickets.id", ondelete="CASCADE")' in migration
    assert 'ForeignKey("support_ticket_messages.id", ondelete="CASCADE")' in migration
    assert '"subject", sa.String(255), nullable=False' in migration
    assert '"body", sa.Text(), nullable=False' in migration
    assert '"object_name", sa.String(512), nullable=False' in migration
    assert '"content_type", sa.String(100), nullable=False' in migration
    assert '"size_bytes", sa.BigInteger(), nullable=False' in migration
    assert '"ix_support_tickets_workspace_id_created_at"' in migration
    assert '"ix_support_tickets_status"' in migration
    assert '"ix_support_ticket_messages_ticket_id_created_at"' in migration
    assert '"ix_support_ticket_attachments_message_id"' in migration


def test_support_tickets_migration_downgrade_drops_everything():
    migration = Path("alembic/versions/20261231_0003_support_tickets.py").read_text()

    assert "def downgrade" in migration
    assert 'op.drop_table("support_ticket_attachments")' in migration
    assert 'op.drop_table("support_ticket_messages")' in migration
    assert 'op.drop_table("support_tickets")' in migration
    assert (
        'sa.Enum(name="support_ticket_status").drop(op.get_bind(), checkfirst=True)'
        in migration
    )
