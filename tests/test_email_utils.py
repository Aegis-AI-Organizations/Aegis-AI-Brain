from datetime import datetime, timezone
import json
from unittest.mock import MagicMock, patch

import pytest

from services.email_service import (
    MailpitEmailService,
    ProductionEmailService,
    create_email_service,
)
from utils.email_utils import (
    build_reset_password_url,
    build_setup_password_url,
    render_access_renewal_email,
    render_onboarding_invitation_email,
    render_password_reset_email,
    send_access_renewal_email,
    send_onboarding_invitation_email,
    send_password_reset_email,
)


def test_render_password_reset_email_contains_reset_link():
    subject, html_body, text_body = render_password_reset_email(
        user_name="User",
        workspace_name="Acme",
        reset_token="reset_token",
    )
    url = build_reset_password_url("reset_token")

    assert "Réinitialis" in subject
    assert url in text_body
    assert "reset-password?token=reset_token" in html_body
    assert "Réinitialiser mon mot de passe" in html_body


def test_send_password_reset_email_disabled():
    fake_service = MagicMock()

    with patch("utils.email_utils.ONBOARDING_EMAIL_ENABLED", False):
        sent = send_password_reset_email(
            user_email="user@test.com",
            user_name="User",
            workspace_name="Acme",
            reset_token="reset_token",
            email_service=fake_service,
        )

    assert sent is False
    fake_service.send_email.assert_not_called()


def test_send_password_reset_email_uses_injected_service():
    fake_service = MagicMock()

    with patch("utils.email_utils.ONBOARDING_EMAIL_ENABLED", True):
        sent = send_password_reset_email(
            user_email="user@test.com",
            user_name="User",
            workspace_name="Acme",
            reset_token="reset_token",
            email_service=fake_service,
        )

    assert sent is True
    fake_service.send_email.assert_called_once()
    call = fake_service.send_email.call_args.kwargs
    assert call["to"] == "user@test.com"
    assert "reset-password?token=reset_token" in call["text_body"]


def test_build_setup_password_url():
    assert (
        build_setup_password_url("aegis_inv_token+with spaces")
        == "http://localhost/register?token=aegis_inv_token%2Bwith+spaces"
    )


def test_render_onboarding_invitation_email_contains_register_link():
    subject, html_body, text_body = render_onboarding_invitation_email(
        owner_name="Owner",
        company_name="Acme",
        invitation_token="aegis_inv_token",
    )

    assert subject == "Activez votre compte Aegis AI"
    assert "https://app.aegis-ai.fr/logo.png" in html_body
    assert "Secure access workflows" in html_body
    assert "Aegis AI" in html_body
    assert "register?token=aegis_inv_token" in html_body
    assert "register?token=aegis_inv_token" in text_body
    assert "multipart" not in html_body.lower()


def test_render_access_renewal_email_contains_register_link():
    subject, html_body, text_body = render_access_renewal_email(
        owner_name="Owner",
        company_name="Acme",
        renewal_token="renewal_token",
    )

    assert subject == "Renouvelez votre accès Aegis AI"
    assert "https://app.aegis-ai.fr/logo.png" in html_body
    assert "Secure access workflows" in html_body
    assert "register?token=renewal_token" in html_body
    assert "register?token=renewal_token" in text_body
    assert "Renouveler mon accès" in html_body


def test_send_onboarding_invitation_email_disabled():
    fake_service = MagicMock()

    with patch("utils.email_utils.ONBOARDING_EMAIL_ENABLED", False):
        sent = send_onboarding_invitation_email(
            owner_email="owner@test.com",
            owner_name="Owner",
            company_name="Acme",
            invitation_token="aegis_inv_token",
            email_service=fake_service,
        )

    assert sent is False
    fake_service.send_email.assert_not_called()


def test_send_onboarding_invitation_email_uses_injected_service():
    fake_service = MagicMock()

    with patch("utils.email_utils.ONBOARDING_EMAIL_ENABLED", True):
        sent = send_onboarding_invitation_email(
            owner_email="owner@test.com",
            owner_name="Owner",
            company_name="Acme",
            invitation_token="aegis_inv_token",
            email_service=fake_service,
        )

    assert sent is True
    fake_service.send_email.assert_called_once()
    call = fake_service.send_email.call_args.kwargs
    assert call["to"] == "owner@test.com"
    assert call["subject"] == "Activez votre compte Aegis AI"
    assert "register?token=aegis_inv_token" in call["text_body"]
    assert "register?token=aegis_inv_token" in call["html_body"]


def test_send_onboarding_invitation_email_swallows_delivery_errors():
    fake_service = MagicMock()
    fake_service.send_email.side_effect = OSError("SMTP unavailable")

    with patch("utils.email_utils.ONBOARDING_EMAIL_ENABLED", True):
        sent = send_onboarding_invitation_email(
            owner_email="owner@test.com",
            owner_name="Owner",
            company_name="Acme",
            invitation_token="aegis_inv_token",
            email_service=fake_service,
        )

    assert sent is False
    fake_service.send_email.assert_called_once()


def test_send_access_renewal_email_uses_injected_service():
    fake_service = MagicMock()

    with patch("utils.email_utils.ONBOARDING_EMAIL_ENABLED", True):
        sent = send_access_renewal_email(
            owner_email="owner@test.com",
            owner_name="Owner",
            company_name="Acme",
            renewal_token="renewal-token",
            email_service=fake_service,
        )

    assert sent is True
    fake_service.send_email.assert_called_once()
    call = fake_service.send_email.call_args.kwargs
    assert call["to"] == "owner@test.com"
    assert call["subject"] == "Renouvelez votre accès Aegis AI"
    assert "register?token=renewal-token" in call["text_body"]
    assert "register?token=renewal-token" in call["html_body"]


def test_send_access_renewal_email_swallows_delivery_errors():
    fake_service = MagicMock()
    fake_service.send_email.side_effect = OSError("SMTP unavailable")

    with patch("utils.email_utils.ONBOARDING_EMAIL_ENABLED", True):
        sent = send_access_renewal_email(
            owner_email="owner@test.com",
            owner_name="Owner",
            company_name="Acme",
            renewal_token="renewal-token",
            email_service=fake_service,
        )

    assert sent is False
    fake_service.send_email.assert_called_once()


def test_create_email_service_uses_mailpit_outside_production():
    service = create_email_service(env="dev")
    assert isinstance(service, MailpitEmailService)
    assert service.host == "localhost"
    assert service.port == 1025


def test_create_email_service_wires_configured_from_email():
    with patch("services.email_service.SMTP_FROM_EMAIL", "noreply@aegis-ai.fr"):
        mailpit_service = create_email_service(env="dev")
        with patch("services.email_service.AEGIS_EMAIL_API_KEY", "secret-key"):
            production_service = create_email_service(env="dev")

    assert mailpit_service.from_email == "noreply@aegis-ai.fr"
    assert production_service.from_email == "noreply@aegis-ai.fr"


def test_create_email_service_prefers_production_when_api_key_is_set():
    with patch("services.email_service.AEGIS_EMAIL_API_KEY", "secret-key"):
        service = create_email_service(env="dev")

    assert isinstance(service, ProductionEmailService)
    assert service.api_key == "secret-key"


def test_create_email_service_uses_production_in_production():
    with patch("services.email_service.AEGIS_EMAIL_API_KEY", "secret-key"):
        service = create_email_service(env="production")

    assert isinstance(service, ProductionEmailService)
    assert service.api_key == "secret-key"


def test_mailpit_email_service_sends_plain_smtp_message():
    smtp = MagicMock()
    smtp.__enter__.return_value = smtp

    with patch("services.email_service.smtplib.SMTP", return_value=smtp) as mock_smtp:
        service = MailpitEmailService()
        sent = service.send_email(
            to="owner@test.com",
            subject="Hello",
            html_body="<p>Hello</p>",
            text_body="Hello",
        )

    assert sent is True
    mock_smtp.assert_called_once_with("localhost", 1025, timeout=10)
    smtp.send_message.assert_called_once()
    message = smtp.send_message.call_args.args[0]
    assert message["From"] == "Aegis AI Team <team@aegis-ai.fr>"
    assert message["To"] == "owner@test.com"
    assert message["Subject"] == "Hello"
    assert message.get_content_type() == "multipart/alternative"
    assert message.get_body(preferencelist=("plain",)).get_content().strip() == "Hello"
    assert (
        message.get_body(preferencelist=("html",)).get_content().strip()
        == "<p>Hello</p>"
    )


def test_production_email_service_posts_to_api():
    response = MagicMock()
    response.__enter__.return_value = response
    response.status = 200
    response.getcode.return_value = 200

    with patch("services.email_service.urlopen", return_value=response) as mock_urlopen:
        service = ProductionEmailService(
            api_key="re_secret",
            api_url="https://api.resend.com/emails",
        )
        sent = service.send_email(
            to="owner@test.com",
            subject="Hello",
            html_body="<p>Hello</p>",
            text_body="Hello",
        )

    assert sent is True
    request = mock_urlopen.call_args.args[0]
    assert request.full_url == "https://api.resend.com/emails"
    assert request.get_header("Authorization") == "Bearer re_secret"
    body = json.loads(request.data.decode("utf-8"))
    assert body["from"] == "Aegis AI Team <team@aegis-ai.fr>"
    assert body["to"] == ["owner@test.com"]
    assert body["subject"] == "Hello"
    assert body["html"] == "<p>Hello</p>"
    assert body["text"] == "Hello"


def test_production_email_service_requires_api_key():
    service = ProductionEmailService(api_key="")

    with pytest.raises(RuntimeError, match="AEGIS_EMAIL_API_KEY"):
        service.send_email(
            to="owner@test.com",
            subject="Hello",
            html_body="<p>Hello</p>",
            text_body="Hello",
        )


def test_invitation_email_has_button_and_link():
    from utils.email_utils import (
        render_workspace_invitation_email,
        send_workspace_invitation_email,
    )

    subject, html_body, text_body = render_workspace_invitation_email(
        workspace_name="Team <b>",
        inviter_email="owner@example.com",
        url="https://app.example.com/workspace-invitation?token=abc&x=1",
    )
    assert subject == "Invitation à Team <b>"
    assert "Accepter l&#x27;invitation" in html_body  # HTML-escaped apostrophe
    assert 'href="https://app.example.com/workspace-invitation?token=abc&amp;x=1"' in (
        html_body
    )
    assert "Team &lt;b&gt;" in html_body and "Team <b>" not in html_body
    assert "owner@example.com" in html_body
    assert "https://app.example.com/workspace-invitation?token=abc&x=1" in text_body
    assert "owner@example.com" in text_body

    service = MagicMock()
    send_workspace_invitation_email(
        to="guest@example.com",
        workspace_name="Team",
        inviter_email="owner@example.com",
        url="https://app.example.com/x",
        email_service=service,
    )
    service.send_email.assert_called_once()
    assert service.send_email.call_args.args[1] == "Invitation à Team"


def test_security_recovery_requested_email_content():
    from utils.email_utils import render_security_recovery_requested_email

    when = datetime(2027, 1, 2, 14, 5, tzinfo=timezone.utc)
    url = "https://app.example/recover-2fa/finish?token=aegis_rec_SECRET"
    subject, html, text = render_security_recovery_requested_email(
        user_name="Ana", executable_at=when, finalize_url=url
    )
    assert "2027-01-02 14:05 UTC" in text and "2027-01-02 14:05 UTC" in html
    assert "annuler" in text and "mot de passe" in text
    assert "Bonjour Ana" in text
    assert text.count("aegis_rec_SECRET") == 1
    assert html.count("aegis_rec_SECRET") == 1
    assert "None" not in text and "None" not in html


def test_security_recovery_completed_email_content():
    from utils.email_utils import render_security_recovery_completed_email

    subject, html, text = render_security_recovery_completed_email(user_name=None)
    assert "deuxième facteur" in text
    assert "None" not in text and "None" not in html
    assert "aegis_rec_" not in text


def test_send_security_recovery_emails_use_service_and_propagate_errors():
    from unittest.mock import MagicMock
    from utils.email_utils import (
        send_security_recovery_completed_email,
        send_security_recovery_requested_email,
    )

    svc = MagicMock()
    when = datetime(2027, 1, 2, tzinfo=timezone.utc)
    assert send_security_recovery_requested_email(
        to="a@b.c",
        user_name="A",
        executable_at=when,
        finalize_url="https://x/recover-2fa/finish?token=t",
        cancel_url="https://x/recover-2fa/finish?token=t",
        email_service=svc,
    )
    assert send_security_recovery_completed_email(
        to="a@b.c", user_name="A", email_service=svc
    )
    assert svc.send_email.call_count == 2
    svc.send_email.side_effect = RuntimeError("smtp")
    with pytest.raises(RuntimeError):
        send_security_recovery_completed_email(
            to="a@b.c", user_name="A", email_service=svc
        )


def test_build_security_recovery_url():
    from utils.email_utils import build_security_recovery_url

    url = build_security_recovery_url("aegis_rec_x")
    assert url.endswith("/recover-2fa/finish?token=aegis_rec_x")
