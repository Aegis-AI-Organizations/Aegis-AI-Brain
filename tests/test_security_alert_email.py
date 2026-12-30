from unittest.mock import MagicMock

from utils.email_utils import render_security_alert_email, send_security_alert_email

SAFETY = "Si ce n'est pas vous, changez votre mot de passe et retirez vos passkeys."


def test_subject_is_title_and_lines_present():
    subject, html, text = render_security_alert_email(
        user_name="Alice",
        title="Mot de passe modifié",
        lines=["Ligne un", "Ligne deux"],
    )
    assert subject == "Mot de passe modifié"
    for line in ("Ligne un", "Ligne deux"):
        assert line in text
        assert line in html
    assert "Alice" in text and "Alice" in html


def test_safety_sentence_present():
    _, html, text = render_security_alert_email(
        user_name="Alice", title="T", lines=["x"]
    )
    assert SAFETY in text
    assert SAFETY in html.replace("&#x27;", "'")


def test_html_is_escaped():
    _, html, _ = render_security_alert_email(
        user_name="<script>alert(1)</script>",
        title="T",
        lines=["<script>bad()</script>"],
    )
    assert "<script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "&lt;script&gt;bad()&lt;/script&gt;" in html


def test_empty_lines_and_name():
    subject, html, text = render_security_alert_email(user_name="", title="T", lines=[])
    assert subject == "T"
    assert SAFETY in text


def test_send_calls_service_once():
    service = MagicMock()
    assert (
        send_security_alert_email(
            to="a@b.fr",
            user_name="Alice",
            title="Titre",
            lines=["l1"],
            email_service=service,
        )
        is True
    )
    service.send_email.assert_called_once()
    to, subject, html, text = service.send_email.call_args.args
    assert to == "a@b.fr" and subject == "Titre"
    assert "l1" in html and "l1" in text
