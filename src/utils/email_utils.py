import logging
from datetime import datetime, timezone
from html import escape, unescape
from urllib.parse import urlencode

from config.config import (
    FRONTEND_BASE_URL,
    ONBOARDING_EMAIL_ENABLED,
)
from services.email_service import EmailService, create_email_service

logger = logging.getLogger(__name__)

BRAND_NAME = "Aegis AI"
BRAND_TAGLINE = "Secure access workflows"
BRAND_LOGO_URL = "https://app.aegis-ai.fr/logo.png"
BRAND_LOGO_ALT = "Aegis AI Logo"
BRAND_PRIMARY = "#00f2ff"  # Neon Cyan
BRAND_PRIMARY_DEEP = "#00d9e6"  # Accent Cyan
BRAND_ACCENT = "#7000ff"  # Neon Purple
SURFACE_DARK = "#0B0D13"  # Card background
SURFACE_DARKER = "#050810"  # Shell background
TEXT_MAIN = "#e5e7eb"  # Main text
TEXT_MUTED = "#9ca3af"  # Muted text


def _build_action_url(path: str, token: str) -> str:
    base_url = FRONTEND_BASE_URL.rstrip("/")
    query = urlencode({"token": token})
    return f"{base_url}{path}?{query}"


def build_register_url(invitation_token: str) -> str:
    return _build_action_url("/register", invitation_token)


def build_setup_password_url(invitation_token: str) -> str:
    return build_register_url(invitation_token)


def build_reset_password_url(reset_token: str) -> str:
    return _build_action_url("/reset-password", reset_token)


def build_security_recovery_url(recovery_token: str) -> str:
    return _build_action_url("/recover-2fa/finish", recovery_token)


def _build_email_parts(
    *,
    recipient_name: str,
    company_name: str,
    action_url: str,
    action_label: str,
    eyebrow: str,
    headline: str,
    subheadline: str,
    intro_sentence: str,
    body_sentence: str,
    security_note: str,
    closing_line: str = "L'équipe Aegis AI",
    greeting: str | None = None,
    preheader: str | None = None,
) -> tuple[str, str]:
    safe_company_name = escape(company_name)
    safe_action_url = escape(action_url, quote=True)
    safe_action_label = escape(action_label)
    safe_eyebrow = escape(eyebrow)
    safe_headline = escape(headline)
    safe_subheadline = escape(subheadline)
    safe_intro_sentence = escape(intro_sentence)
    safe_body_sentence = escape(body_sentence)
    safe_security_note = escape(security_note)
    safe_closing_line = escape(closing_line)
    greeting = greeting or f"Bonjour {recipient_name},"
    safe_greeting = escape(greeting)
    preheader = (
        preheader
        or f"Un accès sécurisé Aegis AI est prêt pour {recipient_name} chez {company_name}."
    )

    text_body = "\n".join(
        [
            greeting,
            "",
            f"{BRAND_NAME} · {eyebrow}",
            "",
            headline,
            "",
            subheadline,
            "",
            safe_intro_sentence,
            "",
            safe_body_sentence,
            action_url,
            "",
            safe_security_note,
            "",
            safe_closing_line,
            company_name,
        ]
    )

    html_body = f"""
<html bgcolor="{SURFACE_DARKER}">
  <head>
    <meta name="color-scheme" content="light dark" />
    <meta name="supported-color-schemes" content="light dark" />
    <link href="https://fonts.googleapis.com/css2?family=Orbitron:wght@800;900&family=Inter:wght@400;500;700;800&display=swap" rel="stylesheet" />
    <style>
      body.email-body {{ margin: 0 !important; padding: 0 !important; background: {SURFACE_DARKER} !important; background-color: {SURFACE_DARKER} !important; }}
      table.email-shell, td.email-shell {{ background: {SURFACE_DARKER} !important; background-color: {SURFACE_DARKER} !important; }}
      table.email-card, td.email-card {{ background: {SURFACE_DARK} !important; background-color: {SURFACE_DARK} !important; }}
      table.email-footer, td.email-footer {{ background: #050810 !important; background-color: #050810 !important; }}
      .email-text-main {{ color: {TEXT_MAIN} !important; }}
      .email-text-muted {{ color: {TEXT_MUTED} !important; }}
      [data-ogsc] body.email-body {{ background: {SURFACE_DARKER} !important; background-color: {SURFACE_DARKER} !important; }}
      [data-ogsc] table.email-shell, [data-ogsc] td.email-shell {{ background: {SURFACE_DARKER} !important; background-color: {SURFACE_DARKER} !important; }}
      [data-ogsc] table.email-card, [data-ogsc] td.email-card {{ background: {SURFACE_DARK} !important; background-color: {SURFACE_DARK} !important; }}
      [data-ogsc] table.email-footer, [data-ogsc] td.email-footer {{ background: #050810 !important; background-color: #050810 !important; }}
      [data-ogsc] .email-text-main {{ color: {TEXT_MAIN} !important; }}
      [data-ogsc] .email-text-muted {{ color: {TEXT_MUTED} !important; }}
    </style>
  </head>
  <body class="email-body" bgcolor="{SURFACE_DARKER}" style="margin:0;padding:0;background:{SURFACE_DARKER};background-color:{SURFACE_DARKER};">
    <div style="display:none;max-height:0;overflow:hidden;opacity:0;color:transparent;font-size:1px;line-height:1px;">
      {escape(preheader)}
    </div>
    <table
      class="email-shell"
      role="presentation"
      width="100%"
      cellpadding="0"
      cellspacing="0"
      border="0"
      bgcolor="{SURFACE_DARKER}"
      style="background:{SURFACE_DARKER};background-color:{SURFACE_DARKER};padding:40px 16px;font-family:'Inter', Arial, sans-serif;color:{TEXT_MAIN};mso-table-lspace:0pt;mso-table-rspace:0pt;"
    >
      <tr>
        <td class="email-shell" align="center" bgcolor="{SURFACE_DARKER}" style="background:{SURFACE_DARKER};background-color:{SURFACE_DARKER};">
          <table
            class="email-card"
            role="presentation"
            width="600"
            cellpadding="0"
            cellspacing="0"
            border="0"
            bgcolor="{SURFACE_DARK}"
            style="width:100%;max-width:600px;background:{SURFACE_DARK};background-color:{SURFACE_DARK};border:1px solid #1e293b;border-radius:24px;overflow:hidden;mso-table-lspace:0pt;mso-table-rspace:0pt;"
          >
            <tr>
              <td class="email-card" bgcolor="{SURFACE_DARK}" style="padding:0;background:{SURFACE_DARK};background-color:{SURFACE_DARK};">
                <div style="height:4px;background-color:{BRAND_PRIMARY};line-height:4px;font-size:4px;">&nbsp;</div>
              </td>
            </tr>
            <tr>
              <td class="email-card" bgcolor="{SURFACE_DARK}" style="padding:32px 32px 24px 32px;background:{SURFACE_DARK};background-color:{SURFACE_DARK};">
                <table role="presentation" cellpadding="0" cellspacing="0" border="0" style="width:100%;">
                  <tr>
                    <td valign="middle" style="padding-right:16px;width:66px;">
                      <img src="{BRAND_LOGO_URL}" width="54" height="54" alt="{BRAND_LOGO_ALT}" style="display:block;border:0;outline:none;text-decoration:none;border-radius:12px;background-color:#0f172a;border:1px solid #1e293b;" />
                    </td>
                    <td valign="middle">
                      <div class="email-text-main" style="font-family:'Orbitron', 'Inter', sans-serif;font-size:14px;line-height:1.2;letter-spacing:0.2em;text-transform:uppercase;font-weight:900;color:{BRAND_PRIMARY};">{BRAND_NAME}</div>
                      <div class="email-text-muted" style="margin-top:4px;font-size:12px;line-height:1.4;color:{TEXT_MUTED};">{BRAND_TAGLINE}</div>
                    </td>
                    <td valign="middle" align="right" style="font-family:'Orbitron', 'Inter', sans-serif;font-size:10px;line-height:1.2;letter-spacing:0.15em;text-transform:uppercase;color:{BRAND_PRIMARY};font-weight:700;">
                      {safe_eyebrow}
                    </td>
                  </tr>
                </table>

                <div style="height:1px;background:#1e293b;margin:24px 0 24px 0;"></div>

                <div style="font-family:'Orbitron', 'Inter', sans-serif;font-size:11px;line-height:1.4;letter-spacing:0.15em;text-transform:uppercase;font-weight:900;color:{BRAND_PRIMARY};margin-bottom:8px;">
                  Cybersecurity Platform
                </div>
                <h1 class="email-text-main" style="margin:0;font-family:'Orbitron', 'Inter', sans-serif;font-size:28px;line-height:1.2;font-weight:900;letter-spacing:-0.02em;color:#ffffff;">
                  {safe_headline}
                </h1>

                <p class="email-text-main" style="margin:24px 0 12px 0;font-size:16px;line-height:1.6;font-weight:700;color:#ffffff;">
                  {safe_greeting}
                </p>
                <p class="email-text-main" style="margin:0 0 12px 0;font-size:15px;line-height:1.6;color:{TEXT_MAIN};">
                  {safe_subheadline}
                </p>
                <p class="email-text-muted" style="margin:0 0 12px 0;font-size:15px;line-height:1.6;color:{TEXT_MUTED};">
                  {safe_intro_sentence}
                </p>
                <p class="email-text-muted" style="margin:0 0 24px 0;font-size:15px;line-height:1.6;color:{TEXT_MUTED};">
                  {safe_body_sentence}
                </p>

                <table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:24px 0 24px 0;width:100%;">
                  <tr>
                    <td align="left">
                      <table role="presentation" cellpadding="0" cellspacing="0" border="0">
                        <tr>
                          <td style="border-radius:12px;background-color:{BRAND_PRIMARY};">
                            <a href="{safe_action_url}" style="display:inline-block;padding:14px 28px;color:#050810;text-decoration:none;font-family:'Orbitron', 'Inter', sans-serif;font-size:14px;line-height:1;font-weight:900;text-transform:uppercase;letter-spacing:0.1em;border-radius:12px;background-color:{BRAND_PRIMARY};">
                              {safe_action_label}
                            </a>
                          </td>
                        </tr>
                      </table>
                    </td>
                  </tr>
                </table>

                <table role="presentation" cellpadding="0" cellspacing="0" border="0" style="width:100%;margin-top:24px;">
                  <tr>
                    <td style="padding:16px;border-radius:12px;background-color:#0f172a;border:1px solid #1e293b;border-left:4px solid {BRAND_PRIMARY};">
                      <div class="email-text-main" style="font-family:'Orbitron', 'Inter', sans-serif;font-size:11px;line-height:1.4;letter-spacing:0.15em;text-transform:uppercase;font-weight:900;color:{BRAND_PRIMARY};margin-bottom:6px;">
                        Sécurité
                      </div>
                      <div class="email-text-muted" style="font-size:13px;line-height:1.6;color:{TEXT_MUTED};">
                        {safe_security_note}
                      </div>
                    </td>
                  </tr>
                </table>
              </td>
            </tr>
            <tr>
              <td class="email-footer" bgcolor="#050810" style="padding:20px 32px 24px 32px;background:#050810;background-color:#050810;border-top:1px solid #1e293b;">
                <table role="presentation" cellpadding="0" cellspacing="0" border="0" style="width:100%;">
                  <tr>
                    <td class="email-text-muted" style="font-size:13px;line-height:1.6;color:{TEXT_MUTED};font-weight:700;">
                      {safe_closing_line}
                    </td>
                    <td class="email-text-muted" align="right" style="font-size:13px;line-height:1.6;color:{TEXT_MUTED};text-align:right;">
                      {safe_company_name}
                    </td>
                  </tr>
                </table>
              </td>
            </tr>
          </table>
        </td>
      </tr>
    </table>
  </body>
</html>
""".strip()

    return text_body, html_body


def render_onboarding_invitation_email(
    *,
    owner_name: str,
    company_name: str,
    invitation_token: str,
) -> tuple[str, str, str]:
    action_url = build_register_url(invitation_token)
    intro_sentence = f"Votre espace Aegis AI pour {company_name} est prêt."
    body_sentence = (
        "Cliquez sur le bouton ci-dessous pour créer votre mot de passe "
        "et finaliser votre première connexion."
    )
    security_note = (
        "Ce lien est temporaire, à usage unique, et ne doit pas être partagé."
    )
    text_body, html_body = _build_email_parts(
        recipient_name=owner_name,
        company_name=company_name,
        action_url=action_url,
        action_label="Activer mon accès",
        eyebrow="Invitation",
        headline="Activez votre compte Aegis AI",
        subheadline="Un espace d'entreprise sécurisé vient d'être préparé pour vous.",
        intro_sentence=intro_sentence,
        body_sentence=body_sentence,
        security_note=security_note,
    )
    return "Activez votre compte Aegis AI", html_body, text_body


def render_user_invitation_email(
    *,
    user_name: str,
    company_name: str,
    invitation_token: str,
) -> tuple[str, str, str]:
    action_url = build_register_url(invitation_token)
    intro_sentence = (
        f"Vous avez ete invite a rejoindre l'espace Aegis AI de {company_name}."
    )
    body_sentence = (
        "Cliquez sur le bouton ci-dessous pour creer votre mot de passe "
        "et finaliser votre premiere connexion."
    )
    security_note = (
        "Ce lien est temporaire, a usage unique, et ne doit pas etre partage."
    )
    text_body, html_body = _build_email_parts(
        recipient_name=user_name,
        company_name=company_name,
        action_url=action_url,
        action_label="Activer mon acces",
        eyebrow="Invitation collaborateur",
        headline="Rejoignez votre espace Aegis AI",
        subheadline="Un administrateur vous a ajoute a son organisation.",
        intro_sentence=intro_sentence,
        body_sentence=body_sentence,
        security_note=security_note,
    )
    return "Activez votre acces Aegis AI", html_body, text_body


def render_workspace_invitation_email(
    *,
    workspace_name: str,
    inviter_email: str,
    url: str,
) -> tuple[str, str, str]:
    text_body, html_body = _build_email_parts(
        recipient_name="",
        company_name=workspace_name,
        action_url=url,
        action_label="Accepter l'invitation",
        eyebrow="Invitation espace de travail",
        headline=f"Rejoignez {workspace_name} sur Aegis AI",
        subheadline=f"{inviter_email} vous invite à rejoindre l'espace de travail {workspace_name}.",
        intro_sentence=(
            "Vous pourrez collaborer sur les scans, les agents et les rapports "
            "de cet espace."
        ),
        body_sentence="Cliquez sur le bouton ci-dessous pour accepter l'invitation.",
        security_note=(
            "Cette invitation est temporaire et réservée à votre adresse e-mail. "
            "Si vous ne la reconnaissez pas, vous pouvez ignorer ce message."
        ),
        greeting="Bonjour,",
        preheader=f"{inviter_email} vous invite à rejoindre {workspace_name} sur Aegis AI.",
    )
    return f"Invitation à {workspace_name}", html_body, text_body


def render_ticket_notification_email(
    *,
    ticket_subject: str,
    message_preview: str,
    url: str,
) -> tuple[str, str, str]:
    text_body, html_body = _build_email_parts(
        recipient_name="",
        company_name=BRAND_NAME,
        action_url=url,
        action_label="Voir le ticket",
        eyebrow="Support Aegis AI",
        headline=f"Nouveau message sur le ticket « {ticket_subject} »",
        subheadline="Un nouveau message a été ajouté à votre ticket de support.",
        intro_sentence=message_preview,
        body_sentence="Cliquez sur le bouton ci-dessous pour consulter le ticket et répondre.",
        security_note=(
            "Ce lien est personnel et ne doit pas être partagé. "
            "Si vous ne reconnaissez pas ce ticket, contactez le support."
        ),
        greeting="Bonjour,",
        preheader=f"Nouveau message sur le ticket « {ticket_subject} ».",
    )
    return f"Ticket « {ticket_subject} » : nouveau message", html_body, text_body


def render_access_renewal_email(
    *,
    owner_name: str,
    company_name: str,
    renewal_token: str,
) -> tuple[str, str, str]:
    action_url = build_register_url(renewal_token)
    intro_sentence = f"Votre accès Aegis AI pour {company_name} doit être renouvelé."
    body_sentence = (
        "Utilisez le lien ci-dessous pour restaurer votre accès et créer un "
        "nouveau mot de passe."
    )
    security_note = "Ce lien est temporaire, à usage unique, et expire automatiquement."
    text_body, html_body = _build_email_parts(
        recipient_name=owner_name,
        company_name=company_name,
        action_url=action_url,
        action_label="Renouveler mon accès",
        eyebrow="Renouvellement d'accès",
        headline="Restaurez votre accès Aegis AI",
        subheadline="Nous avons préparé un lien sécurisé pour reprendre le contrôle de votre compte.",
        intro_sentence=intro_sentence,
        body_sentence=body_sentence,
        security_note=security_note,
    )
    return "Renouvelez votre accès Aegis AI", html_body, text_body


def render_password_reset_email(
    *,
    user_name: str,
    workspace_name: str,
    reset_token: str,
) -> tuple[str, str, str]:
    action_url = build_reset_password_url(reset_token)
    intro_sentence = (
        f"Vous avez demandé à réinitialiser votre mot de passe pour {workspace_name}."
    )
    body_sentence = (
        "Cliquez sur le bouton ci-dessous pour choisir un nouveau mot de passe."
    )
    security_note = (
        "Ce lien est temporaire, à usage unique, et expire dans 1 heure. "
        "Si vous n'êtes pas à l'origine de cette demande, ignorez cet email."
    )
    text_body, html_body = _build_email_parts(
        recipient_name=user_name,
        company_name=workspace_name,
        action_url=action_url,
        action_label="Réinitialiser mon mot de passe",
        eyebrow="Réinitialisation",
        headline="Réinitialisez votre mot de passe",
        subheadline="Une demande de réinitialisation de mot de passe a été reçue pour votre compte.",
        intro_sentence=intro_sentence,
        body_sentence=body_sentence,
        security_note=security_note,
    )
    return "Réinitialisez votre mot de passe Aegis AI", html_body, text_body


def send_onboarding_invitation_email(
    *,
    owner_email: str,
    owner_name: str,
    company_name: str,
    invitation_token: str,
    email_service: EmailService | None = None,
) -> bool:
    if not ONBOARDING_EMAIL_ENABLED:
        logger.info("Onboarding email disabled; skipping invitation email")
        return False

    subject, html_body, text_body = render_onboarding_invitation_email(
        owner_name=owner_name,
        company_name=company_name,
        invitation_token=invitation_token,
    )

    service = email_service or create_email_service()
    try:
        service.send_email(
            to=owner_email,
            subject=subject,
            html_body=html_body,
            text_body=text_body,
        )
    except Exception:
        logger.exception(
            "Failed to send onboarding invitation email to %s", owner_email
        )
        return False

    logger.info("Onboarding invitation email sent to %s", owner_email)
    return True


def send_user_invitation_email(
    *,
    user_email: str,
    user_name: str,
    company_name: str,
    invitation_token: str,
    email_service: EmailService | None = None,
) -> bool:
    if not ONBOARDING_EMAIL_ENABLED:
        logger.info("Onboarding email disabled; skipping user invitation email")
        return False

    subject, html_body, text_body = render_user_invitation_email(
        user_name=user_name,
        company_name=company_name,
        invitation_token=invitation_token,
    )

    service = email_service or create_email_service()
    try:
        service.send_email(
            to=user_email,
            subject=subject,
            html_body=html_body,
            text_body=text_body,
        )
    except Exception:
        logger.exception("Failed to send user invitation email to %s", user_email)
        return False

    logger.info("User invitation email sent to %s", user_email)
    return True


def send_workspace_invitation_email(
    *,
    to: str,
    workspace_name: str,
    inviter_email: str,
    url: str,
    email_service: EmailService | None = None,
) -> bool:
    """Send the workspace invitation mail. Delivery errors propagate to the caller."""
    subject, html_body, text_body = render_workspace_invitation_email(
        workspace_name=workspace_name, inviter_email=inviter_email, url=url
    )
    service = email_service or create_email_service()
    service.send_email(to, subject, html_body, text_body)
    return True


def send_ticket_notification_email(
    *,
    to: str,
    ticket_subject: str,
    message_preview: str,
    url: str,
    email_service: EmailService | None = None,
) -> bool:
    """Send the ticket notification mail. Delivery errors propagate to the caller."""
    subject, html_body, text_body = render_ticket_notification_email(
        ticket_subject=ticket_subject, message_preview=message_preview, url=url
    )
    service = email_service or create_email_service()
    service.send_email(to, subject, html_body, text_body)
    return True


def render_security_reset_email(
    *,
    user_name: str,
    workspace_name: str,
    reset_at: datetime,
) -> tuple[str, str, str]:
    if reset_at.tzinfo is None:
        reset_at = reset_at.replace(tzinfo=timezone.utc)
    user_name = (user_name or "").strip()
    user_name = (user_name or "").strip()
    when = reset_at.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    text_body, html_body = _build_email_parts(
        recipient_name=user_name,
        greeting=f"Bonjour {user_name}," if user_name else "Bonjour,",
        company_name=workspace_name,
        action_url=f"{FRONTEND_BASE_URL.rstrip('/')}/login",
        action_label="Me connecter",
        eyebrow="Sécurité du compte",
        headline="Votre sécurité a été réinitialisée",
        subheadline=(
            f"Un propriétaire de l'espace de travail {workspace_name} a "
            f"réinitialisé la sécurité de votre compte (2FA, passkeys, codes "
            f"de récupération) le {when}."
        ),
        intro_sentence="Vous avez été déconnecté de tous vos appareils.",
        body_sentence=(
            "Reconnectez-vous avec votre mot de passe, puis configurez à "
            "nouveau votre authentification à deux facteurs."
        ),
        security_note=(
            "Si vous ne reconnaissez pas cette action, changez votre mot de "
            "passe et contactez le support."
        ),
        preheader=f"La sécurité de votre compte Aegis AI a été réinitialisée dans {workspace_name}.",
    )
    return "Votre sécurité Aegis AI a été réinitialisée", html_body, text_body


def send_security_reset_email(
    *,
    to: str,
    user_name: str,
    workspace_name: str,
    reset_at: datetime,
    email_service: EmailService | None = None,
) -> bool:
    """Notify a member their security was reset. Delivery errors propagate."""
    subject, html_body, text_body = render_security_reset_email(
        user_name=user_name, workspace_name=workspace_name, reset_at=reset_at
    )
    service = email_service or create_email_service()
    service.send_email(to, subject, html_body, text_body)
    return True


def render_security_alert_email(
    *,
    user_name: str,
    title: str,
    lines: list[str],
) -> tuple[str, str, str]:
    user_name = (user_name or "").strip()
    lines = [line for line in lines if line]
    text_body, html_body = _build_email_parts(
        recipient_name=user_name,
        greeting=f"Bonjour {user_name}," if user_name else "Bonjour,",
        company_name=BRAND_NAME,
        action_url=f"{FRONTEND_BASE_URL.rstrip('/')}/login",
        action_label="Me connecter",
        eyebrow="Alerte de sécurité",
        headline=title,
        subheadline=lines[0] if lines else "",
        intro_sentence="",
        body_sentence=" · ".join(lines[1:]),
        security_note=(
            "Si ce n'est pas vous, changez votre mot de passe et retirez vos passkeys."
        ),
        preheader=title,
    )
    # _build_email_parts pre-escapes the text body; undo it for plain text.
    return title, html_body, unescape(text_body)


def send_security_alert_email(
    *,
    to: str,
    user_name: str,
    title: str,
    lines: list[str],
    email_service: EmailService | None = None,
) -> bool:
    """Notify a user of a sensitive account change. Delivery errors propagate."""
    subject, html_body, text_body = render_security_alert_email(
        user_name=user_name, title=title, lines=lines
    )
    service = email_service or create_email_service()
    service.send_email(to, subject, html_body, text_body)
    return True


def send_access_renewal_email(
    *,
    owner_email: str,
    owner_name: str,
    company_name: str,
    renewal_token: str,
    email_service: EmailService | None = None,
) -> bool:
    if not ONBOARDING_EMAIL_ENABLED:
        logger.info("Onboarding email disabled; skipping renewal email")
        return False

    subject, html_body, text_body = render_access_renewal_email(
        owner_name=owner_name,
        company_name=company_name,
        renewal_token=renewal_token,
    )

    service = email_service or create_email_service()
    try:
        service.send_email(
            to=owner_email,
            subject=subject,
            html_body=html_body,
            text_body=text_body,
        )
    except Exception:
        logger.exception("Failed to send access renewal email to %s", owner_email)
        return False

    logger.info("Access renewal email sent to %s", owner_email)
    return True


def send_password_reset_email(
    *,
    user_email: str,
    user_name: str,
    workspace_name: str,
    reset_token: str,
    email_service: EmailService | None = None,
) -> bool:
    if not ONBOARDING_EMAIL_ENABLED:
        logger.info("Onboarding email disabled; skipping password reset email")
        return False

    subject, html_body, text_body = render_password_reset_email(
        user_name=user_name,
        workspace_name=workspace_name,
        reset_token=reset_token,
    )

    service = email_service or create_email_service()
    try:
        service.send_email(
            to=user_email,
            subject=subject,
            html_body=html_body,
            text_body=text_body,
        )
    except Exception:
        logger.exception("Failed to send password reset email to %s", user_email)
        return False

    logger.info("Password reset email sent to %s", user_email)
    return True


def render_security_recovery_requested_email(
    *,
    user_name: str,
    executable_at: datetime,
    finalize_url: str,
) -> tuple[str, str, str]:
    if executable_at.tzinfo is None:
        executable_at = executable_at.replace(tzinfo=timezone.utc)
    user_name = (user_name or "").strip()
    when = executable_at.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    text_body, html_body = _build_email_parts(
        recipient_name=user_name,
        greeting=f"Bonjour {user_name}," if user_name else "Bonjour,",
        company_name="Aegis AI",
        action_url=finalize_url,
        action_label="Ouvrir la page de récupération",
        eyebrow="Sécurité du compte",
        headline="Demande de récupération reçue",
        subheadline=(
            "Nous avons reçu une demande de suppression du deuxième facteur "
            "de votre compte."
        ),
        intro_sentence=f"Elle pourra être finalisée à partir du {when}.",
        body_sentence=(
            "À partir de cette date, la page de récupération vous permettra "
            "de la finaliser avec votre mot de passe. Elle vous permet aussi "
            "de l'annuler à tout moment."
        ),
        security_note=(
            "Si ce n'est pas vous, ouvrez le lien pour annuler la demande, "
            "puis changez votre mot de passe."
        ),
        preheader="Une récupération de votre deuxième facteur a été demandée.",
    )
    return "Demande de récupération de votre sécurité Aegis AI", html_body, text_body


def send_security_recovery_requested_email(
    *,
    to: str,
    user_name: str,
    executable_at: datetime,
    finalize_url: str,
    cancel_url: str,
    email_service: EmailService | None = None,
) -> bool:
    """Tell the user a recovery was requested. Delivery errors propagate.

    cancel_url is the same page as finalize_url (cancel is an action there)."""
    subject, html_body, text_body = render_security_recovery_requested_email(
        user_name=user_name, executable_at=executable_at, finalize_url=finalize_url
    )
    service = email_service or create_email_service()
    service.send_email(to, subject, html_body, text_body)
    return True


def render_security_recovery_completed_email(
    *, user_name: str | None
) -> tuple[str, str, str]:
    user_name = (user_name or "").strip()
    text_body, html_body = _build_email_parts(
        recipient_name=user_name,
        greeting=f"Bonjour {user_name}," if user_name else "Bonjour,",
        company_name="Aegis AI",
        action_url=f"{FRONTEND_BASE_URL.rstrip('/')}/login",
        action_label="Me connecter",
        eyebrow="Sécurité du compte",
        headline="Votre deuxième facteur a été supprimé",
        subheadline=(
            "La récupération est terminée : le deuxième facteur de votre "
            "compte a été supprimé."
        ),
        intro_sentence="Vous avez été déconnecté de tous vos appareils.",
        body_sentence=(
            "Reconnectez-vous avec votre mot de passe, puis configurez à "
            "nouveau votre authentification à deux facteurs."
        ),
        security_note=(
            "Si vous ne reconnaissez pas cette action, changez votre mot de "
            "passe et contactez le support."
        ),
        preheader="Le deuxième facteur de votre compte Aegis AI a été supprimé.",
    )
    return "Votre deuxième facteur Aegis AI a été supprimé", html_body, text_body


def send_security_recovery_completed_email(
    *,
    to: str,
    user_name: str | None,
    email_service: EmailService | None = None,
) -> bool:
    """Confirm the recovery was completed. Delivery errors propagate."""
    subject, html_body, text_body = render_security_recovery_completed_email(
        user_name=user_name
    )
    service = email_service or create_email_service()
    service.send_email(to, subject, html_body, text_body)
    return True
