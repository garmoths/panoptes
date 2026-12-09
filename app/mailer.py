"""Transactional mail: account recovery (no token is returned through the request API) and operator alerts."""
import smtplib
from email.message import EmailMessage

from app.config import get_settings


def send_mail(to, subject, body):
    """One plain-text message over STARTTLS with the configured SMTP account."""
    settings = get_settings()
    host, sender = settings.smtp_host, settings.smtp_from
    if not host or not sender:
        raise RuntimeError('E-posta servisi yapılandırılmadı.')
    message = EmailMessage()
    message['Subject'] = subject
    message['From'] = sender
    message['To'] = to
    message.set_content(body)
    with smtplib.SMTP(host, settings.smtp_port, timeout=10) as smtp:
        smtp.starttls()
        if settings.smtp_user:
            smtp.login(settings.smtp_user, settings.smtp_password)
        smtp.send_message(message)


def send_recovery(email, token):
    if not get_settings().recovery_mail_enabled:
        raise RuntimeError('E-posta kurtarma servisi yapılandırılmadı.')
    send_mail(email, 'Panoptes hesap kurtarma',
              'Hesap kurtarma kodunuz (15 dakika geçerli):\n\n' + token + '\n\nBu işlemi siz başlatmadıysanız kodu paylaşmayın.')
