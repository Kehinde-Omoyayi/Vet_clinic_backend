
import smtplib

from celery import shared_task
from django.conf import settings
from django.core.mail import EmailMultiAlternatives


@shared_task(
    bind=True,
    name="base_auth.send_email",
    ignore_result=True,
    autoretry_for=(
        OSError,
        smtplib.SMTPServerDisconnected,
        smtplib.SMTPConnectError,
    ),
    retry_backoff=True,
    retry_jitter=True,
    retry_kwargs={"max_retries": 3},
)
def send_email_task(
    self,
    subject,
    message,
    recipient_list,
    from_email=None,
    html_message=None,
    cc=None,
    bcc=None,
    reply_to=None,
):
    recipients = [recipient_list] if isinstance(recipient_list, str) else list(recipient_list or [])

    if not recipients:
        raise ValueError("At least one email recipient is required.")

    if not subject or not message:
        raise ValueError("Email subject and message are required.")

    email = EmailMultiAlternatives(
        subject=subject,
        body=message,
        from_email=from_email or settings.DEFAULT_FROM_EMAIL,
        to=recipients,
        cc=list(cc or []),
        bcc=list(bcc or []),
        reply_to=list(reply_to or []),
    )

    if html_message:
        email.attach_alternative(html_message, "text/html")

    sent = email.send(fail_silently=False)

    if sent != 1:
        raise smtplib.SMTPServerDisconnected(
            "The email server did not confirm message delivery."
        )

    return sent
