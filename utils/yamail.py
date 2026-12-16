import os
import smtplib
from email.mime.text import MIMEText

from dotenv import load_dotenv

load_dotenv()

SMTP_USER: str | None = os.getenv("YA_CLIENT_NAME")
SMTP_PASS: str | None = os.getenv("YA_CLIENT_SECRET")


def send_notification(subject: str, text: str, to: str):
    if SMTP_PASS is None:
        print("Notification: Yandex App Secret is not set!")
        return
    if SMTP_USER is None:
        print("Notification: Yandex User is not set!")
        return
    msg = MIMEText(text, "plain", "utf-8")
    msg["Subject"] = subject
    msg["From"] = SMTP_USER
    msg["To"] = to

    with smtplib.SMTP_SSL("smtp.yandex.ru", 465) as server:
        try:
            server.login(SMTP_USER, SMTP_PASS)
            server.send_message(msg)
        except ValueError as e:
            print("Mail: Error has occured: ", e)
