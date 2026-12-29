import smtplib
import sys
from email.message import EmailMessage

DESTINO = sys.argv[1] if len(sys.argv) > 1 else "demo@example.test"

msg = EmailMessage()
msg["From"] = "loja@sistema-teste.local"
msg["To"] = DESTINO
msg["Subject"] = "Confirmação de cadastro"
msg.set_content(
    "Olá!\n\n"
    "Esta mensagem foi enviada por SMTP para o FakeID local.\n"
    "Se ela apareceu na caixa de entrada, a integração está funcionando."
)

with smtplib.SMTP("127.0.0.1", 1025, timeout=10) as smtp:
    smtp.send_message(msg)

print("Mensagem enviada para o FakeID.")
