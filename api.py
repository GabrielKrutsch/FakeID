from flask import Flask, jsonify, request
from datetime import datetime, timezone
from email.parser import BytesParser
from email import policy
from aiosmtpd.controller import Controller
import random
import secrets
import sqlite3
import os

app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE_DIR, "fakeid_mail.sqlite3")

HTTP_HOST = "127.0.0.1"
HTTP_PORT = 5001
SMTP_HOST = "127.0.0.1"
SMTP_PORT = 1025

FIRST = ["Lucas", "Gabriel", "Ana", "Beatriz", "Ricardo", "Julia", "Marcos", "Larissa"]
LAST = ["Silva", "Santos", "Oliveira", "Souza", "Pereira", "Costa", "Rodrigues", "Almeida"]
PRODUCTS = [
    "Smartphone X", "Fone Bluetooth", "Teclado Mecânico",
    "Monitor 4K", "Mouse Gamer", "Cabo HDMI 2.1"
]


def db():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    conn.execute("""
        CREATE TABLE IF NOT EXISTS mail (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            recipient TEXT NOT NULL,
            sender TEXT NOT NULL,
            subject TEXT NOT NULL,
            body TEXT NOT NULL,
            created_at TEXT NOT NULL,
            is_read INTEGER NOT NULL DEFAULT 0,
            folder TEXT NOT NULL DEFAULT 'inbox'
        )
    """)

    columns = {
        row["name"]
        for row in conn.execute("PRAGMA table_info(mail)").fetchall()
    }
    if "is_read" not in columns:
        conn.execute(
            "ALTER TABLE mail ADD COLUMN is_read INTEGER NOT NULL DEFAULT 0"
        )
        conn.commit()

    if "folder" not in columns:
        conn.execute(
            "ALTER TABLE mail ADD COLUMN folder TEXT NOT NULL DEFAULT 'inbox'"
        )
        conn.commit()

    return conn


def save_mail(recipient, sender, subject, body):
    recipient = str(recipient).strip().lower()[:320]
    sender = str(sender).strip()[:320] or "Sistema de teste"
    subject = str(subject).strip()[:200] or "(Sem assunto)"
    body = str(body)[:10000]

    if not recipient.endswith("@example.test"):
        return None

    with db() as conn:
        cur = conn.execute("""
            INSERT INTO mail(recipient, sender, subject, body, created_at)
            VALUES (?, ?, ?, ?, ?)
        """, (
            recipient, sender, subject, body,
            datetime.now(timezone.utc).isoformat(timespec="seconds")
        ))
        return cur.lastrowid


def extract_text(message):
    if message.is_multipart():
        for part in message.walk():
            if part.get_content_type() == "text/plain":
                disposition = str(part.get("Content-Disposition", ""))
                if "attachment" not in disposition.lower():
                    try:
                        return part.get_content()
                    except Exception:
                        pass
        return "(Mensagem sem versão em texto simples.)"

    try:
        return message.get_content()
    except Exception:
        payload = message.get_payload(decode=True) or b""
        return payload.decode(message.get_content_charset() or "utf-8", errors="replace")


class FakeIDMailHandler:
    async def handle_DATA(self, server, session, envelope):
        try:
            message = BytesParser(policy=policy.default).parsebytes(envelope.content)
            subject = str(message.get("subject") or "(Sem assunto)")
            body = extract_text(message)

            saved = 0
            for recipient in envelope.rcpt_tos:
                if save_mail(recipient, envelope.mail_from, subject, body):
                    saved += 1

            print(f"[SMTP] Mensagens salvas: {saved}")
            return "250 Message accepted for delivery"

        except Exception as exc:
            print(f"[SMTP] Erro: {exc}")
            return "451 Erro temporario ao processar mensagem"


def identity():
    name = random.choice(FIRST) + " " + random.choice(LAST)
    email = name.lower().replace(" ", ".") + "." + secrets.token_hex(4) + "@example.test"

    history = [
        {
            "item": random.choice(PRODUCTS),
            "valor": round(random.uniform(50, 2500), 2),
            "data": datetime.now().date().isoformat()
        }
        for _ in range(random.randint(1, 5))
    ]

    return {
        "nome": name,
        "email": email,
        "cpf": "TEST-" + str(random.randint(100000000, 999999999)),
        "cartao": "TEST-CARD-" + str(random.randint(10000000, 99999999)),
        "historico": history,
        "status_email": f"SMTP local {SMTP_HOST}:{SMTP_PORT}"
    }


@app.get("/status")
def status():
    return jsonify({
        "status": "online",
        "api": f"http://{HTTP_HOST}:{HTTP_PORT}",
        "smtp": f"{SMTP_HOST}:{SMTP_PORT}",
        "mail": "local-smtp-test"
    })


@app.get("/generate")
def generate():
    return jsonify(identity())


@app.get("/generate-batch")
def batch():
    try:
        n = int(request.args.get("quantidade", 10))
    except (ValueError, TypeError):
        return jsonify({"erro": "Quantidade invalida"}), 400

    n = max(1, min(n, 100))
    return jsonify({
        "quantidade": n,
        "identidades": [identity() for _ in range(n)]
    })


@app.get("/mail")
def list_mail():
    recipient = request.args.get("email", "").strip().lower()

    if not recipient.endswith("@example.test"):
        return jsonify({"erro": "E-mail de teste invalido"}), 400

    with db() as conn:
        rows = conn.execute("""
            SELECT id, recipient, sender, subject, body, created_at, is_read, folder
            FROM mail
            WHERE recipient = ?
            ORDER BY id DESC
            LIMIT 100
        """, (recipient,)).fetchall()

    return jsonify({"mensagens": [dict(row) for row in rows]})


@app.post("/mail")
def send_test_mail():
    data = request.get_json(silent=True) or {}
    recipient = str(data.get("email", "")).strip().lower()
    sender = str(data.get("remetente", "Sistema de teste"))[:150]
    subject = str(data.get("assunto", "Mensagem de teste"))[:200]
    body = str(data.get("mensagem", ""))[:10000]

    if not recipient.endswith("@example.test") or not body.strip():
        return jsonify({
            "erro": "Informe um e-mail @example.test e uma mensagem"
        }), 400

    mid = save_mail(recipient, sender, subject, body)
    return jsonify({"ok": True, "id": mid}), 201


@app.patch("/mail/<int:mail_id>/read")
def mark_mail_read(mail_id):
    data = request.get_json(silent=True) or {}
    recipient = str(data.get("email", "")).strip().lower()

    if not recipient.endswith("@example.test"):
        return jsonify({"erro": "E-mail de teste invalido"}), 400

    with db() as conn:
        cur = conn.execute(
            "UPDATE mail SET is_read = 1 WHERE id = ? AND recipient = ?",
            (mail_id, recipient)
        )

    return jsonify({"ok": cur.rowcount > 0, "lida": cur.rowcount > 0})


@app.patch("/mail/<int:mail_id>/unread")
def mark_mail_unread(mail_id):
    data = request.get_json(silent=True) or {}
    recipient = str(data.get("email", "")).strip().lower()

    if not recipient.endswith("@example.test"):
        return jsonify({"erro": "E-mail de teste invalido"}), 400

    with db() as conn:
        cur = conn.execute(
            "UPDATE mail SET is_read = 0 WHERE id = ? AND recipient = ?",
            (mail_id, recipient)
        )

    return jsonify({"ok": cur.rowcount > 0, "nao_lida": cur.rowcount > 0})


@app.patch("/mail/<int:mail_id>/archive")
def archive_mail(mail_id):
    data = request.get_json(silent=True) or {}
    recipient = str(data.get("email", "")).strip().lower()
    with db() as conn:
        cur = conn.execute(
            "UPDATE mail SET folder = 'archive' WHERE id = ? AND recipient = ?",
            (mail_id, recipient)
        )
    return jsonify({"ok": cur.rowcount > 0, "arquivada": cur.rowcount > 0})


@app.patch("/mail/<int:mail_id>/trash")
def trash_mail(mail_id):
    data = request.get_json(silent=True) or {}
    recipient = str(data.get("email", "")).strip().lower()
    with db() as conn:
        cur = conn.execute(
            "UPDATE mail SET folder = 'trash' WHERE id = ? AND recipient = ?",
            (mail_id, recipient)
        )
    return jsonify({"ok": cur.rowcount > 0, "lixeira": cur.rowcount > 0})


@app.patch("/mail/<int:mail_id>/restore")
def restore_mail(mail_id):
    data = request.get_json(silent=True) or {}
    recipient = str(data.get("email", "")).strip().lower()
    with db() as conn:
        cur = conn.execute(
            "UPDATE mail SET folder = 'inbox' WHERE id = ? AND recipient = ?",
            (mail_id, recipient)
        )
    return jsonify({"ok": cur.rowcount > 0, "restaurada": cur.rowcount > 0})


@app.delete("/mail/<int:mail_id>/permanent")
def delete_mail_permanently(mail_id):
    data = request.get_json(silent=True) or {}
    recipient = str(data.get("email", "")).strip().lower()
    with db() as conn:
        cur = conn.execute(
            "DELETE FROM mail WHERE id = ? AND recipient = ? AND folder = 'trash'",
            (mail_id, recipient)
        )
    return jsonify({"ok": cur.rowcount > 0, "excluida": cur.rowcount > 0})


@app.delete("/mail/<int:mail_id>")
def delete_mail(mail_id):
    data = request.get_json(silent=True) or {}
    recipient = str(data.get("email", "")).strip().lower()

    with db() as conn:
        cur = conn.execute(
            "UPDATE mail SET folder = 'trash' WHERE id = ? AND recipient = ?",
            (mail_id, recipient)
        )

    return jsonify({"excluida": cur.rowcount > 0, "lixeira": cur.rowcount > 0})


if __name__ == "__main__":
    db().close()

    controller = Controller(
        FakeIDMailHandler(),
        hostname=SMTP_HOST,
        port=SMTP_PORT
    )

    try:
        controller.start()
        print(f"[SMTP] FakeID ouvindo em {SMTP_HOST}:{SMTP_PORT}")
        print(f"[API] FakeID em http://{HTTP_HOST}:{HTTP_PORT}")
        print("[SMTP] Ambiente local de testes - sem TLS/autenticacao.")
        app.run(
            host=HTTP_HOST,
            port=HTTP_PORT,
            debug=False,
            use_reloader=False
        )
    finally:
        controller.stop()
