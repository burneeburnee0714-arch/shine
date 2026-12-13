import getpass

import pymysql
from werkzeug.security import generate_password_hash

username = input("Админы нэвтрэх нэр: ").strip()
password = getpass.getpass("Нууц үг (бичихэд харагдахгүй): ")
confirm = getpass.getpass("Нууц үг давтах: ")

if len(username) < 3 or username.isdigit():
    raise SystemExit("Нэвтрэх нэр 3+ тэмдэгт, зөвхөн тооноос бүрдэх ёсгүй.")
if len(password) < 6 or password != confirm:
    raise SystemExit("Нууц үг 6+ тэмдэгт байх ба давтсантай таарах ёстой.")

db = pymysql.connect(host="localhost", user="root", password="",
                     database="malchin_db", charset="utf8mb4")
try:
    with db.cursor() as cur:
        cur.execute(
            "UPDATE users SET username = %s, password_hash = %s "
            "WHERE is_admin = 1 ORDER BY id LIMIT 1",
            (username, generate_password_hash(password)))
        changed = cur.rowcount
    db.commit()
except pymysql.err.IntegrityError:
    raise SystemExit("Энэ нэвтрэх нэр өөр хэрэглэгч дээр аль хэдийн байна.")
finally:
    db.close()

print("Амжилттай шинэчлэгдлээ." if changed else "Админ хэрэглэгч олдсонгүй.")