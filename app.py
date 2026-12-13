"""Малчдад зориулсан эрүүл мэндийн боловсрол олгох вэб (Flask + MySQL)."""
import os
import re
import secrets
from functools import wraps

import pymysql
import pymysql.cursors
from flask import (Flask, abort, flash, g, jsonify, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

import chatbot
import content
from chatbot import get_reply
from locations import AIMAG_SUM, OTHER

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
VIDEO_DIR = os.path.join(BASE_DIR, "static", "videos")
ALLOWED_VIDEO_EXT = {".mp4", ".webm"}

# MySQL тохиргоо (XAMPP-ийн анхны утгууд)
DB_HOST = os.environ.get("DB_HOST", "localhost")
DB_USER = os.environ.get("DB_USER", "root")
DB_PASS = os.environ.get("DB_PASS", "")
DB_NAME = os.environ.get("DB_NAME", "malchin_db")

app = Flask(__name__)
# Бодит ашиглалтад SECRET_KEY-г орчны хувьсагчаар заавал солино уу.
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-solih-heregtei-nuuts-tuuh")
app.config["MAX_CONTENT_LENGTH"] = 300 * 1024 * 1024  # видео upload дээд хэмжээ 300MB
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"


# ----------------------------- Өгөгдлийн сан (MySQL) -----------------------------
def connect(database=DB_NAME):
    return pymysql.connect(
        host=DB_HOST, user=DB_USER, password=DB_PASS, database=database,
        charset="utf8mb4", cursorclass=pymysql.cursors.DictCursor,
    )


def get_db():
    if "db" not in g:
        g.db = connect()
    return g.db


def q(sql, args=()):
    """Query ажиллуулаад cursor буцаана. Жишээ: q("SELECT ...", (id,)).fetchone()"""
    cur = get_db().cursor()
    cur.execute(sql, args)
    return cur


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


SCHEMA = [
    """CREATE TABLE IF NOT EXISTS users (
        id INT AUTO_INCREMENT PRIMARY KEY,
        full_name VARCHAR(150) NOT NULL,
        phone VARCHAR(20) NOT NULL UNIQUE,
        aimag VARCHAR(100),
        sum VARCHAR(100),
        is_admin TINYINT NOT NULL DEFAULT 0,
        password_hash VARCHAR(255) NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    ) CHARACTER SET utf8mb4""",
    """CREATE TABLE IF NOT EXISTS consultations (
        id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NOT NULL,
        topic VARCHAR(255) NOT NULL,
        message TEXT NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users (id)
    ) CHARACTER SET utf8mb4""",
    """CREATE TABLE IF NOT EXISTS videos (
        id INT AUTO_INCREMENT PRIMARY KEY,
        title VARCHAR(255) NOT NULL,
        category VARCHAR(100) NOT NULL,
        description TEXT,
        steps TEXT,
        duration VARCHAR(50),
        youtube_id VARCHAR(20),
        file_name VARCHAR(255),
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    ) CHARACTER SET utf8mb4""",
    """CREATE TABLE IF NOT EXISTS video_progress (
        user_id INT NOT NULL,
        video_id INT NOT NULL,
        watched_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY (user_id, video_id)
    ) CHARACTER SET utf8mb4""",
]


def init_db():
    os.makedirs(VIDEO_DIR, exist_ok=True)

    # Database байхгүй бол үүсгэнэ
    root = connect(database=None)
    with root.cursor() as cur:
        cur.execute(f"CREATE DATABASE IF NOT EXISTS `{DB_NAME}` "
                    "CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci")
    root.commit()
    root.close()

    db = connect()
    with db.cursor() as cur:
        for stmt in SCHEMA:
            cur.execute(stmt)

        cur.execute("SHOW COLUMNS FROM users LIKE 'username'")
        if not cur.fetchone():
            cur.execute("ALTER TABLE users ADD COLUMN username VARCHAR(50) NULL UNIQUE AFTER phone")

        cur.execute("SELECT 1 FROM users WHERE is_admin = 1")
        if not cur.fetchone():
            cur.execute("SELECT MIN(id) AS m FROM users")
            first = cur.fetchone()["m"]
            if first is not None:
                cur.execute("UPDATE users SET is_admin = 1 WHERE id = %s", (first,))

        cur.execute("SELECT 1 FROM videos")
        if not cur.fetchone():
            for v in content.VIDEO_SEED:
                cur.execute(
                    "INSERT INTO videos (title, category, description, steps, duration) "
                    "VALUES (%s,%s,%s,%s,%s)",
                    (v["title"], v["category"], v["description"], "\n".join(v["steps"]), v["duration"]))
    db.commit()
    db.close()


# ----------------------------- Хамгаалалт (CSRF) -----------------------------
def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_hex(16)
    return session["_csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def csrf_protect():
    if request.method == "POST":
        sent = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token", "")
        expected = session.get("_csrf", "")
        if not sent or not expected or not secrets.compare_digest(sent.encode(), expected.encode()):
            abort(400)


@app.before_request
def load_user():
    g.user = None
    uid = session.get("user_id")
    if uid is not None:
        g.user = q("SELECT * FROM users WHERE id = %s", (uid,)).fetchone()


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            if request.path.startswith("/api/"):
                return jsonify({"error": "Эхлээд нэвтэрнэ үү"}), 401
            flash("Эхлээд нэвтэрнэ үү.", "warning")
            target = "admin_login" if request.path.startswith("/admin") else "login"
            return redirect(url_for(target, next=request.path))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if not g.user["is_admin"]:
            abort(403)
        return view(*args, **kwargs)
    return wrapped


def safe_next(target):
    """Зөвхөн сайтын дотоод хаяг руу чиглүүлнэ."""
    if target and target.startswith("/") and not target.startswith("//"):
        return target
    return url_for("index")


# ----------------------------- Видео туслах -----------------------------
YT_RE = re.compile(r"(?:youtube\.com/(?:watch\?(?:.*&)?v=|embed/|shorts/)|youtu\.be/)([A-Za-z0-9_-]{11})")


def youtube_id(url):
    m = YT_RE.search(url or "")
    return m.group(1) if m else None


def video_dict(row, watched_ids=()):
    d = dict(row)
    d["steps_list"] = [s for s in (row["steps"] or "").split("\n") if s.strip()]
    d["file_url"] = url_for("static", filename="videos/" + row["file_name"]) if row["file_name"] else None
    d["has_media"] = bool(row["youtube_id"] or row["file_name"])
    d["watched"] = row["id"] in watched_ids
    return d


def watched_set():
    if g.user is None:
        return set()
    rows = q("SELECT video_id FROM video_progress WHERE user_id = %s", (g.user["id"],)).fetchall()
    return {r["video_id"] for r in rows}


# ----------------------------- Нүүр, бүртгэл, нэвтрэлт -----------------------------
@app.route("/")
def index():
    watched = watched_set()
    latest = [video_dict(r, watched) for r in q("SELECT * FROM videos ORDER BY id DESC LIMIT 3").fetchall()]
    return render_template("index.html", diseases=content.DISEASES[:3], tips=content.PRIORITY_TIPS, latest=latest)


@app.route("/register", methods=["GET", "POST"])
def register():
    if g.user:
        return redirect(url_for("index"))
    form = {"full_name": "", "phone": "", "aimag": "", "sum": "", "sum_other": ""}
    if request.method == "POST":
        for k in form:
            form[k] = request.form.get(k, "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")

        errors = []
        if len(form["full_name"]) < 2:
            errors.append("Нэрээ оруулна уу.")
        if not re.fullmatch(r"[0-9]{8}", form["phone"]):
            errors.append("Утасны дугаар 8 оронтой тоо байх ёстой.")
        if form["aimag"] not in AIMAG_SUM:
            errors.append("Аймгаа жагсаалтаас сонгоно уу.")
            sum_value = ""
        elif form["sum"] == OTHER:
            sum_value = form["sum_other"]
            if len(sum_value) < 2:
                errors.append("Сумын нэрээ бичнэ үү.")
        elif form["sum"] in AIMAG_SUM[form["aimag"]]:
            sum_value = form["sum"]
        else:
            sum_value = ""
            errors.append("Сумаа жагсаалтаас сонгоно уу.")
        if len(password) < 6:
            errors.append("Нууц үг хамгийн багадаа 6 тэмдэгт байна.")
        if password != confirm:
            errors.append("Нууц үг давтан оруулсантай таарахгүй байна.")

        if not errors:
            db = get_db()
            is_admin = 0 if q("SELECT 1 FROM users").fetchone() else 1  # эхний хэрэглэгч админ
            try:
                q("INSERT INTO users (full_name, phone, aimag, sum, is_admin, password_hash) "
                  "VALUES (%s,%s,%s,%s,%s,%s)",
                  (form["full_name"], form["phone"], form["aimag"], sum_value, is_admin,
                   generate_password_hash(password)))
                db.commit()
            except pymysql.err.IntegrityError:
                db.rollback()
                errors.append("Энэ утасны дугаараар бүртгэл үүссэн байна.")
            else:
                flash("Амжилттай бүртгэгдлээ. Одоо нэвтэрнэ үү.", "success")
                return redirect(url_for("login"))
        for e in errors:
            flash(e, "danger")
    return render_template("register.html", form=form, aimag_sum=AIMAG_SUM, other=OTHER)


@app.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("index"))
    if request.method == "POST":
        phone = request.form.get("phone", "").strip()
        password = request.form.get("password", "")
        user = q("SELECT * FROM users WHERE phone = %s", (phone,)).fetchone()
        # Админ хаяг энд нэвтэрдэггүй, /admin/login хуудсаар нэвтэрнэ
        if user and not user["is_admin"] and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            flash(f"Тавтай морил, {user['full_name']}!", "success")
            return redirect(safe_next(request.args.get("next")))
        flash("Утасны дугаар эсвэл нууц үг буруу байна.", "danger")
    return render_template("login.html")


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if g.user:
        return redirect(url_for("index"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = None
        if username:
            user = q("SELECT * FROM users WHERE username = %s AND is_admin = 1", (username,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            flash(f"Тавтай морил, {user['full_name']}!", "success")
            return redirect(safe_next(request.args.get("next")))
        flash("Нэвтрэх нэр эсвэл нууц үг буруу байна.", "danger")
    return render_template("admin_login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("Системээс гарлаа.", "success")
    return redirect(url_for("index"))


# ----------------------------- Мэдлэгийн сан -----------------------------
@app.route("/knowledge")
@login_required
def knowledge():
    risk = request.args.get("risk", "")
    items = [d for d in content.DISEASES if not risk or d["risk"] == risk]
    return render_template("knowledge.html", diseases=items, risk=risk)


@app.route("/knowledge/<disease_id>")
@login_required
def disease_detail(disease_id):
    disease = next((d for d in content.DISEASES if d["id"] == disease_id), None)
    if disease is None:
        abort(404)
    return render_template("disease.html", d=disease)


# ----------------------------- Видео хичээл -----------------------------
@app.route("/videos")
@login_required
def videos():
    cat = request.args.get("cat", "")
    if cat in content.VIDEO_CATEGORIES:
        rows = q("SELECT * FROM videos WHERE category = %s ORDER BY id", (cat,)).fetchall()
    else:
        cat = ""
        rows = q("SELECT * FROM videos ORDER BY id").fetchall()
    watched = watched_set()
    total = q("SELECT COUNT(*) AS c FROM videos").fetchone()["c"]
    return render_template("videos.html", videos=[video_dict(r, watched) for r in rows], cat=cat,
                           categories=content.VIDEO_CATEGORIES, done=len(watched), total=total)


@app.route("/videos/<int:video_id>")
@login_required
def video_detail(video_id):
    row = q("SELECT * FROM videos WHERE id = %s", (video_id,)).fetchone()
    if row is None:
        abort(404)
    related = q("SELECT * FROM videos WHERE category = %s AND id != %s LIMIT 3",
                (row["category"], video_id)).fetchall()
    return render_template("video.html", v=video_dict(row, watched_set()), related=related)


@app.route("/videos/<int:video_id>/watched", methods=["POST"])
@login_required
def video_watched(video_id):
    db = get_db()
    if q("SELECT 1 FROM video_progress WHERE user_id=%s AND video_id=%s",
         (g.user["id"], video_id)).fetchone():
        q("DELETE FROM video_progress WHERE user_id=%s AND video_id=%s", (g.user["id"], video_id))
    else:
        q("INSERT INTO video_progress (user_id, video_id) VALUES (%s, %s)", (g.user["id"], video_id))
    db.commit()
    return redirect(url_for("video_detail", video_id=video_id))


@app.route("/admin/videos/new", methods=["GET", "POST"])
@admin_required
def video_new():
    form = {"title": "", "category": "", "description": "", "steps": "", "duration": "", "youtube": ""}
    if request.method == "POST":
        for k in form:
            form[k] = request.form.get(k, "").strip()
        file = request.files.get("file")
        errors = []
        if len(form["title"]) < 3:
            errors.append("Гарчиг дор хаяж 3 тэмдэгт байна.")
        if form["category"] not in content.VIDEO_CATEGORIES:
            errors.append("Ангилал сонгоно уу.")
        yt = None
        if form["youtube"]:
            yt = youtube_id(form["youtube"])
            if not yt:
                errors.append("YouTube холбоос танигдсангүй.")
        ext = ""
        if file and file.filename:
            ext = os.path.splitext(file.filename)[1].lower()
            if ext not in ALLOWED_VIDEO_EXT:
                errors.append("Зөвхөн .mp4 эсвэл .webm файл оруулна.")
        if not errors:
            file_name = None
            if file and file.filename:
                file_name = secrets.token_hex(8) + ext
                file.save(os.path.join(VIDEO_DIR, file_name))
            q("INSERT INTO videos (title, category, description, steps, duration, youtube_id, file_name) "
              "VALUES (%s,%s,%s,%s,%s,%s,%s)",
              (form["title"], form["category"], form["description"], form["steps"],
               form["duration"], yt, file_name))
            get_db().commit()
            flash("Видео хичээл нэмэгдлээ.", "success")
            return redirect(url_for("videos"))
        for e in errors:
            flash(e, "danger")
    return render_template("video_form.html", form=form, categories=content.VIDEO_CATEGORIES)


@app.route("/admin/videos/<int:video_id>/delete", methods=["POST"])
@admin_required
def video_delete(video_id):
    row = q("SELECT * FROM videos WHERE id = %s", (video_id,)).fetchone()
    if row:
        if row["file_name"]:
            try:
                os.remove(os.path.join(VIDEO_DIR, row["file_name"]))
            except OSError:
                pass
        q("DELETE FROM video_progress WHERE video_id = %s", (video_id,))
        q("DELETE FROM videos WHERE id = %s", (video_id,))
        get_db().commit()
        flash("Хичээл устгагдлаа.", "success")
    return redirect(url_for("videos"))


# ----------------------------- AI зөвлөх -----------------------------
@app.route("/chat")
@login_required
def chat():
    return render_template(
        "chat.html",
        suggestions=[
            "Малын ходоодны өвчнийг хэрхэн мэдэх вэ?",
            "Өвөлжилтөд бэлтгэх зөвлөгөө",
            "Хургыг хэрхэн тэжээх вэ?",
        ],
        ai_on=bool(os.environ.get("ANTHROPIC_API_KEY")),
    )


@app.route("/api/chat2", methods=["POST"])
@login_required
def api_chat2():
    data = request.get_json(silent=True) or {}
    history = data.get("history", [])

    # шалгалт: зөвхөн зөв хэлбэртэй мессежийг авна
    clean = [
        {"role": m["role"], "content": str(m["content"])[:2000]}
        for m in history
        if isinstance(m, dict) and m.get("role") in ("user", "assistant") and m.get("content")
    ]
    if not clean or clean[-1]["role"] != "user":
        return jsonify({"error": "Мессеж хоосон байна"}), 400

    return jsonify({"reply": get_reply(clean)})


@app.route("/api/chat", methods=["POST"])
@login_required
def api_chat():
    data = request.get_json(silent=True) or {}
    return jsonify(chatbot.reply(data.get("message", ""), data.get("history", [])))


# ----------------------------- Эмчээс зөвлөгөө, профайл -----------------------------
@app.route("/consult", methods=["GET", "POST"])
@login_required
def consult():
    if request.method == "POST":
        topic = request.form.get("topic", "").strip()
        message = request.form.get("message", "").strip()
        if not topic or len(message) < 10:
            flash("Сэдэв сонгож, асуултаа дор хаяж 10 тэмдэгтээр бичнэ үү.", "danger")
        else:
            q("INSERT INTO consultations (user_id, topic, message) VALUES (%s, %s, %s)",
              (g.user["id"], topic, message))
            get_db().commit()
            flash("Асуулт илгээгдлээ. Эмч тантай удахгүй холбогдоно.", "success")
            return redirect(url_for("consult"))
    history = q("SELECT * FROM consultations WHERE user_id = %s ORDER BY id DESC",
                (g.user["id"],)).fetchall()
    return render_template("consult.html", history=history)


@app.route("/profile")
@login_required
def profile():
    total = q("SELECT COUNT(*) AS c FROM videos").fetchone()["c"]
    done = len(watched_set())
    return render_template("profile.html", done=done, total=total)


# ----------------------------- Алдааны хуудас -----------------------------
@app.errorhandler(403)
def forbidden(_e):
    return render_template("404.html", title="403", text="Танд энэ хуудсыг үзэх эрх алга."), 403


@app.errorhandler(404)
def not_found(_e):
    return render_template("404.html", title="404", text="Хуудас олдсонгүй."), 404


@app.errorhandler(400)
def bad_request(_e):
    if request.path.startswith("/api/"):
        return jsonify({"error": "Хүсэлт буруу байна (CSRF). Хуудсаа дахин ачаална уу."}), 400
    return render_template("404.html", title="400", text="Хүсэлт буруу байна. Хуудсаа дахин ачаалаад оролдоно уу."), 400


@app.errorhandler(413)
def too_large(_e):
    return render_template("404.html", title="413", text="Файл хэт том байна (дээд хэмжээ 300MB)."), 413


init_db()

if __name__ == "__main__":
    app.run(debug=True)