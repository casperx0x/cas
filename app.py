import os, re, sqlite3, secrets
from datetime import datetime
from urllib.parse import quote
from flask import Flask, g, render_template, request, redirect, url_for, session, flash, abort
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-in-production")
DB_PATH = os.environ.get("DB_PATH", os.path.join(os.path.dirname(__file__), "shield.db"))

# ---------- risk rules (easy to tune) ----------
RED_STREAK = 10     # this many failed orders in a row, with no success -> red
ORANGE_FAILS = 2    # this many failures total (or any recent failure) -> orange
FAIL_STATUSES = ("refused", "unreachable")

# ---------- database ----------
def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close_db(exc):
    d = g.pop("db", None)
    if d: d.close()

def init_db():
    con = sqlite3.connect(DB_PATH)
    con.executescript("""
    CREATE TABLE IF NOT EXISTS sellers(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        shop_name TEXT NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        whatsapp TEXT NOT NULL,
        slug TEXT UNIQUE NOT NULL,
        product TEXT NOT NULL DEFAULT 'My product',
        price TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS orders(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        seller_id INTEGER NOT NULL,
        customer_name TEXT NOT NULL,
        phone TEXT NOT NULL,
        city TEXT NOT NULL,
        address TEXT NOT NULL,
        item TEXT NOT NULL,
        risk TEXT NOT NULL,
        reason TEXT NOT NULL,
        outcome TEXT NOT NULL DEFAULT 'pending',
        created_at TEXT NOT NULL
    );
    -- shared signal table: only the outcome per phone, never what was bought
    CREATE TABLE IF NOT EXISTS outcomes(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        phone TEXT NOT NULL,
        seller_id INTEGER NOT NULL,
        order_id INTEGER NOT NULL,
        outcome TEXT NOT NULL,
        created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_outcomes_phone ON outcomes(phone);
    """)
    con.commit(); con.close()

# ---------- phone normalisation (Morocco) ----------
def normalize_phone(raw):
    """Return +212XXXXXXXXX or None if it is not a valid Moroccan mobile/landline."""
    digits = re.sub(r"[^\d+]", "", raw or "")
    if digits.startswith("+"): digits = digits[1:]
    if digits.startswith("00"): digits = digits[2:]
    if digits.startswith("212"): digits = digits[3:]
    if digits.startswith("0"): digits = digits[1:]
    if re.fullmatch(r"[5-7]\d{8}", digits):
        return "+212" + digits
    return None

# ---------- the brain ----------
def assess(phone):
    rows = db().execute(
        "SELECT outcome FROM outcomes WHERE phone=? ORDER BY id DESC", (phone,)).fetchall()
    history = [r["outcome"] for r in rows]
    if not history:
        return "green", "New number, no history"
    streak = 0
    for o in history:
        if o in FAIL_STATUSES: streak += 1
        else: break
    fails = sum(1 for o in history if o in FAIL_STATUSES)
    if streak >= RED_STREAK:
        return "red", f"This number failed its last {streak} orders in a row with no successful delivery"
    if fails >= ORANGE_FAILS or streak >= 1:
        return "orange", f"{fails} failed order(s) on record, last result: {history[0]}. Confirm before shipping"
    return "green", f"{history.count('delivered')} successful delivery(ies) on record"

def current_seller():
    sid = session.get("seller_id")
    if not sid: return None
    return db().execute("SELECT * FROM sellers WHERE id=?", (sid,)).fetchone()

def login_required(f):
    from functools import wraps
    @wraps(f)
    def w(*a, **k):
        if not current_seller():
            return redirect(url_for("login"))
        return f(*a, **k)
    return w

# ---------- pages ----------
@app.route("/")
def home():
    return render_template("home.html", seller=current_seller())

@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        shop = request.form["shop_name"].strip()
        email = request.form["email"].strip().lower()
        pw = request.form["password"]
        wa = normalize_phone(request.form["whatsapp"])
        product = request.form.get("product", "").strip() or "My product"
        price = request.form.get("price", "").strip()
        if not (shop and email and len(pw) >= 6):
            flash("Fill every field. Password needs 6+ characters.")
        elif not wa:
            flash("Enter a valid Moroccan WhatsApp number, like 0612345678.")
        else:
            slug = re.sub(r"[^a-z0-9]+", "-", shop.lower()).strip("-") or "shop"
            slug = f"{slug}-{secrets.token_hex(2)}"
            try:
                db().execute(
                    "INSERT INTO sellers(shop_name,email,password_hash,whatsapp,slug,product,price,created_at) VALUES(?,?,?,?,?,?,?,?)",
                    (shop, email, generate_password_hash(pw), wa, slug, product, price, datetime.utcnow().isoformat()))
                db().commit()
                s = db().execute("SELECT id FROM sellers WHERE email=?", (email,)).fetchone()
                session["seller_id"] = s["id"]
                return redirect(url_for("dashboard"))
            except sqlite3.IntegrityError:
                flash("That email is already registered.")
    return render_template("signup.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        s = db().execute("SELECT * FROM sellers WHERE email=?", (request.form["email"].strip().lower(),)).fetchone()
        if s and check_password_hash(s["password_hash"], request.form["password"]):
            session["seller_id"] = s["id"]
            return redirect(url_for("dashboard"))
        flash("Wrong email or password.")
    return render_template("login.html")

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))

@app.route("/order/<slug>", methods=["GET", "POST"])
def order_form(slug):
    seller = db().execute("SELECT * FROM sellers WHERE slug=?", (slug,)).fetchone()
    if not seller: abort(404)
    if request.method == "POST":
        name = request.form["name"].strip()
        city = request.form["city"].strip()
        address = request.form["address"].strip()
        item = request.form.get("item", "").strip() or seller["product"]
        phone = normalize_phone(request.form["phone"])
        if not (name and city and address):
            flash("Please fill in every field.")
            return render_template("order.html", seller=seller)
        if not phone:
            flash("That phone number doesn't look right. Use a Moroccan number like 0612345678.")
            return render_template("order.html", seller=seller)
        risk, reason = assess(phone)
        cur = db().execute(
            "INSERT INTO orders(seller_id,customer_name,phone,city,address,item,risk,reason,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
            (seller["id"], name, phone, city, address, item, risk, reason, datetime.utcnow().isoformat()))
        db().commit()
        oid = cur.lastrowid
        if risk == "red":
            return render_template("result.html", seller=seller, status="blocked")
        msg = (f"New order from {name}\nItem: {item}\nPhone: {phone}\nCity: {city}\nAddress: {address}")
        if risk == "orange":
            msg = "[CONFIRM BEFORE SHIPPING]\n" + msg
        wa_link = f"https://wa.me/{seller['whatsapp'].lstrip('+')}?text={quote(msg)}"
        return render_template("result.html", seller=seller, status="sent", wa_link=wa_link)
    return render_template("order.html", seller=seller)

@app.route("/dashboard")
@login_required
def dashboard():
    s = current_seller()
    d = db()
    counts = {r["risk"]: r["n"] for r in d.execute(
        "SELECT risk, COUNT(*) n FROM orders WHERE seller_id=? GROUP BY risk", (s["id"],))}
    orders = d.execute("SELECT * FROM orders WHERE seller_id=? ORDER BY id DESC", (s["id"],)).fetchall()
    link = url_for("order_form", slug=s["slug"], _external=True)
    return render_template("dashboard.html", seller=s, counts=counts, orders=orders, link=link)

@app.route("/order/<int:oid>/contact")
@login_required
def contact_blocked(oid):
    s = current_seller()
    o = db().execute("SELECT * FROM orders WHERE id=? AND seller_id=?", (oid, s["id"])).fetchone()
    if not o: abort(404)
    msg = f"Hello {o['customer_name']}, regarding your order of {o['item']}."
    return redirect(f"https://wa.me/{o['phone'].lstrip('+')}?text={quote(msg)}")

# ---------- demo helper: pre-load a bad number so you can test red ----------
@app.route("/demo/seed-bad-number", methods=["POST"])
@login_required
def seed_bad():
    s = current_seller()
    phone = "+212600000000"
    d = db()
    if not d.execute("SELECT 1 FROM outcomes WHERE phone=?", (phone,)).fetchone():
        for i in range(RED_STREAK):
            d.execute("INSERT INTO outcomes(phone,seller_id,order_id,outcome,created_at) VALUES(?,?,?,?,?)",
                      (phone, s["id"], 0, "refused" if i % 2 else "unreachable", datetime.utcnow().isoformat()))
        d.commit()
    flash("Demo number 0600000000 now has 10 failed orders in a row. Order with it to see a RED block.")
    return redirect(url_for("dashboard"))



@app.context_processor
def inject_admin():
    return {"is_admin_user": is_admin()}

# ---------- admin (owner) area ----------
ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "").strip().lower()

def is_admin():
    s = current_seller()
    return bool(s and ADMIN_EMAIL and s["email"] == ADMIN_EMAIL)

@app.route("/admin")
@login_required
def admin():
    if not is_admin():
        abort(404)
    d = db()
    totals = {r["risk"]: r["n"] for r in d.execute("SELECT risk, COUNT(*) n FROM orders GROUP BY risk")}
    n_sellers = d.execute("SELECT COUNT(*) c FROM sellers").fetchone()["c"]
    n_orders = d.execute("SELECT COUNT(*) c FROM orders").fetchone()["c"]
    n_numbers = d.execute("SELECT COUNT(DISTINCT phone) c FROM outcomes").fetchone()["c"]
    sellers = d.execute("""
        SELECT s.id, s.shop_name, s.email, s.created_at,
          COUNT(o.id) total,
          SUM(CASE WHEN o.risk='green' THEN 1 ELSE 0 END) passed,
          SUM(CASE WHEN o.risk='orange' THEN 1 ELSE 0 END) warned,
          SUM(CASE WHEN o.risk='red' THEN 1 ELSE 0 END) blocked
        FROM sellers s LEFT JOIN orders o ON o.seller_id = s.id
        GROUP BY s.id ORDER BY total DESC""").fetchall()
    recent = d.execute("""
        SELECT o.*, s.shop_name FROM orders o JOIN sellers s ON s.id=o.seller_id
        ORDER BY o.id DESC LIMIT 30""").fetchall()
    blocked = totals.get("red", 0)
    rate = round(100 * blocked / n_orders, 1) if n_orders else 0
    return render_template("admin.html", seller=current_seller(), totals=totals,
                           n_sellers=n_sellers, n_orders=n_orders, n_numbers=n_numbers,
                           sellers=sellers, recent=recent, rate=rate)

init_db()
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)
