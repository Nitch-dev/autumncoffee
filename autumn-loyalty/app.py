"""Autumn Coffee loyalty & table ordering app: Flask + SQLite, installable as a PWA."""
import json, os, re, secrets, sqlite3, time
from datetime import timedelta
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from pathlib import Path

from flask import (Flask, abort, flash, g, jsonify, redirect, render_template,
                   request, send_from_directory, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

# ───────── Settings: edit these to match the cafe ─────────
CAFE_NAME = "Autumn Coffee"
CURRENCY = "Rs. "
POINTS_PER_UNIT = 0.1      # Fallback: 1 point per Rs. 10 spent for manual counter entry
POINT_VALUE_CENTS = 500    # 1 point = Rs. 5.00 discount (stored in paisa: 500 paisa = Rs. 5)
REWARD_COST = 50           # points needed for a free reward
REWARD_NAME = "Free drink"
STAFF_PIN = os.environ.get("STAFF_PIN", "1234")     # CHANGE via env var in production
WAITER_PIN = os.environ.get("WAITER_PIN", "5678")   # Waiter PIN (staff PIN also works)
# ───────────────────────────────────────────────────────
BASE = Path(__file__).parent
DB_PATH = os.environ.get("DB_PATH", str(BASE / "loyalty.db"))


def load_secret():
    if os.environ.get("SECRET_KEY"):
        return os.environ["SECRET_KEY"]
    f = BASE / ".secret_key"
    if not f.exists():
        f.write_text(secrets.token_hex(32))
    return f.read_text().strip()


app = Flask(__name__)
app.secret_key = load_secret()
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("HTTPS") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(days=90),
)

# ───────── Database ─────────
SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  phone TEXT UNIQUE NOT NULL,
  pin_hash TEXT NOT NULL,
  code TEXT UNIQUE NOT NULL,
  points INTEGER NOT NULL DEFAULT 0,
  created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS transactions(
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id),
  delta INTEGER NOT NULL,
  note TEXT NOT NULL,
  created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS menu_items(
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  price_cents INTEGER NOT NULL,
  points_reward INTEGER NOT NULL DEFAULT 0,
  category TEXT NOT NULL DEFAULT 'Coffee',
  description TEXT NOT NULL DEFAULT '',
  active INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS orders(
  id INTEGER PRIMARY KEY,
  token TEXT UNIQUE NOT NULL,
  table_num TEXT NOT NULL,
  items_json TEXT NOT NULL,
  subtotal_cents INTEGER NOT NULL,
  discount_cents INTEGER NOT NULL DEFAULT 0,
  final_cents INTEGER NOT NULL,
  points_used INTEGER NOT NULL DEFAULT 0,
  points_earned INTEGER NOT NULL DEFAULT 0,
  user_id INTEGER REFERENCES users(id),
  use_points_requested INTEGER NOT NULL DEFAULT 0,
  claimed INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'open',
  created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
"""


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_):
    d = g.pop("db", None)
    if d:
        d.close()


def _ensure_column(conn, table, col, definition):
    cols = [r[1] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()]
    if col not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {definition}")


Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
with sqlite3.connect(DB_PATH) as _c:
    _c.executescript(SCHEMA)
    _ensure_column(_c, "menu_items", "category", "TEXT NOT NULL DEFAULT 'Coffee'")
    _ensure_column(_c, "menu_items", "description", "TEXT NOT NULL DEFAULT ''")
    _ensure_column(_c, "orders", "use_points_requested", "INTEGER NOT NULL DEFAULT 0")

    if _c.execute("SELECT COUNT(*) FROM menu_items").fetchone()[0] == 0:
        _c.executemany(
            "INSERT INTO menu_items(name, price_cents, points_reward, category, description) VALUES(?,?,?,?,?)",
            [
                ("Espresso", 45000, 5, "Coffee", "Rich single-origin shot pulled with velvety golden crema."),
                ("Cappuccino", 65000, 8, "Coffee", "Balanced double espresso topped with silky steamed milk foam."),
                ("Pumpkin Spice Latte", 85000, 10, "Coffee", "Warm autumn cinnamon, nutmeg & clove folded into espresso."),
                ("Iced Caramel Macchiato", 90000, 10, "Non Coffee", "Chilled vanilla milk layered with espresso and caramel drizzle."),
                ("Butter Croissant", 50000, 6, "Snack", "Flaky golden French pastry baked fresh every morning."),
                ("Cinnamon Roll", 60000, 7, "Dessert", "Soft brioche swirl glazed with warm brown-butter icing."),
            ],
        )


# ───────── Helpers & Filters ─────────
def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


def format_pkr(cents):
    val = (cents or 0) / 100
    if val == int(val):
        return f"{CURRENCY}{int(val):,}"
    return f"{CURRENCY}{val:,.2f}"


@app.template_filter("money")
def money_filter(cents):
    return format_pkr(cents)


app.jinja_env.globals.update(
    csrf_token=csrf_token,
    cafe=CAFE_NAME,
    cur=CURRENCY,
    reward_cost=REWARD_COST,
    reward_name=REWARD_NAME,
    point_value_cents=POINT_VALUE_CENTS,
)


@app.before_request
def check_csrf():
    if request.method == "POST":
        sent = (request.form.get("_csrf") or request.headers.get("X-CSRF-Token") or "").encode()
        if not secrets.compare_digest(sent, session.get("csrf", "").encode()):
            abort(400)


_fails = {}


def locked(key):
    n, t = _fails.get(key, (0, 0))
    if n >= 5 and time.time() - t < 300:
        return True
    if n >= 5:
        _fails.pop(key, None)
    return False


def fail(key):
    _fails[key] = (_fails.get(key, (0, 0))[0] + 1, time.time())


def norm_phone(s):
    return re.sub(r"\D", "", s or "")


def current_user():
    uid = session.get("uid")
    if not uid:
        return None
    return db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()


def is_staff():
    return session.get("staff") is True


def is_waiter():
    return session.get("waiter") is True or session.get("staff") is True


def _build_order_lines(d, cart):
    order_items = []
    subtotal_cents = 0
    points_earned = 0

    for entry in cart:
        item_id = int(entry.get("id", 0))
        qty = int(entry.get("qty", 0))
        size = (entry.get("size") or "Small").strip()
        if size not in ("Small", "Large"):
            size = "Small"
        if qty < 1 or qty > 50:
            continue
        item = d.execute("SELECT * FROM menu_items WHERE id=? AND active=1", (item_id,)).fetchone()
        if not item:
            continue

        mult = Decimal("1.25") if size == "Large" else Decimal("1")
        unit_price = int((Decimal(item["price_cents"]) * mult).quantize(Decimal("1"), rounding=ROUND_HALF_UP))
        unit_pts = int((Decimal(item["points_reward"]) * mult).quantize(Decimal("1"), rounding=ROUND_HALF_UP))

        line_total = unit_price * qty
        line_points = unit_pts * qty
        subtotal_cents += line_total
        points_earned += line_points
        display_name = f"{item['name']} ({size})" if "size" in entry else item["name"]
        order_items.append({
            "id": item["id"],
            "name": display_name,
            "size": size,
            "qty": qty,
            "price_cents": unit_price,
            "points_reward": unit_pts,
            "line_total_cents": line_total,
            "line_points": line_points,
        })
    return order_items, subtotal_cents, points_earned


def _generate_order_token(d):
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    for _ in range(25):
        candidate = "".join(secrets.choice(alphabet) for _ in range(6))
        if not d.execute("SELECT 1 FROM orders WHERE token=?", (candidate,)).fetchone():
            return candidate
    abort(500)


# ───────── Customer routes ─────────
@app.route("/")
def home():
    u = current_user()
    if not u:
        return redirect(url_for("login"))

    d = db()
    menu = d.execute("SELECT * FROM menu_items WHERE active=1 ORDER BY id ASC").fetchall()
    raw_orders = d.execute(
        "SELECT * FROM orders WHERE user_id=? ORDER BY id DESC LIMIT 15",
        (u["id"],),
    ).fetchall()
    my_orders = []
    for o in raw_orders:
        row = dict(o)
        row["items"] = json.loads(o["items_json"])
        my_orders.append(row)

    hist = d.execute(
        "SELECT delta, note, created FROM transactions WHERE user_id=? ORDER BY id DESC LIMIT 15",
        (u["id"],),
    ).fetchall()
    pct = min(100, u["points"] * 100 // REWARD_COST)
    return render_template("home.html", u=u, menu=menu, my_orders=my_orders, hist=hist, pct=pct)


_customer_order_keys = {}


@app.post("/customer/order")
def customer_create_order():
    u = current_user()
    if not u:
        return jsonify({"ok": False, "error": "Please log in first."}), 401

    idem_key = (request.form.get("idempotency_key") or "").strip()[:64]
    if idem_key:
        cached = _customer_order_keys.get(idem_key)
        if cached and time.time() - cached["ts"] < 600:
            return jsonify(cached["resp"])

    table_num = (request.form.get("table_num") or "").strip()[:20]
    raw_cart = request.form.get("cart_json") or "[]"
    use_points = request.form.get("use_points") == "1"

    if not table_num:
        return jsonify({"ok": False, "error": "Please enter the table number you are sitting at."}), 400

    try:
        cart = json.loads(raw_cart)
    except json.JSONDecodeError:
        return jsonify({"ok": False, "error": "Invalid cart data."}), 400

    if not isinstance(cart, list) or not cart:
        return jsonify({"ok": False, "error": "Add at least one item to your cart."}), 400

    d = db()
    order_items, subtotal_cents, points_earned = _build_order_lines(d, cart)
    if not order_items:
        return jsonify({"ok": False, "error": "No valid menu items selected."}), 400

    # Preview estimated discount if customer opted to use points (actual deduction occurs when waiter accepts)
    est_discount_cents = 0
    est_points_used = 0
    if use_points and u["points"] > 0:
        max_disc = min(subtotal_cents, u["points"] * POINT_VALUE_CENTS)
        est_points_used = min(u["points"], (max_disc + POINT_VALUE_CENTS - 1) // POINT_VALUE_CENTS)
        est_discount_cents = min(subtotal_cents, est_points_used * POINT_VALUE_CENTS)

    est_final_cents = max(0, subtotal_cents - est_discount_cents)
    token = _generate_order_token(d)

    d.execute(
        """INSERT INTO orders(
             token, table_num, items_json, subtotal_cents, discount_cents, final_cents,
             points_used, points_earned, user_id, use_points_requested, claimed, status
           ) VALUES(?,?,?,?,?,?,?,?,?,?,0,'pending_waiter')""",
        (
            token, table_num, json.dumps(order_items), subtotal_cents,
            est_discount_cents, est_final_cents, est_points_used, points_earned,
            u["id"], 1 if use_points else 0,
        ),
    )
    d.commit()

    payload = {
        "ok": True,
        "token": token,
        "table_num": table_num,
        "subtotal": format_pkr(subtotal_cents),
        "est_discount": format_pkr(est_discount_cents),
        "est_final": format_pkr(est_final_cents),
        "use_points": use_points,
        "points_earned": points_earned,
    }
    if idem_key:
        _customer_order_keys[idem_key] = {"ts": time.time(), "resp": payload}
    return jsonify(payload)


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()[:60]
        phone = norm_phone(request.form.get("phone"))
        pin = request.form.get("pin", "")
        if not name or not 7 <= len(phone) <= 15 or not re.fullmatch(r"\d{4,6}", pin):
            flash("Enter your name, a valid phone number and a 4–6 digit PIN.")
            return render_template("register.html"), 400
        uid = None
        for _ in range(20):
            code = str(secrets.randbelow(900000) + 100000)
            try:
                cur = db().execute(
                    "INSERT INTO users(name, phone, pin_hash, code) VALUES(?,?,?,?)",
                    (name, phone, generate_password_hash(pin), code),
                )
                db().commit()
                uid = cur.lastrowid
                break
            except sqlite3.IntegrityError:
                db().rollback()
                if db().execute("SELECT 1 FROM users WHERE phone=?", (phone,)).fetchone():
                    flash("That number is already registered. Please log in.")
                    return redirect(url_for("login"))
        if uid is None:
            abort(500)
        session.clear()
        session.permanent = True
        session["uid"] = uid
        return redirect(url_for("home"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        phone = norm_phone(request.form.get("phone"))
        key = "u:" + phone
        if locked(key):
            flash("Too many attempts. Try again in 5 minutes.")
            return render_template("login.html"), 429
        u = db().execute("SELECT * FROM users WHERE phone=?", (phone,)).fetchone()
        if u and check_password_hash(u["pin_hash"], request.form.get("pin", "")):
            _fails.pop(key, None)
            session.clear()
            session.permanent = True
            session["uid"] = u["id"]
            return redirect(url_for("home"))
        fail(key)
        flash("Wrong phone number or PIN.")
        return render_template("login.html"), 401
    return render_template("login.html")


@app.post("/logout")
def logout():
    session.pop("uid", None)
    return redirect(url_for("login"))


@app.post("/order/claim")
def claim_order():
    u = current_user()
    if not u:
        return jsonify({"ok": False, "error": "Please log in first."}), 401

    raw = (request.form.get("token") or "").strip().upper()
    m = re.search(r"([A-Z0-9]{6})$", raw)
    token = m.group(1) if m else raw

    d = db()
    order = d.execute("SELECT * FROM orders WHERE token=?", (token,)).fetchone()
    if not order:
        return jsonify({"ok": False, "error": "Invalid or unknown order QR code."}), 404
    if order["claimed"]:
        return jsonify({"ok": False, "error": "This order QR has already been scanned."}), 400
    if order["status"] != "open":
        return jsonify({"ok": False, "error": "This order is not active."}), 400

    max_discount_cents = order["subtotal_cents"]
    available_discount_cents = u["points"] * POINT_VALUE_CENTS
    discount_cents = min(max_discount_cents, available_discount_cents)

    points_used = (discount_cents + POINT_VALUE_CENTS - 1) // POINT_VALUE_CENTS if discount_cents > 0 else 0
    if points_used > u["points"]:
        points_used = u["points"]
        discount_cents = points_used * POINT_VALUE_CENTS

    final_cents = max(0, order["subtotal_cents"] - discount_cents)
    points_earned = order["points_earned"]

    cur = d.execute(
        """UPDATE orders
           SET claimed=1, user_id=?, discount_cents=?, final_cents=?, points_used=?
           WHERE id=? AND claimed=0""",
        (u["id"], discount_cents, final_cents, points_used, order["id"]),
    )
    if cur.rowcount == 0:
        d.rollback()
        return jsonify({"ok": False, "error": "Order was just claimed."}), 400

    net_points = points_earned - points_used
    d.execute("UPDATE users SET points = points + ? WHERE id=?", (net_points, u["id"]))

    if points_used > 0:
        d.execute(
            "INSERT INTO transactions(user_id, delta, note) VALUES(?,?,?)",
            (u["id"], -points_used, f"Table {order['table_num']} discount (-{format_pkr(discount_cents)})"),
        )
    if points_earned > 0:
        d.execute(
            "INSERT INTO transactions(user_id, delta, note) VALUES(?,?,?)",
            (u["id"], points_earned, f"Table {order['table_num']} order points"),
        )
    d.commit()

    return jsonify({
        "ok": True,
        "table_num": order["table_num"],
        "subtotal": format_pkr(order["subtotal_cents"]),
        "discount": format_pkr(discount_cents),
        "final_total": format_pkr(final_cents),
        "points_used": points_used,
        "points_earned": points_earned,
        "new_balance": u["points"] + net_points,
    })


# ───────── Waiter routes ─────────
@app.route("/waiter")
def waiter():
    if not is_waiter():
        return render_template("waiter_login.html")

    d = db()
    items = d.execute("SELECT * FROM menu_items WHERE active=1 ORDER BY name").fetchall()

    raw_pending = d.execute(
        """SELECT o.*, u.name AS customer_name, u.phone AS customer_phone, u.points AS customer_points
           FROM orders o
           LEFT JOIN users u ON o.user_id = u.id
           WHERE o.status = 'pending_waiter'
           ORDER BY o.id ASC"""
    ).fetchall()
    pending_orders = []
    for o in raw_pending:
        row = dict(o)
        row["items"] = json.loads(o["items_json"])
        pending_orders.append(row)

    recent_orders = d.execute(
        """SELECT o.*, u.name AS customer_name
           FROM orders o
           LEFT JOIN users u ON o.user_id = u.id
           WHERE o.status = 'open'
           ORDER BY o.id DESC LIMIT 12"""
    ).fetchall()
    parsed_recent = []
    for o in recent_orders:
        row = dict(o)
        row["items"] = json.loads(o["items_json"])
        parsed_recent.append(row)

    return render_template(
        "waiter.html",
        items=items,
        pending_orders=pending_orders,
        recent_orders=parsed_recent,
    )


@app.post("/waiter/order/<int:order_id>/accept")
def waiter_accept_order(order_id):
    if not is_waiter():
        abort(403)

    d = db()
    order = d.execute("SELECT * FROM orders WHERE id=?", (order_id,)).fetchone()
    if not order or order["status"] != "pending_waiter":
        flash("Order was already processed.")
        return redirect(url_for("waiter"))

    discount_cents = 0
    points_used = 0
    points_earned = order["points_earned"]

    if order["user_id"]:
        u = d.execute("SELECT * FROM users WHERE id=?", (order["user_id"],)).fetchone()
        if u:
            if order["use_points_requested"] and u["points"] > 0:
                max_disc = min(order["subtotal_cents"], u["points"] * POINT_VALUE_CENTS)
                points_used = min(u["points"], (max_disc + POINT_VALUE_CENTS - 1) // POINT_VALUE_CENTS)
                discount_cents = min(order["subtotal_cents"], points_used * POINT_VALUE_CENTS)

            final_cents = max(0, order["subtotal_cents"] - discount_cents)
            cur = d.execute(
                """UPDATE orders
                   SET status='open', claimed=1, discount_cents=?, final_cents=?, points_used=?
                   WHERE id=? AND status='pending_waiter'""",
                (discount_cents, final_cents, points_used, order["id"]),
            )
            if cur.rowcount == 0:
                d.rollback()
                flash("Order already accepted.")
                return redirect(url_for("waiter"))

            net_points = points_earned - points_used
            d.execute("UPDATE users SET points = points + ? WHERE id=?", (net_points, u["id"]))

            if points_used > 0:
                d.execute(
                    "INSERT INTO transactions(user_id, delta, note) VALUES(?,?,?)",
                    (u["id"], -points_used, f"Table {order['table_num']} order discount (-{format_pkr(discount_cents)})"),
                )
            if points_earned > 0:
                d.execute(
                    "INSERT INTO transactions(user_id, delta, note) VALUES(?,?,?)",
                    (u["id"], points_earned, f"Table {order['table_num']} order points"),
                )
            d.commit()
            flash(f"Accepted Table {order['table_num']} order (#{order['token']}) & sent to staff kitchen!")
            return redirect(url_for("waiter"))

    d.execute("UPDATE orders SET status='open' WHERE id=? AND status='pending_waiter'", (order["id"],))
    d.commit()
    flash(f"Accepted Table {order['table_num']} order (#{order['token']}).")
    return redirect(url_for("waiter"))


@app.post("/waiter/order/<int:order_id>/reject")
def waiter_reject_order(order_id):
    if not is_waiter():
        abort(403)
    d = db()
    d.execute("UPDATE orders SET status='rejected' WHERE id=? AND status='pending_waiter'", (order_id,))
    d.commit()
    flash("Order declined. No points were added or deducted.")
    return redirect(url_for("waiter"))


@app.post("/waiter/login")
def waiter_login():
    key = "w:" + (request.remote_addr or "")
    pin = request.form.get("pin", "").encode()
    if locked(key):
        flash("Too many attempts. Try again in 5 minutes.")
    elif secrets.compare_digest(pin, WAITER_PIN.encode()) or secrets.compare_digest(pin, STAFF_PIN.encode()):
        _fails.pop(key, None)
        session["waiter"] = True
        session.permanent = True
    else:
        fail(key)
        flash("Wrong waiter PIN.")
    return redirect(url_for("waiter"))


@app.post("/waiter/logout")
def waiter_logout():
    session.pop("waiter", None)
    return redirect(url_for("waiter"))


_recent_order_keys = {}


@app.post("/waiter/order")
def waiter_create_order():
    if not is_waiter():
        abort(403)

    idem_key = (request.form.get("idempotency_key") or "").strip()[:64]
    if idem_key:
        cached = _recent_order_keys.get(idem_key)
        if cached and time.time() - cached["ts"] < 600:
            return jsonify(cached["resp"])

    table_num = (request.form.get("table_num") or "").strip()[:20]
    raw_cart = request.form.get("cart_json") or "[]"
    if not table_num:
        return jsonify({"ok": False, "error": "Enter a table number."}), 400

    try:
        cart = json.loads(raw_cart)
    except json.JSONDecodeError:
        return jsonify({"ok": False, "error": "Invalid order data."}), 400

    if not isinstance(cart, list) or not cart:
        return jsonify({"ok": False, "error": "Select at least one item."}), 400

    d = db()
    order_items, subtotal_cents, points_earned = _build_order_lines(d, cart)
    if not order_items:
        return jsonify({"ok": False, "error": "No valid menu items selected."}), 400

    token = _generate_order_token(d)

    d.execute(
        """INSERT INTO orders(token, table_num, items_json, subtotal_cents, final_cents, points_earned, status)
           VALUES(?,?,?,?,?,?,'open')""",
        (token, table_num, json.dumps(order_items), subtotal_cents, subtotal_cents, points_earned),
    )
    d.commit()

    payload = {
        "ok": True,
        "token": token,
        "table_num": table_num,
        "subtotal": format_pkr(subtotal_cents),
        "points_earned": points_earned,
        "items": order_items,
    }
    if idem_key:
        _recent_order_keys[idem_key] = {"ts": time.time(), "resp": payload}
    return jsonify(payload)


# ───────── Staff Dashboard & Management routes ─────────
def staff_only():
    if not is_staff():
        abort(403)


@app.route("/staff")
def staff():
    if not is_staff():
        return render_template("staff_login.html")

    d = db()
    q = request.args.get("q", "")
    digits = norm_phone(q)
    cust = None
    if digits:
        cust = d.execute("SELECT * FROM users WHERE code=? OR phone=?", (digits, digits)).fetchone()
        if not cust:
            flash("No customer found with that code or phone number.")

    menu = d.execute("SELECT * FROM menu_items WHERE active=1 ORDER BY name").fetchall()

    # Live Accepted Open Orders (sent to staff/kitchen)
    raw_open = d.execute(
        """SELECT o.*, u.name AS customer_name, u.phone AS customer_phone
           FROM orders o
           LEFT JOIN users u ON o.user_id = u.id
           WHERE o.status = 'open'
           ORDER BY o.id DESC"""
    ).fetchall()
    open_orders = []
    for o in raw_open:
        row = dict(o)
        row["items"] = json.loads(o["items_json"])
        open_orders.append(row)

    # Accepted + Completed Orders for unified recent orders table (excludes unaccepted/rejected)
    raw_recent = d.execute(
        """SELECT o.*, u.name AS customer_name
           FROM orders o
           LEFT JOIN users u ON o.user_id = u.id
           WHERE o.status IN ('open', 'completed')
           ORDER BY CASE WHEN o.status = 'open' THEN 0 ELSE 1 END, o.id DESC LIMIT 15"""
    ).fetchall()
    recent_orders_table = []
    for o in raw_recent:
        row = dict(o)
        row["items"] = json.loads(o["items_json"])
        recent_orders_table.append(row)

    # Comprehensive Analytics & Stats (only accepted/completed orders)
    today_row = d.execute(
        """SELECT COUNT(*) AS cnt,
                  COALESCE(SUM(subtotal_cents), 0) AS gross,
                  COALESCE(SUM(discount_cents), 0) AS disc,
                  COALESCE(SUM(final_cents), 0) AS net,
                  COALESCE(SUM(points_used), 0) AS pts_used,
                  COALESCE(SUM(points_earned), 0) AS pts_earned
           FROM orders
           WHERE status IN ('open', 'completed')
             AND date(created, 'localtime') = date('now', 'localtime')"""
    ).fetchone()

    all_row = d.execute(
        """SELECT COUNT(*) AS cnt,
                  COALESCE(SUM(subtotal_cents), 0) AS gross,
                  COALESCE(SUM(discount_cents), 0) AS disc,
                  COALESCE(SUM(final_cents), 0) AS net,
                  COALESCE(SUM(points_used), 0) AS pts_used,
                  COALESCE(SUM(points_earned), 0) AS pts_earned,
                  COALESCE(SUM(CASE WHEN claimed = 1 THEN 1 ELSE 0 END), 0) AS claimed_cnt
           FROM orders
           WHERE status IN ('open', 'completed')"""
    ).fetchone()

    member_row = d.execute(
        """SELECT COUNT(*) AS total_members,
                  COALESCE(SUM(points), 0) AS outstanding_pts,
                  COALESCE(SUM(CASE WHEN points >= ? THEN 1 ELSE 0 END), 0) AS reward_ready
           FROM users""",
        (REWARD_COST,),
    ).fetchone()

    top_members = d.execute(
        """SELECT u.id, u.name, u.phone, u.code, u.points,
                  COUNT(o.id) AS order_count,
                  COALESCE(SUM(o.final_cents), 0) AS total_spent_cents
           FROM users u
           LEFT JOIN orders o ON o.user_id = u.id AND o.status IN ('open', 'completed')
           GROUP BY u.id
           ORDER BY u.points DESC, total_spent_cents DESC
           LIMIT 8"""
    ).fetchall()

    recent_tx = d.execute(
        """SELECT t.id, t.delta, t.note, t.created, u.name AS customer_name
           FROM transactions t
           JOIN users u ON t.user_id = u.id
           ORDER BY t.id DESC LIMIT 12"""
    ).fetchall()

    hourly_rows = d.execute(
        """SELECT strftime('%H', created, 'localtime') AS hr,
                  COALESCE(SUM(final_cents), 0) AS rev_cents,
                  COUNT(*) AS ord_cnt
           FROM orders
           WHERE status IN ('open', 'completed')
           GROUP BY hr
           ORDER BY hr ASC"""
    ).fetchall()
    hourly_map = {r["hr"]: (r["rev_cents"] // 100, r["ord_cnt"]) for r in hourly_rows}
    slots = ["09", "11", "13", "15", "17", "19", "21", "23"]
    slot_labels = ["09:00 AM", "11:00 AM", "01:00 PM", "03:00 PM", "05:00 PM", "07:00 PM", "09:00 PM", "11:00 PM"]
    chart_values = [hourly_map.get(s, (0, 0))[0] for s in slots]

    all_order_jsons = d.execute("SELECT items_json FROM orders WHERE status IN ('open', 'completed')").fetchall()
    item_tally = {}
    for r in all_order_jsons:
        for it in json.loads(r["items_json"]):
            nm = it.get("name", "Item")
            if nm not in item_tally:
                item_tally[nm] = {
                    "name": nm,
                    "qty": 0,
                    "price_cents": int(it.get("price_cents", 0)),
                    "revenue_cents": 0,
                    "points": 0,
                }
            item_tally[nm]["qty"] += int(it.get("qty", 0))
            item_tally[nm]["revenue_cents"] += int(it.get("line_total_cents", 0))
            item_tally[nm]["points"] += int(it.get("line_points", 0))
    top_items = sorted(item_tally.values(), key=lambda x: (-x["qty"], -x["revenue_cents"]))[:6]

    qr_scan_rate = int(round((all_row["claimed_cnt"] * 100 / all_row["cnt"]))) if all_row["cnt"] > 0 else 0
    avg_order_cents = int(round(all_row["net"] / all_row["cnt"])) if all_row["cnt"] > 0 else 0

    stats = {
        "today_orders": today_row["cnt"],
        "today_gross_cents": today_row["gross"],
        "today_discount_cents": today_row["disc"],
        "today_net_cents": today_row["net"],
        "today_pts_used": today_row["pts_used"],
        "today_pts_earned": today_row["pts_earned"],
        "all_orders": all_row["cnt"],
        "all_gross_cents": all_row["gross"],
        "all_discount_cents": all_row["disc"],
        "all_net_cents": all_row["net"],
        "all_pts_used": all_row["pts_used"],
        "all_pts_earned": all_row["pts_earned"],
        "claimed_orders": all_row["claimed_cnt"],
        "qr_scan_rate": qr_scan_rate,
        "avg_order_cents": avg_order_cents,
        "open_count": len(open_orders),
        "total_members": member_row["total_members"],
        "outstanding_pts": member_row["outstanding_pts"],
        "outstanding_liability_cents": member_row["outstanding_pts"] * POINT_VALUE_CENTS,
        "reward_ready": member_row["reward_ready"],
    }

    return render_template(
        "staff.html",
        c=cust,
        q=q,
        menu=menu,
        orders=open_orders,
        recent_orders_table=recent_orders_table,
        stats=stats,
        top_items=top_items,
        top_members=top_members,
        recent_tx=recent_tx,
        chart_labels=slot_labels,
        chart_values=chart_values,
    )


@app.post("/staff/login")
def staff_login():
    key = "s:" + (request.remote_addr or "")
    if locked(key):
        flash("Too many attempts. Try again in 5 minutes.")
    elif secrets.compare_digest(request.form.get("pin", "").encode(), STAFF_PIN.encode()):
        _fails.pop(key, None)
        session["staff"] = True
        session.permanent = True
    else:
        fail(key)
        flash("Wrong staff PIN.")
    return redirect(url_for("staff"))


@app.post("/staff/logout")
def staff_logout():
    session.pop("staff", None)
    return redirect(url_for("staff"))


@app.post("/staff/menu/add")
def staff_menu_add():
    staff_only()
    name = (request.form.get("name") or "").strip()[:60]
    category = (request.form.get("category") or "Coffee").strip()[:30]
    description = (request.form.get("description") or "").strip()[:140]
    try:
        price = Decimal((request.form.get("price") or "0").strip())
    except InvalidOperation:
        price = Decimal(0)
    points_reward = request.form.get("points_reward", type=int)

    if not name or not price.is_finite() or price <= 0 or price > 100000 or points_reward is None or points_reward < 0:
        flash("Enter a valid item name, price in PKR, and points earned (0 or more).")
        return redirect(url_for("staff"))

    price_cents = int((price * 100).quantize(Decimal("1"), rounding=ROUND_HALF_UP))
    d = db()
    d.execute(
        "INSERT INTO menu_items(name, price_cents, points_reward, category, description) VALUES(?,?,?,?,?)",
        (name, price_cents, points_reward, category, description),
    )
    d.commit()
    flash(f"Added '{name}' ({format_pkr(price_cents)}, +{points_reward} pts) to menu.")
    return redirect(url_for("staff"))


@app.post("/staff/menu/delete")
def staff_menu_delete():
    staff_only()
    item_id = request.form.get("item_id", type=int)
    if item_id:
        d = db()
        d.execute("UPDATE menu_items SET active=0 WHERE id=?", (item_id,))
        d.commit()
        flash("Menu item removed.")
    return redirect(url_for("staff"))


@app.post("/staff/order/complete")
def staff_order_complete():
    staff_only()
    oid = request.form.get("order_id", type=int)
    if oid:
        d = db()
        d.execute("UPDATE orders SET status='completed' WHERE id=?", (oid,))
        d.commit()
        flash("Order marked as made & completed!")
    return redirect(url_for("staff"))


def _customer_or_404():
    staff_only()
    c = db().execute("SELECT * FROM users WHERE id=?", (request.form.get("uid", type=int),)).fetchone()
    if not c:
        abort(404)
    return c


@app.post("/staff/add")
def staff_add():
    c = _customer_or_404()
    try:
        amt = Decimal(request.form.get("amount", "0").strip())
    except InvalidOperation:
        amt = Decimal(0)
    pts = int(amt * Decimal(str(POINTS_PER_UNIT))) if amt.is_finite() and 0 < amt <= 500000 else 0
    if pts < 1:
        min_amt = int(Decimal(1) / Decimal(str(POINTS_PER_UNIT)))
        flash(f"Enter an amount of at least {CURRENCY}{min_amt}.")
    else:
        d = db()
        d.execute("UPDATE users SET points = points + ? WHERE id=?", (pts, c["id"]))
        d.execute(
            "INSERT INTO transactions(user_id, delta, note) VALUES(?,?,?)",
            (c["id"], pts, f"Purchase {CURRENCY}{amt:,.0f}"),
        )
        d.commit()
        flash(f"Added {pts} points to {c['name']}.")
    return redirect(url_for("staff", q=c["code"]))


@app.post("/staff/redeem")
def staff_redeem():
    c = _customer_or_404()
    d = db()
    cur = d.execute(
        "UPDATE users SET points = points - ? WHERE id=? AND points >= ?",
        (REWARD_COST, c["id"], REWARD_COST),
    )
    if cur.rowcount:
        d.execute(
            "INSERT INTO transactions(user_id, delta, note) VALUES(?,?,?)",
            (c["id"], -REWARD_COST, f"Redeemed: {REWARD_NAME}"),
        )
        flash(f"Redeemed! Give {c['name']} a {REWARD_NAME.lower()}.")
    else:
        flash("Not enough points.")
    d.commit()
    return redirect(url_for("staff", q=c["code"]))


# ───────── PWA routes ─────────
@app.route("/manifest.webmanifest")
def manifest():
    resp = jsonify({
        "name": f"{CAFE_NAME} Rewards",
        "short_name": "Autumn",
        "start_url": "/login",
        "scope": "/",
        "display": "standalone",
        "background_color": "#F3E6D8",
        "theme_color": "#3C2010",
        "icons": [
            {"src": "/static/icons/icon-192.png", "sizes": "192x192", "type": "image/png"},
            {"src": "/static/icons/icon-512.png", "sizes": "512x512", "type": "image/png"},
            {"src": "/static/icons/maskable-512.png", "sizes": "512x512", "type": "image/png", "purpose": "maskable"},
        ],
    })
    resp.mimetype = "application/manifest+json"
    return resp


@app.route("/sw.js")
def sw():
    resp = send_from_directory(app.static_folder, "sw.js", mimetype="text/javascript")
    resp.headers["Cache-Control"] = "no-cache"
    return resp


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)