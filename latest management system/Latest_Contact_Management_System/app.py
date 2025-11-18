from flask import Flask, render_template, request, redirect, url_for, flash, session, send_from_directory
import sqlite3, os, time
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "database.db")
UPLOAD_FOLDER = os.path.join(BASE_DIR, "static", "uploads")
ALLOWED_EXT = {"png","jpg","jpeg","gif","svg"}

os.makedirs(UPLOAD_FOLDER, exist_ok=True)

app = Flask(__name__)
app.secret_key = "change_this_secret_in_production"
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER

# --- RESET DB ON EVERY RUN ---
if os.path.exists(DB_PATH):
    os.remove(DB_PATH)

# --- CLEAR UPLOADS FOLDER ON EVERY RUN ---
for f in os.listdir(UPLOAD_FOLDER):
    fp = os.path.join(UPLOAD_FOLDER, f)
    try:
        os.remove(fp)
    except:
        pass

# --- DB helpers ---
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    c = conn.cursor()
    c.execute("""CREATE TABLE IF NOT EXISTS users (
                   id INTEGER PRIMARY KEY AUTOINCREMENT,
                   email TEXT UNIQUE NOT NULL,
                   password_hash TEXT NOT NULL,
                   is_admin INTEGER DEFAULT 0
                 )""")
    c.execute("""CREATE TABLE IF NOT EXISTS contacts (
                   id INTEGER PRIMARY KEY AUTOINCREMENT,
                   owner_id INTEGER NOT NULL,
                   name TEXT NOT NULL,
                   phone TEXT,
                   email TEXT,
                   address TEXT,
                   photo TEXT,
                   FOREIGN KEY(owner_id) REFERENCES users(id)
                 )""")
    c.execute("""CREATE TABLE IF NOT EXISTS shares (
                   id INTEGER PRIMARY KEY AUTOINCREMENT,
                   contact_id INTEGER NOT NULL,
                   user_id INTEGER NOT NULL,
                   FOREIGN KEY(contact_id) REFERENCES contacts(id),
                   FOREIGN KEY(user_id) REFERENCES users(id)
                 )""")
    conn.commit()

    # ensure admin exists
    c.execute("SELECT * FROM users WHERE email = ?", ("admin@admin.com",))
    if not c.fetchone():
        pw = generate_password_hash("admin")
        c.execute("INSERT INTO users (email,password_hash,is_admin) VALUES (?, ?, ?)",
                  ("admin@admin.com", pw, 1))
        conn.commit()

    conn.close()

init_db()

def allowed_file(filename):
    return "." in filename and filename.rsplit(".",1)[1].lower() in ALLOWED_EXT

def save_file(file_storage):
    if not file_storage or file_storage.filename == "":
        return None
    if not allowed_file(file_storage.filename):
        return None
    filename = secure_filename(file_storage.filename)
    filename = f"{int(time.time())}_{filename}"
    path = os.path.join(app.config["UPLOAD_FOLDER"], filename)
    file_storage.save(path)
    return filename

# --- Auth ---
from functools import wraps

@app.route("/register", methods=["GET","POST"])
def register():
    if request.method=="POST":
        email = request.form.get("email","").strip().lower()
        password = request.form.get("password","")
        if not email or not password:
            flash("Email and password required","warning")
            return render_template("register.html")
        conn = get_db()
        try:
            conn.execute("INSERT INTO users (email,password_hash) VALUES (?,?)",
                         (email, generate_password_hash(password)))
            conn.commit()
            flash("Registration successful. Please log in.","success")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("Email already registered","danger")
        finally:
            conn.close()
    return render_template("register.html")

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method=="POST":
        email = request.form.get("email","").strip().lower()
        password = request.form.get("password","")
        conn = get_db()
        user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        conn.close()
        if user and check_password_hash(user["password_hash"], password):
            session["user_id"] = user["id"]
            session["email"] = user["email"]
            session["is_admin"] = bool(user["is_admin"])
            flash("Logged in","success")
            return redirect(url_for("dashboard"))
        flash("Invalid credentials","danger")
    return render_template("login.html")

@app.route("/admin-login", methods=["GET","POST"])
def admin_login():
    if request.method=="POST":
        email = request.form.get("email","").strip().lower()
        password = request.form.get("password","")
        conn = get_db()
        user = conn.execute("SELECT * FROM users WHERE email = ? AND is_admin=1", (email,)).fetchone()
        conn.close()
        if user and check_password_hash(user["password_hash"], password):
            session["user_id"] = user["id"]
            session["email"] = user["email"]
            session["is_admin"] = True
            flash("Admin logged in","success")
            return redirect(url_for("admin_dashboard"))
        flash("Invalid admin credentials","danger")
    return render_template("admin_login.html")

@app.route("/logout")
def logout():
    session.clear()
    flash("Logged out","info")
    return redirect(url_for("login"))

# --- Dashboard ---
def login_required(f):
    @wraps(f)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in","warning")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return wrapped

def admin_required(f):
    @wraps(f)
    def wrapped(*args, **kwargs):
        if not session.get("is_admin"):
            flash("Admin access required","danger")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return wrapped

@app.route("/dashboard")
@login_required
def dashboard():
    uid = session["user_id"]
    conn = get_db()
    owner_contacts = conn.execute("SELECT * FROM contacts WHERE owner_id = ? ORDER BY name", (uid,)).fetchall()
    shared = conn.execute("SELECT c.* FROM contacts c JOIN shares s ON s.contact_id = c.id WHERE s.user_id = ?", (uid,)).fetchall()
    conn.close()
    return render_template("dashboard.html", owner_contacts=owner_contacts, shared=shared)

@app.route("/contact/add", methods=["GET","POST"])
@login_required
def add_contact():
    if request.method=="POST":
        name = request.form.get("name","").strip()
        phone = request.form.get("phone","").strip()
        email = request.form.get("email","").strip()
        address = request.form.get("address","").strip()
        photo = request.files.get("photo")
        filename = save_file(photo)
        conn = get_db()
        conn.execute("INSERT INTO contacts (owner_id,name,phone,email,address,photo) VALUES (?,?,?,?,?,?)",
                     (session["user_id"], name, phone, email, address, filename))
        conn.commit()
        conn.close()
        flash("Contact added","success")
        return redirect(url_for("dashboard"))
    return render_template("add_contact.html")

@app.route("/contact/edit/<int:id>", methods=["GET","POST"])
@login_required
def edit_contact(id):
    conn = get_db()
    contact = conn.execute("SELECT * FROM contacts WHERE id = ?", (id,)).fetchone()
    if not contact:
        conn.close()
        flash("Not found","danger")
        return redirect(url_for("dashboard"))
    if contact["owner_id"] != session["user_id"] and not session.get("is_admin"):
        conn.close()
        flash("Permission denied","danger")
        return redirect(url_for("dashboard"))
    if request.method=="POST":
        name = request.form.get("name","").strip()
        phone = request.form.get("phone","").strip()
        email = request.form.get("email","").strip()
        address = request.form.get("address","").strip()
        photo = request.files.get("photo")
        filename = contact["photo"]
        newfile = save_file(photo)
        if newfile:
            filename = newfile
        conn.execute("UPDATE contacts SET name=?,phone=?,email=?,address=?,photo=? WHERE id=?",
                     (name,phone,email,address,filename,id))
        conn.commit()
        conn.close()
        flash("Contact updated","success")
        return redirect(url_for("dashboard"))
    conn.close()
    return render_template("edit_contact.html", contact=contact)

@app.route("/contact/delete/<int:id>", methods=["POST"])
@login_required
def delete_contact(id):
    conn = get_db()
    contact = conn.execute("SELECT * FROM contacts WHERE id = ?", (id,)).fetchone()
    if not contact:
        conn.close()
        flash("Not found","danger")
        return redirect(url_for("dashboard"))
    if contact["owner_id"] != session["user_id"] and not session.get("is_admin"):
        conn.close()
        flash("Permission denied","danger")
        return redirect(url_for("dashboard"))
    conn.execute("DELETE FROM shares WHERE contact_id = ?", (id,))
    conn.execute("DELETE FROM contacts WHERE id = ?", (id,))
    conn.commit()
    conn.close()
    flash("Contact deleted","info")
    return redirect(url_for("dashboard"))

@app.route("/contact/share/<int:id>", methods=["GET","POST"])
@login_required
def share_contact(id):
    conn = get_db()
    contact = conn.execute("SELECT * FROM contacts WHERE id = ?", (id,)).fetchone()
    if not contact:
        conn.close()
        flash("Not found","danger")
        return redirect(url_for("dashboard"))
    if contact["owner_id"] != session["user_id"] and not session.get("is_admin"):
        conn.close()
        flash("Permission denied","danger")
        return redirect(url_for("dashboard"))
    if request.method=="POST":
        target = request.form.get("email","").strip().lower()
        user = conn.execute("SELECT * FROM users WHERE email = ?", (target,)).fetchone()
        if not user:
            flash("User not found","warning")
            conn.close()
            return redirect(url_for("share_contact", id=id))
        if user["id"] == session["user_id"]:
            flash("Cannot share to yourself","warning")
            conn.close()
            return redirect(url_for("dashboard"))
        exists = conn.execute("SELECT * FROM shares WHERE contact_id=? AND user_id=?", (id, user["id"])).fetchone()
        if exists:
            flash("Already shared","info")
            conn.close()
            return redirect(url_for("dashboard"))
        conn.execute("INSERT INTO shares (contact_id,user_id) VALUES (?,?)", (id, user["id"]))
        conn.commit()
        conn.close()
        flash("Shared successfully","success")
        return redirect(url_for("dashboard"))
    users = conn.execute("SELECT id,email FROM users WHERE id != ?", (session["user_id"],)).fetchall()
    conn.close()
    return render_template("share_contact.html", contact=contact, users=users)

@app.route("/shared/<int:id>")
@login_required
def view_shared(id):
    conn = get_db()
    contact = conn.execute("SELECT * FROM contacts WHERE id = ?", (id,)).fetchone()
    conn.close()
    if not contact:
        flash("Not found","danger")
        return redirect(url_for("dashboard"))
    return render_template("view_contact.html", contact=contact)

@app.route("/contact/import/<int:id>", methods=["POST"])
@login_required
def import_contact(id):
    conn = get_db()
    contact = conn.execute("SELECT * FROM contacts WHERE id = ?", (id,)).fetchone()
    if not contact:
        conn.close()
        flash("Not found","danger")
        return redirect(url_for("dashboard"))
    conn.execute("INSERT INTO contacts (owner_id,name,phone,email,address,photo) VALUES (?,?,?,?,?,?)",
                 (session["user_id"], contact["name"], contact["phone"], contact["email"], contact["address"], contact["photo"]))
    conn.commit()
    conn.close()
    flash("Imported contact","success")
    return redirect(url_for("dashboard"))

@app.route("/admin-dashboard")
@admin_required
def admin_dashboard():
    conn = get_db()
    users = conn.execute("SELECT id,email,is_admin FROM users ORDER BY email").fetchall()
    contacts = conn.execute("SELECT c.*, u.email as owner FROM contacts c JOIN users u ON u.id = c.owner_id ORDER BY c.name").fetchall()
    conn.close()
    return render_template("admin_dashboard.html", users=users, contacts=contacts)

@app.route("/admin/user/delete/<int:id>", methods=["POST"])
@admin_required
def admin_delete_user(id):
    conn = get_db()
    if id == session["user_id"]:
        flash("Cannot delete yourself","warning")
        conn.close()
        return redirect(url_for("admin_dashboard"))
    conn.execute("DELETE FROM shares WHERE user_id = ?", (id,))
    conn.execute("DELETE FROM contacts WHERE owner_id = ?", (id,))
    conn.execute("DELETE FROM users WHERE id = ?", (id,))
    conn.commit()
    conn.close()
    flash("User deleted","info")
    return redirect(url_for("admin_dashboard"))

@app.route("/admin/user/toggle_admin/<int:id>", methods=["POST"])
@admin_required
def admin_toggle_admin(id):
    conn = get_db()
    u = conn.execute("SELECT * FROM users WHERE id = ?", (id,)).fetchone()
    if not u:
        conn.close()
        flash("Not found","danger")
        return redirect(url_for("admin_dashboard"))
    new = 0 if u["is_admin"] else 1
    conn.execute("UPDATE users SET is_admin = ? WHERE id = ?", (new, id))
    conn.commit()
    conn.close()
    flash("Toggled admin","success")
    return redirect(url_for("admin_dashboard"))

@app.route("/uploads/<path:filename>")
def uploads(filename):
    return send_from_directory(app.config["UPLOAD_FOLDER"], filename)

@app.route("/")
def root():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))

if __name__ == "__main__":
    app.run(debug=True)
