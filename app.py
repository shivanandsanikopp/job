import io, os, secrets, sqlite3
from datetime import date, timedelta
from functools import wraps
from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   send_file, session, url_for)
from fpdf import FPDF
from markupsafe import Markup
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
DB = os.path.join(app.root_path, "db.sqlite")
PDF_PATH = os.path.join(app.root_path, "Interview_details.pdf")
TYPES = ["Full-time", "Part-time", "Internship", "Remote"]
STATUSES = ["Applied", "Shortlisted", "Selected", "Rejected"]
PER_PAGE = 4


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_):
    conn = g.pop("db", None)
    if conn:
        conn.close()


def query(sql, args=()):
    return db().execute(sql, args).fetchall()


def run(sql, args=()):
    cur = db().execute(sql, args)
    db().commit()
    return cur.lastrowid


def add_user(name, email, password, role, phone="", location="", skills="", about=""):
    return run("INSERT INTO users(name,email,password,role,phone,location,skills,about) "
               "VALUES (?,?,?,?,?,?,?,?)",
               (name, email, generate_password_hash(password), role, phone,
                location, skills, about))


def init_db():
    db().executescript("""
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT, email TEXT UNIQUE,
        password TEXT, role TEXT, phone TEXT, location TEXT, skills TEXT, about TEXT);
    CREATE TABLE IF NOT EXISTS jobs(id INTEGER PRIMARY KEY,
        employer_id INTEGER REFERENCES users(id), title TEXT, company TEXT, location TEXT,
        type TEXT, salary TEXT, skills TEXT, description TEXT, status TEXT, posted TEXT);
    CREATE TABLE IF NOT EXISTS applications(id INTEGER PRIMARY KEY,
        job_id INTEGER REFERENCES jobs(id) ON DELETE CASCADE,
        seeker_id INTEGER REFERENCES users(id), status TEXT, applied TEXT,
        interview_date TEXT, interview_time TEXT, venue TEXT, UNIQUE(job_id, seeker_id));
    """)
    if query("SELECT 1 FROM users"):
        return
    boss = add_user("TechNova HR", "employer@example.com", "employer123", "employer",
                    "9000000001", "Belagavi")
    seeker = add_user("Asha Patil", "seeker@example.com", "seeker123", "seeker",
                      "9000000002", "Belagavi", "Python, Flask, SQL", "BCA graduate")
    jobs = [("Python Developer", "Belagavi", "Full-time", "4-6 LPA", "Python, Flask"),
            ("Web Designer", "Hubballi", "Full-time", "3-4 LPA", "HTML, CSS, Bootstrap"),
            ("Data Analyst Intern", "Bengaluru", "Internship", "15,000/month", "SQL, Excel"),
            ("Support Engineer", "Remote", "Remote", "3 LPA", "Networking"),
            ("Content Writer", "Dharwad", "Part-time", "12,000/month", "English"),
            ("Java Developer", "Pune", "Full-time", "5-7 LPA", "Java, Spring")]
    for title, place, jtype, pay, skills in jobs:
        run("INSERT INTO jobs(employer_id,title,company,location,type,salary,skills,"
            "description,status,posted) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (boss, title, "TechNova Solutions", place, jtype, pay, skills,
             f"We are hiring a {title} to join our team.", "Open", str(date.today())))
    run("INSERT INTO applications(job_id,seeker_id,status,applied,interview_date,"
        "interview_time,venue) VALUES (1,?,?,?,?,?,?)",
        (seeker, "Selected", str(date.today()), str(date.today() + timedelta(days=7)),
         "10:30", "TechNova Office, Belagavi"))


def csrf_field():
    token = session.setdefault("csrf", secrets.token_hex(16))
    return Markup(f'<input type="hidden" name="csrf" value="{token}">')


app.jinja_env.globals["csrf_field"] = csrf_field


@app.before_request
def check_csrf():
    if request.method == "POST":
        if not session.get("csrf") or request.form.get("csrf") != session["csrf"]:
            abort(400, "Form expired. Reload and try again.")


def login_required(role=None):
    def decorator(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            if "uid" not in session:
                return redirect(url_for("login"))
            if role and session["role"] != role:
                abort(403)
            return fn(*args, **kwargs)
        return wrapped
    return decorator


def form(*names):
    return {n: request.form.get(n, "").strip() for n in names}


@app.route("/")
def home():
    return render_template("home.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        f = form("name", "email", "password", "role", "phone")
        if (not f["name"] or "@" not in f["email"] or len(f["password"]) < 8
                or f["role"] not in ("employer", "seeker")):
            flash("Enter a name, valid email, user type and 8+ character password.")
        else:
            try:
                add_user(f["name"], f["email"].lower(), f["password"], f["role"], f["phone"])
                flash("Account created. Log in to continue.")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("That email is already registered.")
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        f = form("email", "password")
        rows = query("SELECT * FROM users WHERE email=?", (f["email"].lower(),))
        if rows and check_password_hash(rows[0]["password"], f["password"]):
            session.clear()
            session.update(uid=rows[0]["id"], name=rows[0]["name"], role=rows[0]["role"])
            return redirect(url_for("dashboard"))
        flash("Wrong email or password.")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("home"))


@app.route("/profile", methods=["GET", "POST"])
@login_required()
def profile():
    if request.method == "POST":
        f = form("name", "phone", "location", "skills", "about")
        if f["name"]:
            run("UPDATE users SET name=?,phone=?,location=?,skills=?,about=? WHERE id=?",
                (*f.values(), session["uid"]))
            session["name"] = f["name"]
            flash("Profile saved.")
        else:
            flash("Name is required.")
    user = query("SELECT * FROM users WHERE id=?", (session["uid"],))[0]
    return render_template("profile.html", u=user)


@app.route("/jobs")
@login_required()
def view():
    q = request.args.get("q", "").strip()
    jtype = request.args.get("type", "")
    where, args = [], []
    if session["role"] == "employer":
        where.append("employer_id=?")
        args.append(session["uid"])
    else:
        where.append("status='Open'")
    if q:
        where.append("instr(lower(title||' '||company||' '||location||' '||skills), lower(?))")
        args.append(q)
    if jtype in TYPES:
        where.append("type=?")
        args.append(jtype)
    clause = " WHERE " + " AND ".join(where)
    total = query("SELECT COUNT(*) FROM jobs" + clause, args)[0][0]
    pages = max(1, (total + PER_PAGE - 1) // PER_PAGE)
    page = min(max(request.args.get("page", 1, type=int), 1), pages)
    jobs = query("SELECT * FROM jobs" + clause + " ORDER BY id DESC LIMIT ? OFFSET ?",
                 args + [PER_PAGE, (page - 1) * PER_PAGE])
    applied = [r[0] for r in query("SELECT job_id FROM applications WHERE seeker_id=?",
                                   (session["uid"],))]
    return render_template("view.html", jobs=jobs, q=q, jtype=jtype, types=TYPES,
                           page=page, pages=pages, total=total, applied=applied)


def own_job(job_id):
    rows = query("SELECT * FROM jobs WHERE id=? AND employer_id=?", (job_id, session["uid"]))
    if not rows:
        abort(404)
    return rows[0]


@app.route("/jobs/add", methods=["GET", "POST"])
@app.route("/jobs/<int:job_id>/edit", methods=["GET", "POST"])
@login_required("employer")
def add(job_id=None):
    job = dict(own_job(job_id)) if job_id else {}
    if request.method == "POST":
        job = form("title", "company", "location", "type", "salary", "skills",
                   "description", "status")
        if not all(job.values()) or job["type"] not in TYPES \
                or job["status"] not in ("Open", "Closed"):
            flash("Fill in every field.")
        else:
            if job_id:
                sets = ",".join(f"{k}=?" for k in job)
                run(f"UPDATE jobs SET {sets} WHERE id=?", (*job.values(), job_id))
            else:
                run("INSERT INTO jobs(title,company,location,type,salary,skills,description,"
                    "status,employer_id,posted) VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (*job.values(), session["uid"], str(date.today())))
            flash("Job saved.")
            return redirect(url_for("view"))
    return render_template("add.html", j=job, types=TYPES, editing=bool(job_id))


@app.route("/jobs/<int:job_id>/delete", methods=["POST"])
@login_required("employer")
def delete(job_id):
    own_job(job_id)
    run("DELETE FROM jobs WHERE id=?", (job_id,))
    flash("Job and its applications deleted.")
    return redirect(url_for("view"))


@app.route("/jobs/<int:job_id>/apply", methods=["POST"])
@login_required("seeker")
def apply(job_id):
    if not query("SELECT 1 FROM jobs WHERE id=? AND status='Open'", (job_id,)):
        abort(404)
    if not query("SELECT skills FROM users WHERE id=?", (session["uid"],))[0][0]:
        flash("Add your skills to your profile before applying.")
        return redirect(url_for("profile"))
    try:
        run("INSERT INTO applications(job_id,seeker_id,status,applied) VALUES (?,?,?,?)",
            (job_id, session["uid"], "Applied", str(date.today())))
        flash("Application sent.")
    except sqlite3.IntegrityError:
        flash("You have already applied for this job.")
    return redirect(url_for("dashboard"))


JOINED = """SELECT a.*, j.title, j.company, j.employer_id, u.name, u.email, u.skills
            FROM applications a JOIN jobs j ON j.id=a.job_id
            JOIN users u ON u.id=a.seeker_id"""


def get_application(app_id):
    rows = query(JOINED + " WHERE a.id=?", (app_id,))
    owner = "employer_id" if session["role"] == "employer" else "seeker_id"
    if not rows or rows[0][owner] != session["uid"]:
        abort(404)
    return rows[0]


@app.route("/applications/<int:app_id>", methods=["POST"])
@login_required("employer")
def decide(app_id):
    get_application(app_id)
    f = form("status", "interview_date", "interview_time", "venue")
    if f["status"] not in STATUSES:
        abort(400)
    if f["status"] == "Selected" and not (
            f["interview_date"] >= str(date.today()) and f["interview_time"] and f["venue"]):
        flash("To select a candidate, give a future date, a time and a venue.")
    else:
        run("UPDATE applications SET status=?,interview_date=?,interview_time=?,venue=? "
            "WHERE id=?", (*f.values(), app_id))
        flash("Application updated.")
    return redirect(url_for("dashboard"))


@app.route("/applications/<int:app_id>/letter")
@login_required()
def letter(app_id):
    a = get_application(app_id)
    if a["status"] != "Selected":
        abort(403)
    pdf = FPDF()
    pdf.add_page()

    def line(text, size=12, style=""):
        pdf.set_font("Helvetica", style, size)
        safe = text.encode("latin-1", "replace").decode("latin-1")
        pdf.multi_cell(0, 8, safe, new_x="LMARGIN", new_y="NEXT")

    line(a["company"], 20, "B")
    line(f"Date: {date.today():%d %B %Y}")
    line("Interview Call Letter", 16, "B")
    line(f"Dear {a['name']},")
    line(f"You have been selected for an interview for the position of {a['title']}.")
    line(f"Date: {a['interview_date']}\nTime: {a['interview_time']}\nVenue: {a['venue']}", 12, "B")
    line("Please bring your resume, a photo ID and your original certificates. "
         "Arrive 15 minutes early.")
    line(f"Regards,\nHR Team, {a['company']}")
    data = bytes(pdf.output())
    with open(PDF_PATH, "wb") as out:   # copy kept in the project folder
        out.write(data)
    return send_file(io.BytesIO(data), mimetype="application/pdf",
                     as_attachment=True, download_name="Interview_details.pdf")


@app.route("/dashboard")
@login_required()
def dashboard():
    mine = "j.employer_id" if session["role"] == "employer" else "a.seeker_id"
    uid = (session["uid"],)
    apps = query(f"{JOINED} WHERE {mine}=? ORDER BY a.id DESC", uid)
    by_status = [sum(a["status"] == s for a in apps) for s in STATUSES]
    if session["role"] == "employer":
        title = "Applications per job"
        rows = query("SELECT j.title, COUNT(a.id) FROM jobs j LEFT JOIN applications a "
                     "ON a.job_id=j.id WHERE j.employer_id=? GROUP BY j.id", uid)
        stats = [("Jobs posted", len(rows)),
                 ("Open jobs", query("SELECT COUNT(*) FROM jobs WHERE employer_id=? "
                                     "AND status='Open'", uid)[0][0]),
                 ("Applications", len(apps))]
    else:
        title = "Open jobs by type"
        rows = query("SELECT type, COUNT(*) FROM jobs WHERE status='Open' GROUP BY type")
        stats = [("Open jobs", sum(r[1] for r in rows)),
                 ("My applications", len(apps)),
                 ("Interview calls", by_status[2])]
    return render_template("dashboard.html", apps=apps, stats=stats, statuses=STATUSES,
                           by_status=by_status, bar_title=title,
                           bar_labels=[r[0] for r in rows], bar_values=[r[1] for r in rows])


with app.app_context():
    init_db()

if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")