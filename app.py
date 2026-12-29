from flask import Flask, render_template, request, redirect, url_for, session, flash, make_response
from werkzeug.security import generate_password_hash, check_password_hash
from backend.database import get_db_connection
from functools import wraps
import pandas as pd
import numpy as np
import joblib, os, io, csv
from datetime import datetime
from authlib.integrations.flask_client import OAuth


import secrets
import hashlib
import hmac
import smtplib
import time

from email.message import EmailMessage



app = Flask(__name__, template_folder="Frontend/templates", static_folder="Frontend/static")
app.secret_key = os.environ["SECRET_KEY"]

oauth = OAuth(app)

google = oauth.register(
    name="google",
    client_id=os.environ.get("GOOGLE_CLIENT_ID"),
    client_secret=os.environ.get("GOOGLE_CLIENT_SECRET"),
    server_metadata_url=(
        "https://accounts.google.com/.well-known/openid-configuration"
    ),
    client_kwargs={
        "scope": "openid email profile"
    }
)

print("Google OAuth Configuration:")
print("Client ID exists:", bool(os.environ.get("GOOGLE_CLIENT_ID")))
print("Client ID length:", len(os.environ.get("GOOGLE_CLIENT_ID", "")))
print("Client Secret exists:", bool(os.environ.get("GOOGLE_CLIENT_SECRET")))
print("Redirect URI:", os.environ.get("GOOGLE_REDIRECT_URI"))
import os
import joblib

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_DIR = os.path.join(BASE_DIR, "Models")

model = None
scaler = None
anomaly_model = None


def load_models():

    global model, scaler, anomaly_model

    if model is None:
        model = joblib.load(
            os.path.join(MODEL_DIR, "best_model.pkl")
        )

    if scaler is None:
        scaler = joblib.load(
            os.path.join(MODEL_DIR, "fraud_scaler.pkl")
        )

    if anomaly_model is None:
        anomaly_model = joblib.load(
            os.path.join(MODEL_DIR, "anomaly_model.pkl")
        )

    return model, scaler, anomaly_model


def query_db(sql, params=(), fetch=True, many=False):

    con = get_db_connection()
    cur = con.cursor()

    try:
        if many:
            cur.executemany(sql, params)
        else:
            cur.execute(sql, params)

        if fetch:
            return cur.fetchall()

        con.commit()
        return cur.rowcount

    except Exception:
        con.rollback()
        raise

    finally:
        cur.close()
        con.close()


def ensure_tables():
    query_db("""CREATE TABLE IF NOT EXISTS fraud_alerts (
        alert_id INT AUTO_INCREMENT PRIMARY KEY,
        transaction_id INT NOT NULL,
        user_id INT,
        message VARCHAR(255),
        status VARCHAR(30) DEFAULT 'Pending',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )""", fetch=False)

    query_db("""CREATE TABLE IF NOT EXISTS activity_logs (
        log_id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT,
        activity VARCHAR(255),
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )""", fetch=False)
def log_activity(action):
    if session.get("user_id"):
        try:
            query_db("INSERT INTO activity_logs(user_id,activity) VALUES(%s,%s)",
                    (session["user_id"], action), fetch=False)
        except Exception as e:
            print("Activity log:", e)

def login_required(f):
    @wraps(f)
    def wrap(*args, **kwargs):
        if not session.get("user_id"):
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return wrap

def roles_required(*roles):
    def deco(f):
        @wraps(f)
        def wrap(*args, **kwargs):
            if not session.get("user_id"):
                return redirect(url_for("login"))
            if session.get("role") not in roles:
                return "Access denied", 403
            return f(*args, **kwargs)
        return wrap
    return deco

def role_home():
    role = session.get("role")
    return {"Admin":"admin_dashboard", 
            "Analyst":"analyst_dashboard", 
            "User":"user_dashboard"}.get(role, "login")
@app.route("/")
def home():
    return render_template("home.html")
@app.route("/register", methods=["GET","POST"])
def register():
    if request.method == "POST":
        name=request.form.get("name","").strip()
        email=request.form.get("email","").strip().lower()
        password=request.form.get("password","")
        confirm=request.form.get("confirm_password","")
        # Public sign-up only permits User; Admin/Analyst roles are assigned by Admin.
        if not name or not email or len(password)<6:
            flash("Enter name, email and a password of at least 6 characters.")
        elif password != confirm:
            flash("Passwords do not match.")
        elif query_db("SELECT user_id FROM users WHERE email=%s",(email,)):
            flash("Email already registered.")
        else:
            query_db("INSERT INTO users(username,email,password,role) VALUES(%s,%s,%s,'User')",
                     (name,email,generate_password_hash(password)),fetch=False)
            flash("Registration successful. Please login.")
            return redirect(url_for("login"))
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        user = query_db(
            "SELECT * FROM users WHERE email=%s",
            (email,)
        )

        if not user or not check_password_hash(
            user[0][3], password
        ):
            flash("Invalid email or password.")
            return render_template("login.html")

        otp = str(secrets.randbelow(900000) + 100000)

        try:
            send_login_otp(email, otp)

            session.clear()

            session["pending_login_user_id"] = user[0][0]
            session["pending_login_username"] = user[0][1]
            session["pending_login_role"] = str(user[0][4]).capitalize()

            session["login_otp_hash"] = hashlib.sha256(
                otp.encode()
            ).hexdigest()

            session["login_otp_expiry"] = time.time() + 300
            session["login_otp_attempts"] = 0

            flash("Login OTP sent to your registered email.")

            return redirect(url_for("verify_login_otp"))

        except Exception as e:
            print("Login OTP Error:", repr(e))
            flash("Unable to send login OTP. Please try again.")

    return render_template("login.html")

@app.route("/verify-login-otp", methods=["GET", "POST"])
def verify_login_otp():

    if "pending_login_user_id" not in session:
        flash("Please login first.")
        return redirect(url_for("login"))

    if request.method == "POST":

        if time.time() > session.get("login_otp_expiry", 0):
            session.clear()
            flash("OTP expired. Please login again.")
            return redirect(url_for("login"))

        if session.get("login_otp_attempts", 0) >= 5:
            session.clear()
            flash("Too many attempts. Please login again.")
            return redirect(url_for("login"))

        entered_otp = request.form.get("otp", "").strip()

        entered_hash = hashlib.sha256(
            entered_otp.encode()
        ).hexdigest()

        if not hmac.compare_digest(
            entered_hash,
            session.get("login_otp_hash", "")
        ):
            session["login_otp_attempts"] += 1

            flash("Invalid OTP. Please try again.")

            return render_template("verify_login_otp.html")

        user_id = session["pending_login_user_id"]
        username = session["pending_login_username"]
        role = session["pending_login_role"]

        session.clear()

        session.update(
            user_id=user_id,
            username=username,
            role=role
        )

        log_activity("Logged in with password and 2FA")

        flash("Login successful!")

        return redirect(url_for("dashboard"))

    return render_template("verify_login_otp.html")


@app.route("/google-login")
def google_login():
    redirect_uri = os.environ.get("GOOGLE_REDIRECT_URI")

    if not redirect_uri:
        flash("Google login configuration missing.")
        return redirect(url_for("login"))

    return google.authorize_redirect(redirect_uri)

@app.route("/authorize")
def authorize():

    try:
        token = google.authorize_access_token()
        user_info = token.get("userinfo")

        if not user_info:
            flash("Unable to verify Google account.")
            return redirect(url_for("login"))

        email = user_info.get("email", "").strip().lower()
        name = user_info.get("name", "Google User")

        if not email or not user_info.get("email_verified"):
            flash("Please use a verified Google email.")
            return redirect(url_for("login"))

        user = query_db(
            "SELECT * FROM users WHERE email=%s",
            (email,)
        )

        if user:
            u = user[0]

        else:
            random_password = generate_password_hash(
                secrets.token_urlsafe(32)
            )

            query_db(
                """
                INSERT INTO users(username,email,password,role)
                VALUES(%s,%s,%s,'User')
                """,
                (name, email, random_password),
                fetch=False
            )

            user = query_db(
                "SELECT * FROM users WHERE email=%s",
                (email,)
            )

            u = user[0]

        session.clear()

        session.update(
            user_id=u[0],
            username=u[1],
            role=str(u[4]).capitalize()
        )

        log_activity("Logged in using Google")

        return redirect(url_for("dashboard"))

    except Exception as e:
        print("Google Login Error:", repr(e))
        flash("Google login failed. Please try again.")
        return redirect(url_for("login"))

def send_reset_otp(receiver_email, otp):

    sender_email = os.environ.get("SMTP_EMAIL")
    sender_password = os.environ.get("SMTP_APP_PASSWORD")

    if not sender_email or not sender_password:
        raise ValueError("Email SMTP configuration is missing.")

    msg = EmailMessage()
    msg["Subject"] = "CreditGuard - Password Reset OTP"
    msg["From"] = sender_email
    msg["To"] = receiver_email

    msg.set_content(f"""
Hello,

Your CreditGuard password reset OTP is:

{otp}

This OTP is valid for 5 minutes.

Do not share this OTP with anyone.

If you did not request this password reset,
please ignore this email.

Regards,
CreditGuard Security Team
""")

    with smtplib.SMTP("smtp.gmail.com", 587, timeout=20) as server:
        server.starttls()
        server.login(sender_email, sender_password)
        server.send_message(msg)


def send_login_otp(receiver_email, otp):

    sender_email = os.environ.get("SMTP_EMAIL")
    sender_password = os.environ.get("SMTP_APP_PASSWORD")

    if not sender_email or not sender_password:
        raise ValueError("Email SMTP configuration is missing.")

    msg = EmailMessage()
    msg["Subject"] = "CreditGuard - Login Verification OTP"
    msg["From"] = sender_email
    msg["To"] = receiver_email

    msg.set_content(f"""
Hello,

Your CreditGuard login verification OTP is:

{otp}

This OTP is valid for 5 minutes.

Do not share this OTP with anyone.

Regards,
CreditGuard Security Team
""")

    with smtplib.SMTP("smtp.gmail.com", 587, timeout=20) as server:
        server.starttls()
        server.login(sender_email, sender_password)
        server.send_message(msg)




@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()

        if not email:
            flash("Please enter your registered email.")
            return redirect(url_for("forgot_password"))

        user = query_db(
            "SELECT user_id FROM users WHERE email=%s",
            (email,)
        )

        if not user:
            flash("Email address is not registered.")
            return redirect(url_for("forgot_password"))

        otp = str(secrets.randbelow(900000) + 100000)

        try:
            send_reset_otp(email, otp)

            session["reset_email"] = email
            session["otp_hash"] = hashlib.sha256(
                otp.encode()
            ).hexdigest()
            session["otp_expiry"] = time.time() + 300
            session["otp_attempts"] = 0
            session["otp_verified"] = False
            session["otp_sent_at"] = time.time()

            flash("OTP sent successfully to your email.")

            return render_template(
                "forgot_password.html",
                stage="verify"
            )

        except Exception as e:
            print("OTP Email Error:", repr(e))
            flash("Unable to send OTP. Check SMTP configuration.")
            return redirect(url_for("forgot_password"))

    return render_template(
        "forgot_password.html",
        stage="email"
    )

@app.route("/verify-otp", methods=["POST"])
def verify_otp():

    if not session.get("reset_email"):
        flash("Please request a password reset first.")
        return redirect(url_for("forgot_password"))

    if session.get("otp_verified"):
        return redirect(url_for("reset_password"))

    if time.time() > session.get("otp_expiry", 0):
        flash("OTP expired. Please request a new OTP.")
        return redirect(url_for("forgot_password"))

    if session.get("otp_attempts", 0) >= 5:
        session.pop("otp_hash", None)
        flash("Too many attempts. Please request a new OTP.")
        return redirect(url_for("forgot_password"))

    entered_otp = request.form.get("otp", "").strip()

    entered_hash = hashlib.sha256(
        entered_otp.encode()
    ).hexdigest()

    if not hmac.compare_digest(
        entered_hash,
        session.get("otp_hash", "")
    ):
        session["otp_attempts"] = session.get("otp_attempts", 0) + 1
        flash("Invalid OTP. Please try again.")
        return render_template(
            "forgot_password.html",
            stage="verify"
        )

    session["otp_verified"] = True
    session.pop("otp_hash", None)

    return redirect(url_for("reset_password"))


@app.route("/resend-otp", methods=["POST"])
def resend_otp():

    email = session.get("reset_email")

    if not email:
        return redirect(url_for("forgot_password"))

    if time.time() - session.get("otp_sent_at", 0) < 60:
        flash("Please wait 60 seconds before requesting another OTP.")
        return render_template(
            "forgot_password.html",
            stage="verify"
        )

    user = query_db(
        "SELECT user_id FROM users WHERE email=%s",
        (email,)
    )

    if not user:
        flash("Unable to send OTP. Please check your registered email.")
        return redirect(url_for("forgot_password"))

    otp = str(secrets.randbelow(900000) + 100000)

    try:
        send_reset_otp(email, otp)

        session["otp_hash"] = hashlib.sha256(
            otp.encode()
        ).hexdigest()

        session["otp_expiry"] = time.time() + 300
        session["otp_attempts"] = 0
        session["otp_verified"] = False
        session["otp_sent_at"] = time.time()

        flash("A new OTP has been sent to your email.")

    except Exception as e:
        print("Resend OTP Error:", e)
        flash("Unable to resend OTP. Please try again.")

    return render_template(
        "forgot_password.html",
        stage="verify"
    )


@app.route("/reset-password", methods=["GET", "POST"])
def reset_password():

    if not session.get("otp_verified") or not session.get("reset_email"):
        flash("Please verify your OTP first.")
        return redirect(url_for("forgot_password"))

    if request.method == "POST":

        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        if len(password) < 8:
            flash("Password must contain at least 8 characters.")
            return render_template(
                "forgot_password.html",
                stage="reset"
            )

        if password != confirm:
            flash("Passwords do not match.")
            return render_template(
                "forgot_password.html",
                stage="reset"
            )

        email = session["reset_email"]

        query_db(
            "UPDATE users SET password=%s WHERE email=%s",
            (generate_password_hash(password), email),
            fetch=False
        )

        session.pop("reset_email", None)
        session.pop("otp_hash", None)
        session.pop("otp_expiry", None)
        session.pop("otp_attempts", None)
        session.pop("otp_verified", None)
        session.pop("otp_sent_at", None)

        flash("Password reset successfully. Please login.")
        return redirect(url_for("login"))
    return render_template(
        "forgot_password.html",
        stage="reset"
    )

@app.route("/logout")
def logout():
    log_activity("Logged out")
    session.clear()
    return redirect(url_for("home"))

@app.route("/dashboard")
@login_required
def dashboard():
    return redirect(url_for(role_home()))

@app.route("/admin/dashboard")
@roles_required("Admin")
def admin_dashboard():

    users = query_db("SELECT COUNT(*) FROM users")[0][0]

    # Get total transactions and fraud cases in one query
    result = query_db("""
        SELECT
            COUNT(*),
            SUM(
                CASE
                    WHEN LOWER(prediction) LIKE '%fraud%'
                         OR prediction = '1'
                    THEN 1
                    ELSE 0
                END
            )
        FROM transactions
    """)[0]

    total = result[0]
    fraud = result[1] or 0

    alerts = query_db("SELECT COUNT(*) FROM fraud_alerts")[0][0]

    rows = query_db("""
        SELECT transaction_id, user_id, amount,
               prediction, risk_score, created_at
        FROM transactions
        ORDER BY transaction_id DESC
        LIMIT 10
    """)

    logs = query_db("""
        SELECT log_id, user_id, activity, created_at
        FROM activity_logs
        ORDER BY log_id DESC
        LIMIT 8
    """)

    return render_template(
        "dashboard.html",
        page_title="Admin Dashboard",
        dashboard_role="Admin",
        stats=[
            ("Users", users, "grey"),
            ("Transactions", total, "grey"),
            ("Fraud Cases", fraud, "red"),
            ("Alerts", alerts, "green")
        ],
        transactions=rows,
        logs=logs
    )

@app.route("/analyst/dashboard")
@roles_required("Analyst")
def analyst_dashboard():

    counts = query_db("""
        SELECT
            COUNT(*),
            SUM(
                CASE
                    WHEN prediction = 'Fraud'
                    OR prediction = '1'
                    THEN 1 ELSE 0
                END
            )
        FROM transactions
    """)[0]

    rows = query_db("""
        SELECT transaction_id, user_id, amount,
               prediction, risk_score, created_at
        FROM transactions
        ORDER BY transaction_id DESC
        LIMIT 10
    """)

    total = counts[0] or 0
    fraud = counts[1] or 0

    return render_template(
        "dashboard.html",
        page_title="Analyst Dashboard",
        dashboard_role="Analyst",
        stats=[
            ("Transactions", total, "grey"),
            ("Fraud Cases", fraud, "red")
        ],
        transactions=rows,
        logs=[]
    )


@app.route("/user/dashboard")
@roles_required("User")
def user_dashboard():

    uid = session["user_id"]

    counts = query_db("""
        SELECT
            COUNT(*),
            SUM(
                CASE
                    WHEN prediction = 'Fraud'
                    OR prediction = '1'
                    THEN 1 ELSE 0
                END
            )
        FROM transactions
        WHERE user_id = %s
    """, (uid,))[0]

    rows = query_db("""
        SELECT transaction_id, user_id, amount,
               prediction, risk_score, created_at
        FROM transactions
        WHERE user_id = %s
        ORDER BY transaction_id DESC
        LIMIT 10
    """, (uid,))

    total = counts[0] or 0
    fraud = counts[1] or 0

    return render_template(
        "dashboard.html",
        page_title="My Dashboard",
        dashboard_role="User",
        stats=[
            ("My Transactions", total, "grey"),
            ("My Fraud Alerts", fraud, "red")
        ],
        transactions=rows,
        logs=[]
    )



@app.route("/admin/users")
@roles_required("Admin")
def users():
    data=query_db("SELECT user_id,username,email,role FROM users ORDER BY user_id DESC")
    return render_template("table.html",page_title="Manage Users",headers=["ID","Name","Email","Role"],rows=data,kind="users")

@app.route("/admin/users/add",methods=["POST"])
@roles_required("Admin")
def add_user():
    name=request.form.get("username","").strip(); email=request.form.get("email","").strip().lower()
    password=request.form.get("password",""); role=request.form.get("role","User")
    if role not in ("User","Analyst","Admin"): role="User"
    if name and email and password and not query_db("SELECT user_id FROM users WHERE email=%s",(email,)):
        query_db("INSERT INTO users(username,email,password,role) VALUES(%s,%s,%s,%s)",(name,email,generate_password_hash(password),role),fetch=False)
        log_activity("Created user "+email)
    else: flash("Check user details or email already exists.")
    return redirect(url_for("users"))

@app.route("/admin/users/role/<int:uid>",methods=["POST"])
@roles_required("Admin")
def change_role(uid):
    role=request.form.get("role")
    if role in ("User","Analyst","Admin"):
        query_db("UPDATE users SET role=%s WHERE user_id=%s",(role,uid),fetch=False)
        log_activity("Updated role for user "+str(uid))
    return redirect(url_for("users"))

@app.route("/admin/users/delete/<int:uid>",methods=["POST"])
@roles_required("Admin")
def delete_user(uid):
    if uid != session["user_id"]:
        query_db("DELETE FROM users WHERE user_id=%s",(uid,),fetch=False)
        log_activity("Deleted user "+str(uid))
    return redirect(url_for("users"))

import math


def get_transactions(mine=False, page=1, per_page=100):
    offset = (page - 1) * per_page

    if mine:
        total = query_db(
            "SELECT COUNT(*) FROM transactions WHERE user_id=%s",
            (session["user_id"],)
        )[0][0]

        rows = query_db(
            """
            SELECT transaction_id, user_id, amount,
                   prediction, risk_score, created_at
            FROM transactions
            WHERE user_id=%s
            ORDER BY transaction_id DESC
            LIMIT %s OFFSET %s
            """,
            (session["user_id"], per_page, offset)
        )

    else:
        total = query_db(
            "SELECT COUNT(*) FROM transactions"
        )[0][0]

        rows = query_db(
            """
            SELECT transaction_id, user_id, amount,
                   prediction, risk_score, created_at
            FROM transactions
            ORDER BY transaction_id DESC
            LIMIT %s OFFSET %s
            """,
            (per_page, offset)
        )

    total_pages = max(1, math.ceil(total / per_page))

    return rows, total, total_pages

@app.route("/transactions")
@login_required
def transactions():

    mine = session["role"] == "User"

    # Pagination
    page = max(request.args.get("page", 1, type=int), 1)
    per_page = 100

    # Read filter values
    search = request.args.get("search", "").strip()
    from_date = request.args.get("from_date", "").strip()
    to_date = request.args.get("to_date", "").strip()
    min_amount = request.args.get("min_amount", "").strip()
    max_amount = request.args.get("max_amount", "").strip()
    status = request.args.get("status", "").strip().lower()
    risk = request.args.get("risk", "").strip().lower()

    conditions = []
    params = []
    if mine:
        conditions.append("user_id = %s")
        params.append(session["user_id"])

    if search:
        if search.isdigit():
            conditions.append("transaction_id = %s")
            params.append(int(search))
        else:
            flash("Enter a valid Transaction ID.")
    try:
        if from_date:
            datetime.strptime(from_date, "%Y-%m-%d")
            conditions.append("created_at >= %s")
            params.append(from_date + " 00:00:00")

        if to_date:
            datetime.strptime(to_date, "%Y-%m-%d")
            conditions.append(
                "created_at < DATE_ADD(%s, INTERVAL 1 DAY)"
            )
            params.append(to_date)

    except ValueError:
        flash("Invalid date format.")
        from_date = ""
        to_date = ""
    try:
        if min_amount:
            conditions.append("amount >= %s")
            params.append(float(min_amount))

        if max_amount:
            conditions.append("amount <= %s")
            params.append(float(max_amount))

    except ValueError:
        flash("Enter valid amount values.")
        min_amount = ""
        max_amount = ""

    if status == "fraud":
        conditions.append(
            "(LOWER(prediction) LIKE '%fraud%' OR prediction = '1')"
        )

    elif status == "normal":
        conditions.append(
            "(LOWER(prediction) NOT LIKE '%fraud%' AND prediction != '1')"
        )

    if risk == "low":
        conditions.append("risk_score < 0.30")

    elif risk == "medium":
        conditions.append(
            "risk_score >= 0.30 AND risk_score < 0.70"
        )

    elif risk == "high":
        conditions.append("risk_score >= 0.70")

    where_clause = (
        " WHERE " + " AND ".join(conditions)
        if conditions else ""
    )
    total = query_db(
        "SELECT COUNT(*) FROM transactions" + where_clause,
        tuple(params)
    )[0][0]

    total_pages = max(1, math.ceil(total / per_page))
    page = min(page, total_pages)

    offset = (page - 1) * per_page
    rows = query_db(
        """
        SELECT transaction_id, user_id, amount,
               prediction, risk_score, created_at
        FROM transactions
        """ + where_clause + """
        ORDER BY transaction_id DESC
        LIMIT %s OFFSET %s
        """,
        tuple(params) + (per_page, offset)
    )

    return render_template(
        "table.html",
        page_title="My Transactions" if mine else "All Transactions",
        headers=[
            "ID", "User ID", "Amount",
            "Prediction", "Risk Score", "Created"
        ],
        rows=rows,kind="transactions",page=page,total=total,total_pages=total_pages,search=search,from_date=from_date,to_date=to_date,min_amount=min_amount,max_amount=max_amount,selected_status=status,selected_risk=risk)

@app.route("/fraud")
@login_required
def fraud():
    mine = session["role"] == "User"
    if mine:
        condition = "WHERE user_id = %s"
        params = (session["user_id"],)
    else:
        condition = ""
        params = ()
    stats = query_db(f"""
        SELECT
            COUNT(*),
            COALESCE(SUM(
                CASE WHEN LOWER(prediction) LIKE '%fraud%'
                OR prediction = '1' THEN 1 ELSE 0 END
            ), 0),
            COALESCE(SUM(
                CASE WHEN LOWER(prediction) NOT LIKE '%fraud%'
                AND prediction != '1' THEN 1 ELSE 0 END
            ), 0),
            COALESCE(SUM(
                CASE WHEN risk_score >= 0.70 THEN 1 ELSE 0 END
            ), 0),
            COALESCE(SUM(
                CASE WHEN LOWER(prediction) LIKE '%fraud%'
                OR prediction = '1' THEN amount ELSE 0 END
            ), 0)
        FROM transactions
        {condition}
    """, params)[0]
    total = stats[0] or 0
    fraud_count = stats[1] or 0
    genuine = stats[2] or 0
    high_risk = stats[3] or 0
    fraud_amount = stats[4] or 0
    trend_rows = query_db(f"""
        SELECT
            DATE(created_at),
            SUM(CASE
                WHEN LOWER(prediction) LIKE '%fraud%'
                OR prediction = '1' THEN 1 ELSE 0
            END),
            SUM(CASE
                WHEN LOWER(prediction) NOT LIKE '%fraud%'
                AND prediction != '1' THEN 1 ELSE 0
            END)
        FROM transactions
        {condition}
        GROUP BY DATE(created_at)
        ORDER BY DATE(created_at)
        LIMIT 30
    """, params)
    fraud_rows = query_db(f"""
        SELECT transaction_id, user_id, amount,
               prediction, risk_score, created_at
        FROM transactions
        {condition}
        {"AND" if mine else "WHERE"}
        (LOWER(prediction) LIKE '%fraud%' OR prediction = '1')
        ORDER BY transaction_id DESC
        LIMIT 200
    """, params)
    suspicious_rows = query_db(f"""
        SELECT transaction_id, user_id, amount,
               prediction, risk_score, created_at
        FROM transactions
        {condition}
        {"AND" if mine else "WHERE"}
        (risk_score >= 0.30)
        ORDER BY risk_score DESC
        LIMIT 10
    """, params)

    return render_template(
        "transactions_table.html",
        total=total,
        fraud=fraud_count,
        genuine=genuine,
        high_risk=high_risk,
        fraud_amount=fraud_amount,
        fraud_transactions=fraud_rows,
        suspicious_transactions=suspicious_rows,
        trend_labels=[str(r[0]) for r in trend_rows],
        trend_fraud=[int(r[1] or 0) for r in trend_rows],
        trend_genuine=[int(r[2] or 0) for r in trend_rows],
        mine=mine
    )



@app.route("/alerts")
@login_required
def alerts():
    if session["role"]=="User":
        rows=query_db("SELECT alert_id,transaction_id,message,status,created_at FROM fraud_alerts WHERE user_id=%s ORDER BY alert_id DESC",(session["user_id"],))
    else:
        rows=query_db("SELECT alert_id,transaction_id,message,status,created_at FROM fraud_alerts ORDER BY alert_id DESC")
    return render_template("table.html",page_title="Fraud Alerts",headers=["Alert ID","Transaction ID","Message","Status","Created"],rows=rows,kind="alerts")

@app.route("/alerts/update/<int:aid>",methods=["POST"])
@roles_required("Admin","Analyst")
def update_alert(aid):
    status=request.form.get("status","Pending")
    if status in ("Pending","Reviewed","Resolved"):
        query_db("UPDATE fraud_alerts SET status=%s WHERE alert_id=%s",(status,aid),fetch=False)
    log_activity("Updated fraud alert "+str(aid))
    return redirect(url_for("alerts"))

@app.route("/analytics")
@login_required
def analytics():

    mine = session["role"] == "User"

    if mine:
        condition = "WHERE user_id=%s"
        params = (session["user_id"],)
    else:
        condition = ""
        params = ()

    total = query_db(
        f"SELECT COUNT(*) FROM transactions {condition}",
        params
    )[0][0]

    fraud = query_db(
        f"""SELECT COUNT(*) FROM transactions
        {condition}
        {"AND" if mine else "WHERE"}
        (LOWER(prediction) LIKE '%fraud%' OR prediction='1')""",
        params
    )[0][0]

    genuine = total - fraud
    rate = round(fraud * 100 / total, 2) if total else 0

    trend_rows = query_db(
        f"""
        SELECT DATE(created_at),
        SUM(CASE WHEN LOWER(prediction) LIKE '%fraud%'
             OR prediction='1' THEN 1 ELSE 0 END),
        SUM(CASE WHEN LOWER(prediction) NOT LIKE '%fraud%'
             AND prediction!='1' THEN 1 ELSE 0 END)
        FROM transactions
        {condition}
        GROUP BY DATE(created_at)
        ORDER BY DATE(created_at)
        LIMIT 30
        """,
        params
    )

    trend_labels = [str(row[0]) for row in trend_rows]
    trend_fraud = [int(row[1]) for row in trend_rows]
    trend_genuine = [int(row[2]) for row in trend_rows]

    return render_template(
        "analytics.html",
        total=total,
        fraud=fraud,
        genuine=genuine,
        rate=rate,
        trend_labels=trend_labels,
        trend_fraud=trend_fraud,
        trend_genuine=trend_genuine
    )


@app.route("/reports")
@login_required
def reports():
    return render_template("reports.html")




@app.route("/reports/csv")
@login_required
def export_csv():

    try:
        mine = session["role"] == "User"

        if mine:
            rows = query_db(
                """
                SELECT transaction_id, user_id, amount,
                       prediction, risk_score, created_at
                FROM transactions
                WHERE user_id = %s
                ORDER BY transaction_id DESC
                """,
                (session["user_id"],)
            )
        else:
            rows = query_db(
                """
                SELECT transaction_id, user_id, amount,
                       prediction, risk_score, created_at
                FROM transactions
                ORDER BY transaction_id DESC
                """
            )

        output = io.StringIO()
        writer = csv.writer(output)

        writer.writerow([
            "Transaction ID",
            "User ID",
            "Amount",
            "Prediction",
            "Risk Score",
            "Created"
        ])

        for row in rows:
            writer.writerow([
                row[0],
                row[1],
                row[2],
                row[3],
                row[4],
                str(row[5]) if row[5] else ""
            ])

        response = make_response(output.getvalue())

        response.headers["Content-Type"] = "text/csv; charset=utf-8"
        response.headers["Content-Disposition"] = (
            "attachment; filename=creditguard_report.csv"
        )

        return response

    except Exception as e:
        print("CSV DOWNLOAD ERROR:", repr(e))
        return "Unable to download CSV report.", 500



@app.route("/reports/pdf")
@login_required
def export_pdf():
    from reportlab.pdfgen import canvas
    from reportlab.lib.pagesizes import A4
    buffer=io.BytesIO(); pdf=canvas.Canvas(buffer,pagesize=A4)
    mine=session["role"]=="User"
    total=query_db("SELECT COUNT(*) FROM transactions WHERE user_id=%s",(session["user_id"],))[0][0] if mine else query_db("SELECT COUNT(*) FROM transactions")[0][0]
    fraud=query_db("SELECT COUNT(*) FROM transactions WHERE user_id=%s AND (LOWER(prediction) LIKE '%fraud%' OR prediction='1')",(session["user_id"],))[0][0] if mine else query_db("SELECT COUNT(*) FROM transactions WHERE LOWER(prediction) LIKE '%fraud%' OR prediction='1'")[0][0]
    pdf.setFont("Helvetica-Bold",18); pdf.drawString(45,800,"CreditGuard Transaction Report")
    pdf.setFont("Helvetica",12); pdf.drawString(45,760,"Generated: "+str(datetime.now()))
    pdf.drawString(45,730,"Transactions: "+str(total)); pdf.drawString(45,700,"Fraud detections: "+str(fraud))
    pdf.drawString(45,670,"Detection percentage: "+str(round(fraud*100/total,2) if total else 0)+"%")
    pdf.save(); buffer.seek(0)
    resp=make_response(buffer.getvalue()); resp.headers["Content-Type"]="application/pdf"
    resp.headers["Content-Disposition"]="attachment; filename=creditguard_report.pdf"
    return resp

@app.route("/model-performance")
@roles_required("Admin", "Analyst")
def model_performance():

    load_models()

    return render_template(
        "model_performance.html",
        features=getattr(model, "n_features_in_", 30),
        model_name=type(model).__name__,
        scaler_features=getattr(scaler, "n_features_in_", 30)
    )

@app.route("/upload", methods=["GET", "POST"])
@roles_required("Analyst", "User")
def upload():
    global model, scaler, anomaly_model
    load_models()
    if request.method == "POST":
        file = request.files.get("dataset")
        if not file or not file.filename.lower().endswith(".csv"):
            flash("Please upload a CSV file.")
            return redirect(url_for("upload"))
        try:
            import time
            start_time = time.time()
            required_columns = (
                ["Time"] +
                [f"V{i}" for i in range(1, 29)] +
                ["Amount"]
            )
            df = pd.read_csv(
                file,
                usecols=lambda col: col in required_columns
            )

            if df.empty:
                flash("CSV file is empty.")
                return redirect(url_for("upload"))
            if not all(col in df.columns for col in required_columns):
                flash("Invalid CSV columns. Please upload the correct dataset.")
                return redirect(url_for("upload"))
            X = df[required_columns]
            X = X.apply(pd.to_numeric, errors="coerce")
            X = X.replace([np.inf, -np.inf], np.nan).fillna(0)
            X_array = X.to_numpy(dtype=np.float64)
            scaled = scaler.transform(X_array)
            if hasattr(model, "predict_proba"):
                probabilities = model.predict_proba(scaled)
                predictions = model.classes_[np.argmax(probabilities, axis=1)]
                fraud_index = np.where(model.classes_ == 1)[0]
                if len(fraud_index):
                    risks = probabilities[:, fraud_index[0]]
                else:
                    risks = np.zeros(len(predictions))
            else:
                predictions = model.predict(scaled)
                risks = predictions.astype(float)
            try:
                anomaly = anomaly_model.predict(scaled)

            except Exception:
                anomaly = np.ones(len(predictions))
            amounts = X_array[:, -1]

            labels = np.where(
                predictions == 1, "Fraud", "Genuine"
            )

            anomaly_status = np.where(
                anomaly == -1, "Anomaly", "Normal"
            )
            batch_size = 30000
            total_records = len(predictions)
            user_id = session["user_id"]

            query = """
                INSERT INTO transactions
                (amount, prediction, risk_score, user_id, anomaly_status)
                VALUES (%s, %s, %s, %s, %s)
            """
            for start in range(0, total_records, batch_size):
                end = min(start + batch_size, total_records)
                batch = [(float(amounts[i]),str(labels[i]),float(risks[i]),user_id,str(anomaly_status[i]))for i in range(start, end)]
                query_db(query,batch,fetch=False,many=True)

            log_activity("Uploaded and analyzed " + file.filename)

            print("Total processing time:",round(time.time() - start_time, 2), "seconds")
            flash(f"Successfully analyzed and saved {total_records} transactions!")
            return redirect(url_for("transactions"))
        except Exception as e:
            flash("Dataset processing failed: " + str(e))
    return render_template("upload.html")
@app.route("/profile",methods=["GET","POST"])
@roles_required("User")
def profile():
    if request.method=="POST":
        name=request.form.get("username","").strip()
        if name:
            query_db("UPDATE users SET username=%s WHERE user_id=%s",(name,session["user_id"]),fetch=False)
            session["username"]=name
            flash("Profile updated.")
    row=query_db("SELECT user_id,username,email,role FROM users WHERE user_id=%s",(session["user_id"],))[0]
    return render_template("profile.html",user=row)
@app.route("/admin/activities")
@roles_required("Admin")
def activities():
    rows=query_db("SELECT log_id,user_id,activity,created_at FROM activity_logs ORDER BY log_id DESC")
    return render_template("table.html",page_title="System Activities",headers=["ID","User ID","Activity","Date"],rows=rows,kind="plain")

if __name__=="__main__":
    ensure_tables()
    app.run(debug=True)
