from flask import Flask, render_template, request, redirect, url_for, session, flash, make_response
from werkzeug.security import generate_password_hash, check_password_hash
from backend.database import get_db_connection
from functools import wraps
import pandas as pd
import numpy as np
import joblib, os, io, csv
from datetime import datetime


app = Flask(__name__, template_folder="Frontend/templates", static_folder="Frontend/static")
app.secret_key = os.environ.get("SECRET_KEY", "change-this-creditguard-secret")

import os
import joblib

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_DIR = os.path.join(BASE_DIR, "Models")

model = joblib.load(os.path.join(MODEL_DIR, "best_model.pkl"))
scaler = joblib.load(os.path.join(MODEL_DIR, "fraud_scaler.pkl"))
anomaly_model = joblib.load(os.path.join(MODEL_DIR, "anomaly_model.pkl"))

print("Model:", type(model).__name__)
print("Model classes:", model.classes_)
print("Model features:", model.n_features_in_)
print("Scaler features:", scaler.n_features_in_)
print("Anomaly features:", anomaly_model.n_features_in_)

def query_db(sql, params=(), fetch=True):
    con = get_db_connection()
    cur = con.cursor()
    try:
        cur.execute(sql, params)
        if fetch:
            return cur.fetchall()
        con.commit()
        return cur.rowcount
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
    return {"Admin":"admin_dashboard", "Analyst":"analyst_dashboard", "User":"user_dashboard"}.get(role, "login")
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

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method=="POST":
        user=query_db("SELECT * FROM users WHERE email=%s",(request.form.get("email","").lower(),))
        if not user or not check_password_hash(user[0][3],request.form.get("password","")):
            flash("Invalid email or password.")
        else:
            u=user[0]
            session.clear()
            session.update(user_id=u[0], username=u[1], role=str(u[4]).capitalize())
            log_activity("Logged in")
            return redirect(url_for(role_home()))
    return render_template("login.html")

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
    users=query_db("SELECT COUNT(*) FROM users")[0][0]
    total=query_db("SELECT COUNT(*) FROM transactions")[0][0]
    fraud=query_db("SELECT COUNT(*) FROM transactions WHERE LOWER(prediction) LIKE '%fraud%' OR prediction='1'")[0][0]
    alerts=query_db("SELECT COUNT(*) FROM fraud_alerts")[0][0]
    rows=query_db("SELECT transaction_id,user_id,amount,prediction,risk_score,created_at FROM transactions ORDER BY transaction_id DESC LIMIT 10")
    logs=query_db("SELECT log_id,user_id,activity,created_at FROM activity_logs ORDER BY log_id DESC LIMIT 8")
    return render_template("dashboard.html", page_title="Admin Dashboard", dashboard_role="Admin",
        stats=[("Users",users,"grey"),("Transactions",total,"grey"),("Fraud Cases",fraud,"red"),("Alerts",alerts,"green")],
        transactions=rows, logs=logs)

@app.route("/analyst/dashboard")
@roles_required("Analyst")
def analyst_dashboard():
    total=query_db("SELECT COUNT(*) FROM transactions")[0][0]
    fraud=query_db("SELECT COUNT(*) FROM transactions WHERE LOWER(prediction) LIKE '%fraud%' OR prediction='1'")[0][0]
    rows=query_db("SELECT transaction_id,user_id,amount,prediction,risk_score,created_at FROM transactions ORDER BY transaction_id DESC LIMIT 10")
    return render_template("dashboard.html", page_title="Analyst Dashboard", dashboard_role="Analyst",
        stats=[("Transactions",total,"grey"),("Fraud Cases",fraud,"red")],transactions=rows,logs=[])

@app.route("/user/dashboard")
@roles_required("User")
def user_dashboard():
    total=query_db("SELECT COUNT(*) FROM transactions WHERE user_id=%s",(session["user_id"],))[0][0]
    fraud=query_db("SELECT COUNT(*) FROM transactions WHERE user_id=%s AND (LOWER(prediction) LIKE '%fraud%' OR prediction='1')",(session["user_id"],))[0][0]
    rows=query_db("SELECT transaction_id,user_id,amount,prediction,risk_score,created_at FROM transactions WHERE user_id=%s ORDER BY transaction_id DESC LIMIT 10",(session["user_id"],))
    return render_template("dashboard.html",page_title="My Dashboard",dashboard_role="User",
        stats=[("My Transactions",total,"grey"),("My Fraud Alerts",fraud,"red")],transactions=rows,logs=[])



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

def get_transactions(mine=False):
    sql="SELECT transaction_id,user_id,amount,prediction,risk_score,created_at FROM transactions"
    params=()
    if mine: sql+=" WHERE user_id=%s"; params=(session["user_id"],)
    sql+=" ORDER BY transaction_id DESC"
    return query_db(sql,params)

@app.route("/transactions")
@login_required
def transactions():
    mine=session["role"]=="User"
    return render_template("table.html",page_title="My Transactions" if mine else "All Transactions",
        headers=["ID","User ID","Amount","Prediction","Risk Score","Created"],rows=get_transactions(mine),kind="transactions")

@app.route("/fraud")
@login_required
def fraud():
    mine=session["role"]=="User"
    sql="SELECT transaction_id,user_id,amount,prediction,risk_score,created_at FROM transactions WHERE (LOWER(prediction) LIKE '%fraud%' OR prediction='1')"
    params=()
    if mine: sql+=" AND user_id=%s"; params=(session["user_id"],)
    sql+=" ORDER BY transaction_id DESC"
    rows=query_db(sql,params)
    return render_template("table.html",page_title="Fraud Investigation" if session["role"]=="Analyst" else "Fraud Transactions",
        headers=["ID","User ID","Amount","Prediction","Risk Score","Created"],rows=rows,kind="transactions")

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
    mine=session["role"]=="User"
    if mine:
        total=query_db("SELECT COUNT(*) FROM transactions WHERE user_id=%s",(session["user_id"],))[0][0]
        fraud=query_db("SELECT COUNT(*) FROM transactions WHERE user_id=%s AND (LOWER(prediction) LIKE '%fraud%' OR prediction='1')",(session["user_id"],))[0][0]
    else:
        total=query_db("SELECT COUNT(*) FROM transactions")[0][0]
        fraud=query_db("SELECT COUNT(*) FROM transactions WHERE LOWER(prediction) LIKE '%fraud%' OR prediction='1'")[0][0]
    return render_template("analytics.html",total=total,fraud=fraud,genuine=max(total-fraud,0),rate=round(fraud*100/total,2) if total else 0)

@app.route("/reports")
@login_required
def reports():
    return render_template("reports.html")

@app.route("/reports/csv")
@login_required
def export_csv():
    mine=session["role"]=="User"
    rows=get_transactions(mine)
    output=io.StringIO(); writer=csv.writer(output)
    writer.writerow(["Transaction ID","User ID","Amount","Prediction","Risk Score","Created"])
    writer.writerows(rows)
    resp=make_response(output.getvalue())
    resp.headers["Content-Disposition"]="attachment; filename=creditguard_report.csv"
    resp.headers["Content-Type"]="text/csv"
    return resp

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
@roles_required("Admin","Analyst")
def model_performance():
    return render_template("model_performance.html",features=getattr(model,"n_features_in_",30),
        model_name=type(model).__name__,scaler_features=getattr(scaler,"n_features_in_",30))

@app.route("/upload",methods=["GET","POST"])
@roles_required("Analyst","User")
def upload():
    if request.method=="POST":
        file=request.files.get("dataset")
        if not file or not file.filename.lower().endswith(".csv"):
            flash("Please upload a CSV file.")
            return redirect(url_for("upload"))
        try:
            df=pd.read_csv(file)
            if "Class" in df.columns: df=df.drop(columns=["Class"])
            numeric=df.select_dtypes(include=["number"])
            if numeric.shape[1] != 30:
                flash("CSV must contain 30 numeric model input columns (Time, V1-V28, Amount for the standard dataset).")
                return redirect(url_for("upload"))
            X=numeric.iloc[:,:30].fillna(0)
            scaled=scaler.transform(X)
            predictions=model.predict(scaled)
            try: anomaly=anomaly_model.predict(scaled)
            except Exception: anomaly=[1]*len(predictions)
            for i, pred in enumerate(predictions):
                amount=float(df.iloc[i]["Amount"]) if "Amount" in df.columns else float(X.iloc[i,-1])
                risk=float(model.predict_proba(scaled[i:i+1])[0][1]) if hasattr(model,"predict_proba") else float(pred)
                label="Fraud" if int(pred)==1 else "Genuine"
                query_db("INSERT INTO transactions(amount,prediction,risk_score,user_id,anomaly_status) VALUES(%s,%s,%s,%s,%s)",
                    (amount,label,risk,session["user_id"],"Anomaly" if int(anomaly[i])==-1 else "Normal"),fetch=False)
                if label=="Fraud":
                    tid=query_db("SELECT LAST_INSERT_ID()")[0][0]
                    query_db("INSERT INTO fraud_alerts(transaction_id,user_id,message,status) VALUES(%s,%s,%s,'Pending')",
                        (tid,session["user_id"],"Model detected possible fraud"),fetch=False)
            log_activity("Uploaded and analyzed "+file.filename)
            flash(f"Dataset analyzed: {len(predictions)} transactions saved.")
            return redirect(url_for("transactions"))
        except Exception as e:
            flash("Dataset processing failed: "+str(e))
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
