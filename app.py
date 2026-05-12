# ============================================================
# CyberSentinel ICTDS v3.0 — app.py
# Upgraded: 2026-05-10 | Team: Saranya A., Uma M., Thanzim P.
# ============================================================

import os, json, time, hashlib, io, csv
from datetime import datetime, timedelta
from functools import wraps

# Flask Core & Extensions
from flask import (Flask, render_template, request, redirect, 
                   url_for, session, flash, jsonify, send_file, Response)
from flask_socketio import SocketIO, emit
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_jwt_extended import (JWTManager, create_access_token, 
                                jwt_required, get_jwt_identity)
from flask_bcrypt import Bcrypt
from flask_mail import Mail, Message
from flask_wtf.csrf import CSRFProtect

# Database & Models
from models import (db, User, Log, Incident, IOCLibrary, Case, 
                    ModelVersion, AuditLog, Notification, AlertRule, 
                    ScheduledReport, UserPreference, IPReputation)

# ML & Background
from model.threat_model import get_or_train, ThreatDetector
from celery_worker import celery

# Load environment variables
from dotenv import load_dotenv
load_dotenv()

# ── App Initialization ─────────────────────────────────────────────────────
app = Flask(__name__)
app.config.from_mapping(
    SECRET_KEY=os.getenv('FLASK_SECRET_KEY', 'dev-secret'),
    SQLALCHEMY_DATABASE_URI=os.getenv('DATABASE_URL', 'sqlite:///ictds.db'),
    SQLALCHEMY_TRACK_MODIFICATIONS=False,
    JWT_SECRET_KEY=os.getenv('JWT_SECRET_KEY', 'jwt-dev-secret'),
    MAIL_SERVER=os.getenv('MAIL_SERVER', 'smtp.gmail.com'),
    MAIL_PORT=int(os.getenv('MAIL_PORT', 587)),
    MAIL_USE_TLS=True,
    MAIL_USERNAME=os.getenv('MAIL_USERNAME'),
    MAIL_PASSWORD=os.getenv('MAIL_PASSWORD')
)

# Extensions setup
db.init_app(app)
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='eventlet')
bcrypt = Bcrypt(app)
jwt = JWTManager(app)
mail = Mail(app)
csrf = CSRFProtect(app)
csrf.exempt("/api/*") # API uses JWT

# Rate Limiting (Redis-backed in production)
limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"],
    storage_uri=os.getenv('REDIS_URL', 'memory://')
)

# ── Context Processors ─────────────────────────────────────────────────────
@app.context_processor
def inject_global_vars():
    """Inject common variables into all templates."""
    unread_notifications = 0
    if 'user_id' in session:
        unread_notifications = Notification.query.filter_by(user_id=session['user_id'], is_read=False).count()
    return {
        'now': datetime.utcnow(),
        'unread_count': unread_notifications,
        'app_version': '3.0.0-prod'
    }

# ── Security & Audit Helpers ───────────────────────────────────────────────
def audit_log(action):
    """Decorator to log user actions to DB."""
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            result = f(*args, **kwargs)
            try:
                user_id = session.get('user_id')
                username = session.get('username', 'anonymous')
                status = 'success'
                if isinstance(result, tuple) and len(result) > 1 and result[1] >= 400:
                    status = 'fail'
                
                log = AuditLog(
                    user_id=user_id,
                    username=username,
                    action=action,
                    ip_address=request.remote_addr,
                    user_agent=request.user_agent.string,
                    status=status
                )
                db.session.add(log)
                db.session.commit()
            except Exception:
                pass
            return result
        return decorated_function
    return decorator

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash("Please log in to access this page.", "warning")
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

# ── Routes: Authentication ─────────────────────────────────────────────────
@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute")
@audit_log("login_attempt")
def login():
    if request.method == "POST":
        uname = request.form.get("username", "").strip()
        pw = request.form.get("password", "")
        user = User.query.filter_by(username=uname).first()
        
        if user and bcrypt.check_password_hash(user.password, pw):
            session['user_id'] = user.user_id
            session['username'] = user.username
            flash(f"Welcome back, {user.username}!", "success")
            return redirect(url_for('dashboard'))
        
        flash("Invalid username or password.", "danger")
    return render_template("login.html")

@app.route("/register", methods=["GET", "POST"])
@limiter.limit("3 per minute")
@audit_log("registration")
def register():
    if request.method == "POST":
        uname = request.form.get("username", "").strip()
        pw = request.form.get("password", "")
        
        if User.query.filter_by(username=uname).first():
            flash("Username already exists.", "danger")
            return redirect(url_for('register'))
            
        hashed_pw = bcrypt.generate_password_hash(pw).decode('utf-8')
        new_user = User(username=uname, password=hashed_pw)
        db.session.add(new_user)
        db.session.commit()
        
        # Initialize default preferences
        prefs = UserPreference(user_id=new_user.user_id)
        db.session.add(prefs)
        db.session.commit()
        
        flash("Account created! Please log in.", "success")
        return redirect(url_for('login'))
    return render_template("register.html")

@app.route("/logout")
@audit_log("logout")
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for('login'))

# ── Routes: Main Dashboard ─────────────────────────────────────────────────
@app.route("/")
@app.route("/dashboard")
@login_required
def dashboard():
    uid = session['user_id']
    stats = {
        "total": Log.query.filter_by(user_id=uid).count(),
        "threats": Log.query.filter_by(user_id=uid, is_threat=1).count(),
        "critical": Log.query.filter_by(user_id=uid, severity='Critical').count()
    }
    stats["safe"] = stats["total"] - stats["threats"]
    
    recent_logs = Log.query.filter_by(user_id=uid).order_by(Log.timestamp.desc()).limit(20).all()
    open_incidents = Incident.query.filter(Incident.status != 'resolved').limit(5).all()
    
    return render_template("dashboard.html", stats=stats, recent=recent_logs, incidents=open_incidents)

@app.route("/threats")
@login_required
def threats():
    uid = session['user_id']
    # Aggregated stats for the threats page
    by_type = db.session.query(Log.prediction, db.func.count(Log.log_id)).filter_by(user_id=uid, is_threat=1).group_by(Log.prediction).all()
    by_severity = db.session.query(Log.severity, db.func.count(Log.log_id)).filter_by(user_id=uid, is_threat=1).group_by(Log.severity).all()
    
    return render_template("threats.html", by_type=dict(by_type), by_severity=dict(by_severity))

@app.route("/logs")
@login_required
def logs():
    uid = session['user_id']
    all_logs = Log.query.filter_by(user_id=uid).order_by(Log.timestamp.desc()).all()
    return render_template("logs.html", logs=all_logs)

# ── Routes: Analysis ───────────────────────────────────────────────────────
@app.route("/analyse", methods=["GET", "POST"])
@login_required
@audit_log("analysis_upload")
def analyse():
    if request.method == "POST":
        file = request.files.get("csv_file")
        if file and file.filename.endswith(".csv"):
            filename = f"upload_{session['user_id']}_{int(time.time())}.csv"
            path = os.path.join("data", "uploads", filename)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            file.save(path)
            
            # Trigger background task
            from celery_worker import analyze_csv_file
            analyze_csv_file.delay(path, session['user_id'], session.get('sid'))
            
            flash("Analysis started in background. You will be notified when complete.", "info")
            return redirect(url_for('dashboard'))
    return render_template("analyse.html")

# ── Routes: New Production Features (v3.0) ───────────────────────────────

@app.route("/incidents")
@login_required
def incidents():
    incidents_list = Incident.query.order_by(Incident.created_at.desc()).all()
    return render_template("incidents.html", incidents=incidents_list)

@app.route("/incidents/<int:id>")
@login_required
def incident_detail(id):
    incident = Incident.query.get_or_404(id)
    return render_template("incidents_detail.html", incident=incident)

@app.route("/ioc", methods=["GET", "POST"])
@login_required
@audit_log("ioc_manage")
def ioc():
    if request.method == "POST":
        val = request.form.get("value")
        itype = request.form.get("type")
        new_ioc = IOCLibrary(value=val, indicator_type=itype, added_by=session['user_id'])
        db.session.add(new_ioc)
        db.session.commit()
        flash("Indicator added to library.", "success")
        
    iocs = IOCLibrary.query.all()
    return render_template("ioc.html", iocs=iocs)

@app.route("/capture")
@login_required
@audit_log("packet_capture")
def capture():
    return render_template("capture.html")

@app.route("/ai-analyst")
@login_required
def ai_analyst():
    return render_template("ai_analyst.html")

@app.route("/reports")
@login_required
def reports():
    return render_template("reports.html")

@app.route("/admin/models")
@login_required
def admin_models():
    versions = ModelVersion.query.all()
    return render_template("admin/models.html", versions=versions)

@app.route("/admin/health")
@login_required
def admin_health():
    return render_template("admin/health.html")

@app.route("/audit")
@login_required
def audit():
    logs = AuditLog.query.order_by(AuditLog.timestamp.desc()).limit(100).all()
    return render_template("audit.html", logs=logs)

@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    prefs = UserPreference.query.get(session['user_id'])
    if request.method == "POST":
        prefs.theme = request.form.get("theme", "light")
        prefs.notifications_enabled = 'notifications' in request.form
        db.session.commit()
        flash("Settings updated.", "success")
    return render_template("settings.html", prefs=prefs)

# ── API: JWT Protected Endpoints ───────────────────────────────────────────
@app.route("/api/auth/token", methods=["POST"])
@csrf.exempt
def api_auth_token():
    data = request.json
    user = User.query.filter_by(username=data.get('username')).first()
    if user and bcrypt.check_password_hash(user.password, data.get('password')):
        token = create_access_token(identity=user.user_id)
        return jsonify({"status": "ok", "access_token": token})
    return jsonify({"status": "error", "message": "Invalid credentials"}), 401

@app.route("/api/stats")
@jwt_required(optional=True)
def api_stats():
    uid = session.get('user_id') or get_jwt_identity()
    if not uid: return jsonify({"status": "error"}), 401
    
    total = Log.query.filter_by(user_id=uid).count()
    threats = Log.query.filter_by(user_id=uid, is_threat=1).count()
    return jsonify({
        "status": "ok",
        "data": {"total": total, "threats": threats, "safe": total - threats},
        "timestamp": datetime.utcnow().isoformat()
    })

@app.route("/api/threat_timeline")
@login_required
def api_threat_timeline():
    # Return 24h timeline data
    # (Simplified for demo)
    return jsonify({
        "labels": [f"{i}:00" for i in range(24)],
        "threats": [2,5,3,8,12,6,4,5,9,15,22,18,10,8,6,7,9,12,18,25,30,22,15,10],
        "safe": [50,45,40,35,42,48,55,60,65,70,85,90,95,100,95,90,85,80,75,70,65,60,55,50]
    })

@app.route("/retrain", methods=["POST"])
@login_required
@audit_log("model_retrain")
def retrain():
    from celery_worker import retrain_model_task
    task = retrain_model_task.delay(session['user_id'])
    return jsonify({"status": "ok", "task_id": task.id})

@app.route("/sample_csv")
def sample_csv():
    # Return a sample CIC-IDS format CSV
    proxy = io.StringIO()
    writer = csv.writer(proxy)
    # Header: destination_port, flow_duration, ...
    from model.threat_model import CICIDS_FEATURES
    writer.writerow(CICIDS_FEATURES + ["label"])
    # 5 rows of random data
    for _ in range(5):
        row = [0.1] * len(CICIDS_FEATURES) + ["normal"]
        writer.writerow(row)
    
    mem = io.BytesIO()
    mem.write(proxy.getvalue().encode('utf-8'))
    mem.seek(0)
    return send_file(mem, mimetype='text/csv', as_attachment=True, download_name='sample_traffic.csv')

@app.route("/demo")
@login_required
@audit_log("demo_generation")
def demo():
    """Generate demo data for testing."""
    uid = session['user_id']
    # Clear existing logs for this user if needed or just add more
    for _ in range(10):
        l = Log(
            user_id=uid,
            prediction="dos" if _ < 3 else "normal",
            confidence=95.0,
            severity="High" if _ < 3 else "None",
            is_threat=(_ < 3),
            filename="demo_data.csv"
        )
        db.session.add(l)
    db.session.commit()
    flash("Demo data generated.", "success")
    return redirect(url_for('dashboard'))

# ── SocketIO Events ────────────────────────────────────────────────────────
@socketio.on('connect')
def handle_connect():
    if 'user_id' in session:
        print(f"Client connected: {session['username']}")

# ── Boot ───────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    with app.app_context():
        db.create_all()
        # Seed admin user if not exists
        if not User.query.filter_by(username='admin').first():
            admin_pw = bcrypt.generate_password_hash('admin123').decode('utf-8')
            db.session.add(User(username='admin', password=admin_pw))
            db.session.commit()
            
    socketio.run(app, debug=True, host="0.0.0.0", port=5001)