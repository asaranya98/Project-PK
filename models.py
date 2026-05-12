# ============================================================
# CyberSentinel ICTDS v3.0 — models.py
# Upgraded: 2026-05-10 | Team: Saranya A., Uma M., Thanzim P.
# ============================================================

from flask_sqlalchemy import SQLAlchemy
from datetime import datetime
import json

db = SQLAlchemy()

class User(db.Model):
    __tablename__ = 'users'
    user_id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password = db.Column(db.String(255), nullable=False) # Bcrypt hashed
    created = db.Column(db.DateTime, default=datetime.utcnow)
    
    # Relationships
    logs = db.relationship('Log', backref='user', lazy=True)
    incidents = db.relationship('Incident', backref='creator', lazy=True, foreign_keys='Incident.created_by')
    preferences = db.relationship('UserPreference', backref='user', uselist=False)

class Log(db.Model):
    __tablename__ = 'logs'
    log_id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.user_id'))
    filename = db.Column(db.String(255))
    traffic_data = db.Column(db.Text) # JSON string
    prediction = db.Column(db.String(50))
    confidence = db.Column(db.Float)
    severity = db.Column(db.String(20))
    is_threat = db.Column(db.Integer, default=0)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    shap_explanation = db.Column(db.Text) # JSON string of SHAP values
    is_false_positive = db.Column(db.Boolean, default=False)

class Incident(db.Model):
    __tablename__ = 'incidents'
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(255), nullable=False)
    description = db.Column(db.Text)
    severity = db.Column(db.String(20)) # Critical, High, Medium, Low
    status = db.Column(db.String(50), default='open') # open, investigating, resolved
    created_by = db.Column(db.Integer, db.ForeignKey('users.user_id'))
    assigned_to = db.Column(db.Integer, db.ForeignKey('users.user_id'), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    resolved_at = db.Column(db.DateTime, nullable=True)
    related_log_ids = db.Column(db.Text) # JSON array [1, 2, 3]
    notes = db.Column(db.Text)

class IOCLibrary(db.Model):
    __tablename__ = 'ioc_library'
    id = db.Column(db.Integer, primary_key=True)
    indicator_type = db.Column(db.String(50)) # ip, hash, domain
    value = db.Column(db.String(255), unique=True, nullable=False)
    description = db.Column(db.Text)
    source = db.Column(db.String(100))
    severity = db.Column(db.String(20))
    added_by = db.Column(db.Integer, db.ForeignKey('users.user_id'))
    added_at = db.Column(db.DateTime, default=datetime.utcnow)
    is_active = db.Column(db.Boolean, default=True)

class Case(db.Model):
    __tablename__ = 'cases'
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(255), nullable=False)
    analyst_id = db.Column(db.Integer, db.ForeignKey('users.user_id'))
    status = db.Column(db.String(50), default='active')
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    log_ids = db.Column(db.Text) # JSON array
    notes = db.Column(db.Text)
    ioc_ids = db.Column(db.Text) # JSON array

class ModelVersion(db.Model):
    __tablename__ = 'model_versions'
    id = db.Column(db.Integer, primary_key=True)
    version_tag = db.Column(db.String(50), unique=True)
    dataset_type = db.Column(db.String(50))
    accuracy = db.Column(db.Float)
    f1_score = db.Column(db.Float)
    trained_at = db.Column(db.DateTime, default=datetime.utcnow)
    trained_by = db.Column(db.Integer, db.ForeignKey('users.user_id'))
    model_path = db.Column(db.String(255))
    is_active = db.Column(db.Boolean, default=False)
    notes = db.Column(db.Text)

class AuditLog(db.Model):
    __tablename__ = 'audit_log'
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, nullable=True)
    username = db.Column(db.String(80))
    action = db.Column(db.String(100))
    detail = db.Column(db.Text)
    ip_address = db.Column(db.String(45))
    user_agent = db.Column(db.String(255))
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    status = db.Column(db.String(20)) # success, fail

class Notification(db.Model):
    __tablename__ = 'notifications'
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.user_id'))
    title = db.Column(db.String(255))
    message = db.Column(db.Text)
    type = db.Column(db.String(20)) # info, warn, critical
    is_read = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    link = db.Column(db.String(255))

class AlertRule(db.Model):
    __tablename__ = 'alert_rules'
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100))
    condition_type = db.Column(db.String(50)) # threshold_count, specific_threat
    threshold = db.Column(db.Integer)
    time_window_mins = db.Column(db.Integer)
    channels = db.Column(db.Text) # JSON: ["email", "slack"]
    created_by = db.Column(db.Integer, db.ForeignKey('users.user_id'))
    is_active = db.Column(db.Boolean, default=True)

class ScheduledReport(db.Model):
    __tablename__ = 'scheduled_reports'
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.user_id'))
    frequency = db.Column(db.String(20)) # daily, weekly, monthly
    format = db.Column(db.String(10)) # pdf, excel, csv
    email = db.Column(db.String(120))
    last_sent = db.Column(db.DateTime, nullable=True)
    next_send = db.Column(db.DateTime)
    is_active = db.Column(db.Boolean, default=True)

class UserPreference(db.Model):
    __tablename__ = 'user_preferences'
    user_id = db.Column(db.Integer, db.ForeignKey('users.user_id'), primary_key=True)
    theme = db.Column(db.String(10), default='light')
    sidebar_collapsed = db.Column(db.Boolean, default=False)
    dashboard_layout = db.Column(db.Text) # JSON
    notifications_enabled = db.Column(db.Boolean, default=True)
    timezone = db.Column(db.String(50), default='UTC')
    date_format = db.Column(db.String(20), default='YYYY-MM-DD HH:mm')

class IPReputation(db.Model):
    __tablename__ = 'ip_reputation'
    ip_address = db.Column(db.String(45), primary_key=True)
    abuse_score = db.Column(db.Integer)
    domain = db.Column(db.String(255))
    organization = db.Column(db.String(255))
    last_checked = db.Column(db.DateTime, default=datetime.utcnow)
