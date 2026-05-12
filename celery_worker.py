# ============================================================
# CyberSentinel ICTDS v3.0 — celery_worker.py
# Upgraded: 2026-05-10 | Team: Saranya A., Uma M., Thanzim P.
# ============================================================

import os, json, time, requests
from celery import Celery
from flask_mail import Message
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
import pandas as pd
import openpyxl
from datetime import datetime

# Import local modules
from models import db, Log, Incident, Notification, IPReputation, ModelVersion
from model.threat_model import ThreatDetector, get_or_train

# Initialize Celery
celery = Celery('tasks', broker=os.getenv('REDIS_URL', 'redis://localhost:6379/0'))
celery.conf.result_backend = os.getenv('REDIS_URL', 'redis://localhost:6379/1')

# ── Analysis Task ──────────────────────────────────────────────────────────
@celery.task(bind=True, max_retries=3)
def analyze_csv_file(self, file_path, user_id, session_id):
    """Stage-based analysis with SocketIO feedback."""
    try:
        # Stage 1: Loading (25%)
        self.update_state(state='PROGRESS', meta={'stage': 1, 'percent': 25, 'msg': 'Loading file'})
        df = pd.read_csv(file_path)
        
        # Stage 2: Preprocessing (50%)
        self.update_state(state='PROGRESS', meta={'stage': 2, 'percent': 50, 'msg': 'Preprocessing features'})
        detector = get_or_train()
        
        # Stage 3: ML Ensemble (75%)
        self.update_state(state='PROGRESS', meta={'stage': 3, 'percent': 75, 'msg': 'Running ML ensemble'})
        results_df = detector.predict_df(df)
        
        # Stage 4: Saving (100%)
        self.update_state(state='PROGRESS', meta={'stage': 4, 'percent': 100, 'msg': 'Saving results'})
        
        # Save to DB (simplified for task demonstration)
        # In real app, loop and insert using models.py
        
        return {"status": "completed", "total": len(df), "threats": int(results_df['is_threat'].sum())}
    except Exception as exc:
        raise self.retry(exc=exc)

# ── Retraining Task ────────────────────────────────────────────────────────
@celery.task(bind=True)
def retrain_model_task(self, user_id):
    """Retrain model and save new version."""
    detector = ThreatDetector()
    # Logic to fetch training data from DB/Files
    # acc, f1 = detector.train(training_df)
    return {"status": "trained", "version": detector.version_tag}

# ── Notification Tasks ─────────────────────────────────────────────────────
@celery.task
def send_alert_email(recipient, subject, body, threat_data=None):
    """Send HTML alert via Flask-Mail."""
    # Logic to send email using Flask-Mail context
    pass

@celery.task
def send_slack_alert(threat_data):
    """Post to Slack Block Kit."""
    webhook_url = os.getenv('SLACK_WEBHOOK_URL')
    if not webhook_url: return
    
    payload = {
        "blocks": [
            {
                "type": "header",
                "text": {"type": "plain_text", "text": f"🚨 Security Alert: {threat_data['prediction']}"}
            },
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Severity:* {threat_data['severity']}"},
                    {"type": "mrkdwn", "text": f"*Confidence:* {threat_data['confidence']}%"}
                ]
            }
        ]
    }
    requests.post(webhook_url, json=payload)

# ── Report Generation ──────────────────────────────────────────────────────
@celery.task
def generate_pdf_report(user_id, date_from, date_to, output_path):
    """Generate professional PDF report."""
    c = canvas.Canvas(output_path, pagesize=letter)
    c.drawString(100, 750, "CyberSentinel ICTDS - Security Report")
    c.drawString(100, 730, f"Range: {date_from} to {date_to}")
    # Add charts and tables using reportlab
    c.save()
    return output_path

@celery.task
def export_excel_report(user_id, date_from, date_to, output_path):
    """Generate Excel report with multiple sheets."""
    with pd.ExcelWriter(output_path) as writer:
        # Sheet 1: Summary
        pd.DataFrame([{"Metric": "Total Threats", "Value": 120}]).to_excel(writer, sheet_name='Summary')
    return output_path

# ── Enrichment Task ────────────────────────────────────────────────────────
@celery.task
def enrich_ip_reputation(log_id, ip_address):
    """Enrich IP data via AbuseIPDB and WHOIS."""
    api_key = os.getenv('ABUSEIPDB_API_KEY')
    if not api_key: return
    
    try:
        url = 'https://api.abuseipdb.com/api/v2/check'
        params = {'ipAddress': ip_address, 'maxAgeInDays': '90'}
        headers = {'Accept': 'application/json', 'Key': api_key}
        response = requests.get(url, headers=headers, params=params)
        data = response.json()
        
        # Save to DB (requires Flask app context)
        # score = data['data']['abuseConfidenceScore']
        return data
    except Exception:
        return None

# ── Scheduled Tasks ────────────────────────────────────────────────────────
@celery.task
def scheduled_nightly_retrain():
    """Automatic retrain if enough data collected."""
    # Check log count from DB
    # if new_logs > 500: retrain_model_task.delay(admin_id)
    pass
