# CyberSentinel ICTDS v3.0

**Intelligent Cyber Threat Detection System — Production-Grade Security Platform**

CyberSentinel ICTDS v3.0 is a complete overhaul of the original IDS system, transformed into a modern, real-time security operations platform. It combines an advanced machine learning ensemble with a professional light-themed SOC interface.

## 🚀 Key Features (v3.0)

- **ML Ensemble v3.0**: Voting classifier combining Random Forest, GBT, XGBoost, and LightGBM with SMOTE balancing.
- **SHAP Explainability**: "Why did the model pick this?" — Transparent reasoning for every detection.
- **Incident Response**: Full Kanban-style incident lifecycle management with sortable boards.
- **Live Packet Capture**: Integrated Scapy-based sniffer for real-time network monitoring and classification.
- **AI Analyst**: Anthropic Claude-powered SOC assistant for data summarization and threat investigation.
- **Background Pipeline**: Celery/Redis architecture for non-blocking analysis and automated reporting.
- **Production Security**: JWT API protection, Bcrypt password hashing, and Rate Limiting.

## 🛠 Tech Stack

- **Backend**: Python 3.11, Flask 3.x, SQLAlchemy, Celery, Redis
- **Frontend**: Vanilla JS, Socket.IO, Chart.js 4, D3.js, Bootstrap 5.3
- **Intelligence**: Scikit-Learn, XGBoost, SHAP, Scapy, Anthropic API
- **Reporting**: ReportLab, OpenPyXL

## 📦 Quick Start (Docker)

1. Clone the repository.
2. Create your `.env` file based on `.env.example`.
3. Run the platform:
   ```bash
   docker-compose up --build
   ```
4. Access the dashboard at `http://localhost:5001`.

## 🧑‍💻 Development Setup

1. Create a virtual environment:
   ```bash
   python -m venv venv
   source venv/bin/activate  # venv\Scripts\activate on Windows
   ```
2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
3. Run the application:
   ```bash
   python app.py
   ```
4. Start the worker (in another terminal):
   ```bash
   celery -A celery_worker worker --loglevel=info
   ```

## 🔒 Security Posture

ICTDS v3.0 implements industry-standard security headers, CSRF protection on all forms, and a comprehensive audit logging system that tracks every analyst action.

---
**Maintained by**: Saranya A., Uma M., Thanzim P.
**Last Updated**: 2026-05-10
