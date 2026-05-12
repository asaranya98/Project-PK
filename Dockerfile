# ============================================================
# CyberSentinel ICTDS v3.0 — Dockerfile
# Upgraded: 2026-05-10 | Team: Saranya A., Uma M., Thanzim P.
# ============================================================

FROM python:3.11-slim

# Install system dependencies
RUN apt-get update && apt-get install -y \
    libpcap-dev \
    gcc \
    libffi-dev \
    libssl-dev \
    git \
    && rm -rf /var/lib/apt/lists/*

# Set working directory
WORKDIR /app

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY . .

# Create necessary directories
RUN mkdir -p data/uploads data/cicids model instance

# Expose port
EXPOSE 5001

# Command is handled by docker-compose
CMD ["python", "app.py"]
