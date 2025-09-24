# ThreatGuard - AI-Powered Threat Detection SaaS

An end-to-end threat detection system that combines rule-based analysis with machine learning to identify suspicious login activities from CSV logs.

## 🚀 Features

- **Rule-Based Detection**: Brute-force attacks, burst detection, unusual IP addresses, suspicious usernames
- **ML Anomaly Detection**: IsolationForest model for advanced threat identification
- **REST API**: Flask-based API with `/detect` endpoint for CSV uploads and JSON processing
- **React Dashboard**: Modern UI with real-time visualization and threat analysis
- **Risk Scoring**: 0-100 scale combining rule-based and ML scores
- **Docker Support**: Containerized deployment with docker-compose
- **CI/CD Pipeline**: Automated testing and deployment with GitHub Actions

## 📋 Prerequisites

- Python 3.10+
- Node.js 18+
- Docker & docker-compose (optional)

## 🛠️ Setup & Installation

### 1. Clone Repository

```bash
git clone <repository-url>
cd ai-threat-detection
