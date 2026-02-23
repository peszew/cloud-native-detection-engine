# Cloud-Native Detection & Response Engine

> **An end-to-end threat detection pipeline — from honeypot ingestion to ML-powered classification and automated incident response.**

Built as a proof-of-concept that mirrors the core challenges of enterprise-scale payment security: real-time data ingestion, anomaly classification, and automated response — the same pipeline patterns used by financial institutions to protect billions of transactions daily.

---

## Architecture

```
+------------------+     +--------------------------+     +------------------+
|   Honeypot       |---->|  Detection Engine        |---->|  Slack Alert     |
|  SSH  (2222)     |     |  Log Watcher (watchdog)  |     |  (direct)        |
|  HTTP (8080)     |     |  Feature Extractor       |     +------------------+
|  JSON Logging    |     |  ML Classifier (LR)      |
+------------------+     |  SQLite Storage          |---->|  n8n Webhook     |
                         +----------+---------------+     |  VirusTotal      |
                                    |                     |  AbuseIPDB       |
                         +----------v---------------+     +------------------+
                         |  SOC Dashboard           |
                         |  FastAPI + Chart.js      |
                         |  Real-time Event Feed    |
                         |  Severity Analytics      |
                         +--------------------------+
```

### Data Flow

1. **Ingest** — A Python honeypot listens on decoy SSH/HTTP ports, logging every connection as structured JSON.
2. **Detect** — A `watchdog`-based watcher tails logs in real-time, extracts 11 behavioural features, and feeds them to a Logistic Regression classifier.
3. **Classify** — Events are labelled as `Benign`, `Bot/Scanner`, or `Targeted Attack` with a confidence score.
4. **Respond** — MEDIUM/HIGH-severity detections trigger two parallel actions: a formatted Slack alert (sent directly from the detection engine) and an n8n webhook for IP enrichment via VirusTotal & AbuseIPDB.
5. **Visualize** — All detections are stored in SQLite and surfaced on a dark-themed SOC dashboard.

---

## Why This Matters for Payment Security

This project directly demonstrates the operational patterns behind enterprise fraud detection:

| This PoC | Enterprise Equivalent |
|---|---|
| Honeypot ingesting SSH/HTTP probes | Transaction gateway ingesting card-present/card-not-present events |
| ML classifier scoring connection behaviour | Real-time fraud scoring engine evaluating transaction risk |
| Feature extraction (rate, duration, geo) | Feature engineering on transaction velocity, merchant category, geolocation |
| n8n automated enrichment + alerting | SOAR playbooks for automated case creation and analyst notification |
| SOC Dashboard with severity triage | Payment operations centre with real-time risk monitoring |

The same Logistic Regression approach used here scales to millions of events/day when backed by Kafka + Spark — this PoC proves the concept at an approachable scale.

---

## Quick Start

### Prerequisites

- Docker & Docker Compose
- (Optional) Python 3.11+ for local development

### 1. Clone & Configure

```bash
git clone https://github.com/peszew/cloud-native-detection-engine.git
cd cloud-native-detection-engine
cp .env.example .env
# Edit .env with your API keys
```

### 2. Launch

```bash
docker compose up --build -d
```

### 3. Trigger Events

```bash
# SSH probe (will be logged and classified)
ssh -o StrictHostKeyChecking=no root@localhost -p 2222

# HTTP probe
curl http://localhost:8080/admin
curl http://localhost:8080/.env
```

### 4. View Results

| Service | URL |
|---|---|
| SOC Dashboard | [http://localhost:3000](http://localhost:3000) |
| n8n Workflows | [http://localhost:5678](http://localhost:5678) |

---

## ML Model

### Approach

The classifier uses **Logistic Regression** (`multi_class='multinomial'`, `solver='lbfgs'`) — the same model family commonly applied to anomaly detection problems. The architecture is deliberately kept interpretable, because in security operations, **explainability matters** as much as accuracy.

### Feature Set (11 features)

| Feature | Description | Security Signal |
|---|---|---|
| `login_attempts_5m` | Auth attempts per IP / 5 min | Brute-force indicator |
| `unique_usernames_5m` | Distinct usernames per IP | Credential-stuffing |
| `session_duration_s` | Session length | Bots ~0s, humans >5s |
| `commands_count` | Post-auth commands issued | Recon depth |
| `is_common_password` | Top-1000 password match | Bot automation signal |
| `hour_of_day` | UTC hour of connection | Campaign timing |
| `is_high_risk_country` | GeoIP high-risk flag | Origin risk |
| `port_category` | Target service encoding | Service targeting |
| `protocol_code` | SSH/HTTP encoding | Attack vector |
| `bytes_sent` | Data exfiltration volume | C2 beaconing |
| `request_rate_1m` | Connections per minute | Volumetric scanning |

### Training

```bash
cd ml_training
pip install -r requirements.txt
python train_model.py --samples 5000
```

The training script generates synthetic data matching real honeypot distributions, trains the pipeline, and exports:
- `detection_engine/models/lr_model.joblib` — serialised model
- `detection_engine/models/lr_model.metrics.json` — classification report + CV scores

---

## n8n Automation Workflow

The incident response workflow can be imported directly into n8n:

**File**: `n8n/workflows/detection_response.json`

**Pipeline**: `Webhook -> [VirusTotal + AbuseIPDB] -> Merge -> Slack Alert`

> Note: Slack alerts are also sent directly from the detection engine via Python (reliable, no n8n dependency). The n8n workflow handles IP enrichment in parallel.

### Setup

1. Open n8n at `http://localhost:5678`
2. Import `detection_response.json`
3. Update the Slack Alert node URL to your webhook URL
4. Activate the workflow

---

## Testing

```bash
pip install -r detection_engine/requirements.txt -r tests/requirements.txt
pytest tests/ -v --tb=short
```

| Test File | Coverage |
|---|---|
| `test_feature_extractor.py` | Feature vector shape, common-password detection, encoding, edge cases |
| `test_classifier.py` | Output schema, confidence range, severity mapping, heuristic logic |
| `test_alert_dispatcher.py` | Successful dispatch, retry logic, payload structure |

---

## Project Structure

```
├── honeypot/               # SSH + HTTP honeypot (asyncio)
├── detection_engine/       # ML classifier + log watcher
│   ├── models/             # Serialised Logistic Regression model
│   └── data/               # Common passwords list
├── ml_training/            # Training script + synthetic data generator
├── n8n/workflows/          # Importable n8n workflow JSON
├── dashboard/              # FastAPI SOC dashboard
├── tests/                  # pytest test suite
├── docker-compose.yml      # One-command orchestration
└── .env.example            # API key template
```

---

## Scalability Considerations

This PoC is designed to be horizontally scalable. In a production environment:

- **Log transport** — Replace shared volumes with **Apache Kafka** for distributed streaming
- **ML serving** — Deploy model via **MLflow** or **TensorFlow Serving** behind a load balancer
- **Storage** — Migrate from SQLite to **Elasticsearch** for full-text search and aggregation
- **Orchestration** — Deploy on **Kubernetes** with auto-scaling detection engine pods
- **Monitoring** — Add **Prometheus + Grafana** for infrastructure observability

---

## About the Author

**Piotr** — ICT & Cybersecurity graduate student at **Universitat Politecnica de Valencia (UPV)** and **Warsaw University of Technology**.

- AML Analyst at Bank Pekao S.A. — financial data anomaly detection
- IoT Security — Secure LoRaWAN/MQTT communication research
- ML for Security — Logistic Regression for anomaly/threat classification
- Automation — Proficient in n8n for agentic security workflows

---

## License

MIT License — see [LICENSE](LICENSE) for details.
