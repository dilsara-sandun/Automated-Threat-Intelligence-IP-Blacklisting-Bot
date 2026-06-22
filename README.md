# 🛡️ Enterprise Threat Intelligence Bot Daemon

A production-grade Cyber Security Automation tool designed to run as a continuous, self-healing background daemon service. The system dynamically fetches high-confidence malicious infrastructure data from the **AbuseIPDB v2 API** and performs optimized cross-platform database replication into an enterprise-grade **PostgreSQL cluster**.

---

## 🏗️ Architectural Overview & Design Patterns

This solution is engineered to demonstrate core **DevSecOps** and **SOAR (Security Orchestration, Automation, and Response)** principles, focusing on high availability, defensive coding, and cross-platform networking.

+-----------------------------------+|       
 AbuseIPDB v2 API           
 |+-----------------+-----------------+|| 
 HTTPS GET (JSON payload)v+
 Linux WSL2 Environment  ||                                                                     
 ||  +--------------------+      Local Sync     +----------------------+ 
 ||  | Threat Intel Bot   +-------------------->+ Fallback Blocklists  
 |  ||  | (Background Daemon)|                     | (.txt / .json)       |  || 
-----------------------------------------------------------+||
 Encrypted Batch UPSERT (Port 5432) via Custom Firewall Rulev+
 Windows Host Environment                                            
 +-----------------------------------------------------------------+  
 | PostgreSQL Database Cluster (threat_db)                         
 |+----------------------------------------------------------------+
### Key Engineering Features:
* **Native Background Automation Daemon:** Operates on a native infinite runtime structure (`time.sleep()`), eliminating brittle OS-level cron dependencies. The architecture is fully standalone and **100% Docker-ready**.
* **Cross-Boundary Network Engineering:** Implements secure inter-process communication between a **Linux WSL2 container instance** and a native **Windows PostgreSQL engine** bypassing hypervisor isolation securely.
* **Defensive Firewall Remediation:** Includes scoped PowerShell inbound traffic rules allowing targeted routing on standard Postgres pipelines (Port `5432`) without weakening the host's perimeter defense.
* **High-Performance Batch Insertion:** Utilizes transactional chunking via `psycopg2.extras.execute_values` to ingest thousands of threat records in a single thread execution lifecycle.
* **Idempotent Storage Strategy (UPSERT):** Leverages explicit relational constraints (`ON CONFLICT (ip_address) DO UPDATE`) to guarantee data integrity, preventing duplication while refreshing active indicators and target confidence matrices.
* **Fault-Tolerant Fallback System:** Built-in resilience loops that gracefully capture database connection failures (`Connection Refused`), generating structured secondary `.txt` (Firewall ready) and `.json` (SIEM ready) blocks locally so zero threat feeds are lost.

---

## 🛠️ Relational Database Schema

The database table utilizes explicit definitions optimized for quick indexing and high-frequency search lookups during active network mapping:

```sql
CREATE TABLE IF NOT EXISTS malicious_ips (
    id SERIAL PRIMARY KEY,
    ip_address VARCHAR(45) NOT EXISTS UNIQUE, 
    confidence_score INT NOT NULL,
    country_code VARCHAR(10),
    abuse_score INT,
    fetched_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_ip_address ON malicious_ips(ip_address);
```

---

## 🚀 Deployment Instructions

### 1. Prerequisites & Dependencies
Ensure your virtual environment is activated and install the compiled binaries:
```bash
source myenv/bin/activate
pip install requests psycopg2-binary
```

### 2. Environment Variables Configuration
To align with security hardening benchmarks (**OWASP Top 10**), the architecture strictly prohibits hardcoded secrets. Inject variables dynamically before runtime:

```bash
export ABUSEIPDB_API_KEY="your_secret_abuseipdb_api_key"
export DB_HOST="your_wsl_gateway_ip"  # Run: ip route | grep default | awk '{print $3}'
export DB_NAME="threat_db"
export DB_USER="postgres"
export DB_PASSWORD="your_secure_db_password"
export DB_PORT="5432"
```

### 3. Execution
Launch the orchestration bot into execution tracking mode:
```bash
python script.py
```

---

## 📊 System Diagnostics & Logging

All transactions are verified against global logging schemas. High-fidelity log structures append real-time execution flows dynamically to `threat_intel.log` using standard **ISO-8601 UTC** notation:

```text
2026-06-22T23:11:24Z | INFO | threat_intel_bot | Threat Intelligence Bot started.
2026-06-22T23:11:24Z | INFO | threat_intel_bot | Database configuration loaded securely from environment.
2026-06-22T23:11:25Z | INFO | threat_intel_bot | Successfully connected to PostgreSQL database.
2026-06-22T23:11:26Z | INFO | threat_intel_bot | Successfully upserted 1000 malicious IP records.
2026-06-22T23:11:26Z | INFO | threat_intel_bot | PostgreSQL connection closed gracefully.
```
