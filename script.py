import json
import logging
import os
import sys
from datetime import datetime, timezone
from time import gmtime
from typing import Any, Dict, List, Tuple

import psycopg2
from psycopg2.extras import execute_values
import requests
from requests.exceptions import ConnectionError, HTTPError, RequestException, Timeout


ABUSEIPDB_API_URL = "https://api.abuseipdb.com/api/v2/blacklist"

API_KEY_ENV_VAR = "ABUSEIPDB_API_KEY"

DB_ENV_VARS = {
    "host": "DB_HOST",
    "dbname": "DB_NAME",
    "user": "DB_USER",
    "password": "DB_PASSWORD",
}

DB_PORT_ENV_VAR = "DB_PORT"
DEFAULT_DB_PORT = 5432

CONFIDENCE_MINIMUM = 100
LIMIT = 1000
REQUEST_TIMEOUT_SECONDS = 30

BLOCKLIST_OUTPUT_FILE = "blocklist.txt"
JSON_REPORT_OUTPUT_FILE = "threat_report.json"
LOG_FILE = "threat_intel.log"


CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS malicious_ips (
    id SERIAL PRIMARY KEY,
    ip_address VARCHAR(45) UNIQUE NOT NULL,
    confidence_score INT,
    country_code VARCHAR(10),
    abuse_score INT,
    fetched_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);
"""

CREATE_INDEX_SQL = """
CREATE INDEX IF NOT EXISTS idx_malicious_ips_ip_address
ON malicious_ips (ip_address);
"""

UPSERT_SQL = """
INSERT INTO malicious_ips (
    ip_address,
    confidence_score,
    country_code,
    abuse_score,
    fetched_at
)
VALUES %s
ON CONFLICT (ip_address)
DO UPDATE SET
    confidence_score = EXCLUDED.confidence_score,
    country_code = EXCLUDED.country_code,
    abuse_score = EXCLUDED.abuse_score,
    fetched_at = CURRENT_TIMESTAMP;
"""


def utc_time_converter(*args: Any) -> Any:
    """Force logging timestamps to UTC."""
    return gmtime(*args)


def configure_logging() -> logging.Logger:
    """Configure logging to STDOUT and threat_intel.log."""
    logger = logging.getLogger("threat_intel_bot")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()

    formatter = logging.Formatter(
        fmt="%(asctime)sZ | %(levelname)s | %(name)s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )
    formatter.converter = utc_time_converter

    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setFormatter(formatter)

    file_handler = logging.FileHandler(LOG_FILE)
    file_handler.setFormatter(formatter)

    logger.addHandler(console_handler)
    logger.addHandler(file_handler)

    return logger


def get_required_env_var(name: str, logger: logging.Logger) -> str:
    """Fetch and validate a required environment variable."""
    value = os.getenv(name)

    if not value or not value.strip():
        logger.error("Required environment variable '%s' is missing or empty.", name)
        raise SystemExit(1)

    return value.strip()


def get_api_key(logger: logging.Logger) -> str:
    """Fetch the AbuseIPDB API key from the environment."""
    api_key = get_required_env_var(API_KEY_ENV_VAR, logger)
    logger.info("AbuseIPDB API key loaded securely from environment.")
    return api_key


def get_db_config(logger: logging.Logger) -> Dict[str, Any]:
    """Fetch PostgreSQL connection configuration from environment variables."""
    config = {
        key: get_required_env_var(env_var, logger)
        for key, env_var in DB_ENV_VARS.items()
    }

    db_port = os.getenv(DB_PORT_ENV_VAR, str(DEFAULT_DB_PORT)).strip()

    try:
        config["port"] = int(db_port)
    except ValueError:
        logger.error("DB_PORT must be a valid integer. Received: %s", db_port)
        raise SystemExit(1)

    logger.info("Database configuration loaded securely from environment.")
    return config


def fetch_abuseipdb_blacklist(api_key: str, logger: logging.Logger) -> Dict[str, Any]:
    """Fetch high-confidence malicious IP data from AbuseIPDB."""
    headers = {
        "Key": api_key,
        "Accept": "application/json",
    }

    params = {
        "confidenceMinimum": CONFIDENCE_MINIMUM,
        "limit": LIMIT,
    }

    logger.info(
        "Requesting AbuseIPDB blacklist with confidenceMinimum=%s and limit=%s.",
        CONFIDENCE_MINIMUM,
        LIMIT,
    )

    try:
        response = requests.get(
            ABUSEIPDB_API_URL,
            headers=headers,
            params=params,
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
        response.raise_for_status()
        payload = response.json()

    except Timeout:
        logger.error("AbuseIPDB request timed out after %s seconds.", REQUEST_TIMEOUT_SECONDS)
        raise SystemExit(1)

    except ConnectionError as exc:
        logger.error("Connection error while contacting AbuseIPDB: %s", exc)
        raise SystemExit(1)

    except HTTPError as exc:
        status_code = exc.response.status_code if exc.response else "unknown"
        response_body = exc.response.text if exc.response else "no response body"
        logger.error("AbuseIPDB HTTP error %s: %s", status_code, response_body)
        raise SystemExit(1)

    except ValueError as exc:
        logger.error("Failed to parse AbuseIPDB response as JSON: %s", exc)
        raise SystemExit(1)

    except RequestException as exc:
        logger.error("Unexpected AbuseIPDB request error: %s", exc)
        raise SystemExit(1)

    if "data" not in payload or not isinstance(payload["data"], list):
        logger.error("AbuseIPDB response did not contain a valid 'data' array.")
        raise SystemExit(1)

    logger.info("Fetched %s records from AbuseIPDB.", len(payload["data"]))
    return payload


def extract_ip_addresses(api_data: List[Dict[str, Any]], logger: logging.Logger) -> List[str]:
    """Extract valid IP addresses for the firewall-ready fallback file."""
    ip_addresses = []

    for record in api_data:
        ip_address = record.get("ipAddress")

        if isinstance(ip_address, str) and ip_address.strip():
            ip_addresses.append(ip_address.strip())
        else:
            logger.warning("Skipping record without a valid ipAddress field.")

    logger.info("Extracted %s valid IP addresses.", len(ip_addresses))
    return ip_addresses


def build_db_rows(api_data: List[Dict[str, Any]], logger: logging.Logger) -> List[Tuple[str, int, str, int, datetime]]:
    """Transform AbuseIPDB records into PostgreSQL-ready row tuples."""
    rows = []
    fetched_at = datetime.now(timezone.utc)

    for record in api_data:
        ip_address = record.get("ipAddress")

        if not isinstance(ip_address, str) or not ip_address.strip():
            logger.warning("Skipping database row without a valid ipAddress field.")
            continue

        confidence_score = record.get("abuseConfidenceScore")
        abuse_score = record.get("abuseScore", confidence_score)
        country_code = record.get("countryCode")

        rows.append(
            (
                ip_address.strip(),
                int(confidence_score) if confidence_score is not None else None,
                str(country_code).strip() if country_code else None,
                int(abuse_score) if abuse_score is not None else None,
                fetched_at,
            )
        )

    logger.info("Prepared %s rows for PostgreSQL UPSERT.", len(rows))
    return rows


def write_blocklist(ip_addresses: List[str], logger: logging.Logger) -> None:
    """Write firewall-ready blocklist.txt fallback file."""
    try:
        with open(BLOCKLIST_OUTPUT_FILE, "w", encoding="utf-8") as file:
            file.write("\n".join(ip_addresses))

            if ip_addresses:
                file.write("\n")

        logger.info("Fallback blocklist written to '%s'.", BLOCKLIST_OUTPUT_FILE)

    except OSError as exc:
        logger.error("Failed to write '%s': %s", BLOCKLIST_OUTPUT_FILE, exc)


def write_json_report(api_data: List[Dict[str, Any]], logger: logging.Logger) -> None:
    """Write structured threat_report.json fallback file."""
    report = {
        "metadata": {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "source": "AbuseIPDB",
            "endpoint": ABUSEIPDB_API_URL,
            "confidenceMinimum": CONFIDENCE_MINIMUM,
            "limit": LIMIT,
            "total_ip_count": len(api_data),
        },
        "data": api_data,
    }

    try:
        with open(JSON_REPORT_OUTPUT_FILE, "w", encoding="utf-8") as file:
            json.dump(report, file, indent=2)

        logger.info("Fallback JSON report written to '%s'.", JSON_REPORT_OUTPUT_FILE)

    except OSError as exc:
        logger.error("Failed to write '%s': %s", JSON_REPORT_OUTPUT_FILE, exc)


def store_rows_in_postgres(rows: List[Tuple[str, int, str, int, datetime]], db_config: Dict[str, Any], logger: logging.Logger) -> None:
    """Create schema objects and batch UPSERT malicious IP rows into PostgreSQL."""
    connection = None

    if not rows:
        logger.warning("No rows available for PostgreSQL insertion.")
        return

    try:
        connection = psycopg2.connect(**db_config)
        connection.autocommit = False
        logger.info("Successfully connected to PostgreSQL database.")

        with connection.cursor() as cursor:
            cursor.execute(CREATE_TABLE_SQL)
            cursor.execute(CREATE_INDEX_SQL)

            execute_values(
                cursor,
                UPSERT_SQL,
                rows,
                template="(%s, %s, %s, %s, %s)",
                page_size=1000,
            )

        connection.commit()
        logger.info("Successfully upserted %s malicious IP records.", len(rows))

    except psycopg2.Error as exc:
        if connection:
            connection.rollback()

        logger.error("PostgreSQL operation failed and transaction was rolled back: %s", exc)
        raise SystemExit(1)

    finally:
        if connection:
            connection.close()
            logger.info("PostgreSQL connection closed.")


def main() -> None:
    """Run the Threat Intelligence Bot workflow."""
    logger = configure_logging()
    logger.info("Threat Intelligence Bot started.")

    api_key = get_api_key(logger)
    db_config = get_db_config(logger)

    response_payload = fetch_abuseipdb_blacklist(api_key, logger)
    api_data = response_payload["data"]

    ip_addresses = extract_ip_addresses(api_data, logger)
    db_rows = build_db_rows(api_data, logger)

    write_blocklist(ip_addresses, logger)
    write_json_report(api_data, logger)

    store_rows_in_postgres(db_rows, db_config, logger)

    logger.info("Threat Intelligence Bot completed successfully.")


if __name__ == "__main__":
    main()
