#!/bin/sh
# Runs once, on first start of an empty data volume.
# Each service gets its own database and its own login with no rights on the
# other's data (least privilege; a compromised claims service cannot read
# patient records).
set -eu

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<-EOSQL
	CREATE ROLE patients_svc LOGIN PASSWORD '${PATIENTS_DB_PASSWORD}';
	CREATE DATABASE patients OWNER patients_svc;
	REVOKE ALL ON DATABASE patients FROM PUBLIC;

	CREATE ROLE claims_svc LOGIN PASSWORD '${CLAIMS_DB_PASSWORD}';
	CREATE DATABASE claims OWNER claims_svc;
	REVOKE ALL ON DATABASE claims FROM PUBLIC;
EOSQL
