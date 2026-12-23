#!/bin/sh
(
set -eu

# The application owns its database without receiving superuser privileges.
# This runs only when PostgreSQL initializes a NEW empty volume.
: "${APP_DB_PASSWORD:?The application database password is not configured}"
psql -X -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
\getenv application_password APP_DB_PASSWORD
CREATE ROLE paukcommerce WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD :'application_password';
ALTER DATABASE paukcommerce OWNER TO paukcommerce;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE, CREATE ON SCHEMA public TO paukcommerce;
SQL
)
