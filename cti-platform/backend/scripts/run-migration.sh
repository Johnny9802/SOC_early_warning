#!/bin/bash

# Migration Runner Script
# Runs a specific SQL migration file against the CTI Platform database

set -e  # Exit on error

# Check if migration file is provided
if [ -z "$1" ]; then
  echo "Usage: $0 <migration-file>"
  echo "Example: $0 database/migrations/014_user_authentication.sql"
  exit 1
fi

MIGRATION_FILE="$1"

# Check if file exists
if [ ! -f "$MIGRATION_FILE" ]; then
  echo "❌ Migration file not found: $MIGRATION_FILE"
  exit 1
fi

# Load environment variables
if [ -f .env ]; then
  source .env
else
  echo "❌ .env file not found"
  exit 1
fi

# Extract database connection details
DB_USER="${POSTGRES_USER:-cti_user}"
DB_PASSWORD="${POSTGRES_PASSWORD:-cti_password_dev}"
DB_NAME="${POSTGRES_DB:-cti_platform}"
DB_HOST="${POSTGRES_HOST:-localhost}"
DB_PORT="${POSTGRES_PORT:-5432}"

echo "🚀 Running migration: $(basename $MIGRATION_FILE)"
echo "📦 Database: $DB_NAME @ $DB_HOST:$DB_PORT"
echo "👤 User: $DB_USER"
echo ""

# Run migration using psql
PGPASSWORD="$DB_PASSWORD" psql -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d "$DB_NAME" -f "$MIGRATION_FILE"

if [ $? -eq 0 ]; then
  echo ""
  echo "✅ Migration completed successfully!"
else
  echo ""
  echo "❌ Migration failed!"
  exit 1
fi
