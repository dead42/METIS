-- Database initialization script
-- This script is automatically run when the PostgreSQL container starts for the first time

-- The database is already created by the POSTGRES_DB environment variable
-- This file can be used for additional initialization if needed

-- Create extensions for performance monitoring and full-text search
CREATE EXTENSION IF NOT EXISTS "pg_stat_statements";
CREATE EXTENSION IF NOT EXISTS "pg_trgm";

-- Set default timezone
SET timezone = 'UTC';

-- You can add any additional initialization SQL here
