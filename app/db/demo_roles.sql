-- Least-privilege PostgreSQL roles for the demo database.
-- Run as a superuser/owner on the demo database before starting the gateway.

CREATE ROLE demo_reader NOLOGIN;
GRANT USAGE ON SCHEMA public TO demo_reader;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO demo_reader;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO demo_reader;

CREATE ROLE demo_writer NOLOGIN;
GRANT USAGE ON SCHEMA public TO demo_writer;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO demo_writer;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO demo_writer;
