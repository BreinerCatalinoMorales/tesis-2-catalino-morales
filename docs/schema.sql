-- SQLite: schemas created by the application, no runtime data.
CREATE TABLE IF NOT EXISTS jobs (id TEXT PRIMARY KEY, alert_id TEXT NOT NULL,event_id TEXT NOT NULL UNIQUE,status TEXT NOT NULL,created TEXT NOT NULL,started TEXT,finished TEXT,request TEXT NOT NULL,response TEXT,error TEXT,execution_id INTEGER,n8n_floor INTEGER NOT NULL);

CREATE TABLE IF NOT EXISTS reviews (id TEXT PRIMARY KEY,job_id TEXT NOT NULL,decision TEXT NOT NULL,note TEXT NOT NULL,created TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS replays (id TEXT PRIMARY KEY,status TEXT NOT NULL,created TEXT NOT NULL,finished TEXT,interval_seconds INTEGER NOT NULL,planned TEXT NOT NULL,next_index INTEGER NOT NULL DEFAULT 0,next_due REAL NOT NULL,error TEXT);

CREATE TABLE IF NOT EXISTS arrivals (id TEXT PRIMARY KEY,replay_id TEXT NOT NULL,alert_id TEXT NOT NULL,job_id TEXT NOT NULL,arrived TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS events (event_id TEXT PRIMARY KEY, request_sha256 TEXT NOT NULL, response TEXT NOT NULL, created_utc TEXT NOT NULL);
