PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

-- 1. Raw or normalized telemetry events collected from Sysmon, Event Logs, and Watchdog
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    source TEXT NOT NULL,                -- e.g., 'Sysmon', 'SecurityLog', 'ProcessMonitor', 'FileMonitor'
    event_id INTEGER,                    -- Sysmon/Windows Event ID (e.g., 1, 3, 11, 13, 4698)
    process_id INTEGER,
    process_name TEXT,
    image_path TEXT,
    command_line TEXT,
    details TEXT,                        -- JSON string of extra event attributes
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

-- 2. Process metadata cache (for correlation across multiple indicators)
CREATE TABLE IF NOT EXISTS process_metadata (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    process_id INTEGER NOT NULL,
    process_name TEXT NOT NULL,
    image_path TEXT,
    sha256 TEXT,
    parent_process TEXT,
    user_account TEXT,
    has_user32_dll INTEGER DEFAULT 0,    -- 1 if user32.dll is loaded (input hook capability)
    is_signed INTEGER DEFAULT 0,         -- 1 if binary has valid Authenticode signature
    first_seen TEXT DEFAULT CURRENT_TIMESTAMP,
    last_seen TEXT DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(process_id, image_path)
);

-- 3. Correlated alerts surfaced to the SOC analyst in Streamlit
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    severity TEXT NOT NULL,              -- 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'
    risk_score INTEGER NOT NULL,
    process_id INTEGER,
    process_name TEXT NOT NULL,
    image_path TEXT,
    sha256 TEXT,
    mitre_techniques TEXT,               -- Comma-separated or JSON list, e.g., 'T1056.001, T1547.001'
    indicators TEXT NOT NULL,            -- JSON list of triggered behavioral indicators
    recommended_steps TEXT,              -- Investigation playbook steps
    status TEXT DEFAULT 'OPEN',          -- 'OPEN', 'INVESTIGATING', 'RESOLVED', 'FALSE_POSITIVE'
    analyst_notes TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

-- 4. Allowlisted file hashes (to suppress known benign software / tune false positives)
CREATE TABLE IF NOT EXISTS allowlist (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sha256 TEXT UNIQUE NOT NULL,
    process_name TEXT,
    reason TEXT,
    added_at TEXT DEFAULT CURRENT_TIMESTAMP
);

-- Indexes for fast dashboard filtering
CREATE INDEX IF NOT EXISTS idx_events_pid ON events(process_id);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);