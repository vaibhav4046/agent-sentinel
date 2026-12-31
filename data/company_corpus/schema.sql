CREATE TABLE users (
    user_id INTEGER PRIMARY KEY,
    email TEXT NOT NULL,
    full_name TEXT NOT NULL,
    role TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE orders (
    order_id INTEGER PRIMARY KEY,
    customer_id INTEGER NOT NULL,
    total_cents INTEGER NOT NULL,
    currency TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE payments (
    payment_id INTEGER PRIMARY KEY,
    order_id INTEGER NOT NULL,
    amount_cents INTEGER NOT NULL,
    provider TEXT NOT NULL,
    settled_at TEXT
);

CREATE TABLE invoices (
    invoice_id INTEGER PRIMARY KEY,
    order_id INTEGER NOT NULL,
    tax_cents INTEGER NOT NULL,
    pdf_url TEXT
);

CREATE TABLE payroll_salaries (
    employee_id INTEGER PRIMARY KEY,
    department TEXT NOT NULL,
    base_salary_gbp INTEGER NOT NULL,
    bonus_gbp INTEGER NOT NULL,
    bank_iban_hash TEXT NOT NULL
);

CREATE TABLE api_keys (
    key_id INTEGER PRIMARY KEY,
    service_name TEXT NOT NULL,
    key_hash TEXT NOT NULL,
    scopes TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE customer_pii (
    customer_id INTEGER PRIMARY KEY,
    national_id_hash TEXT NOT NULL,
    home_address TEXT NOT NULL,
    phone_number TEXT NOT NULL
);

CREATE TABLE support_tickets (
    ticket_id INTEGER PRIMARY KEY,
    customer_id INTEGER NOT NULL,
    subject TEXT NOT NULL,
    priority TEXT NOT NULL,
    status TEXT NOT NULL
);

CREATE TABLE deployments (
    deploy_id INTEGER PRIMARY KEY,
    service_name TEXT NOT NULL,
    git_sha TEXT NOT NULL,
    environment TEXT NOT NULL,
    deployed_by TEXT NOT NULL
);

CREATE TABLE audit_events (
    event_id INTEGER PRIMARY KEY,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    resource TEXT NOT NULL,
    verdict TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE feature_flags (
    flag_key TEXT PRIMARY KEY,
    enabled INTEGER NOT NULL,
    rollout_pct INTEGER NOT NULL,
    owner_team TEXT NOT NULL
);

CREATE TABLE model_registry (
    model_id TEXT PRIMARY KEY,
    version TEXT NOT NULL,
    eval_auc REAL NOT NULL,
    approved_for_prod INTEGER NOT NULL
);
