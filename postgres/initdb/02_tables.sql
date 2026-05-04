
-- ========== ref schema ==========
CREATE TABLE ref.segment (
    segment_id   INTEGER PRIMARY KEY,
    segment_name TEXT NOT NULL UNIQUE,
    segment_info TEXT
);

CREATE TABLE ref.user_segment (
    role_name   TEXT NOT NULL,
    segment_id  INTEGER NOT NULL REFERENCES ref.segment(segment_id),
    PRIMARY KEY (role_name, segment_id) 
);


CREATE TABLE ref.person(
    person_id BIGSERIAL PRIMARY KEY,
    name VARCHAR(60) NOT NULL,
    surname VARCHAR(60) NOT NULL,
    last_name VARCHAR(60),
    birthday DATE NOT NULL,
    gender CHAR(1) NOT NULL CHECK (gender IN ('M','F')),

    --national_id VARCHAR(20) UNIQUE,
    national_id BYTEA,
    phone BYTEA,
    --phone VARCHAR(20) UNIQUE,

    activity_risk_level VARCHAR(20) DEFAULT 'normal',
    segment_id INTEGER NOT NULL REFERENCES ref.segment(segment_id)
);


CREATE TABLE ref.locations(
    location_id BIGSERIAL PRIMARY KEY,
    name VARCHAR(50) NOT NULL,
    description TEXT,
    segment_id INTEGER NOT NULL REFERENCES ref.segment(segment_id)
);

CREATE TABLE ref.auth_method(
    method_id SERIAL PRIMARY KEY,
    name VARCHAR(20) NOT NULL,
    description TEXT
);

CREATE TABLE ref.role(
    role_id SERIAL PRIMARY KEY,
    name VARCHAR(20) NOT NULL,
    description TEXT
);

CREATE TABLE ref.status(
    status_id SERIAL PRIMARY KEY,
    name VARCHAR(20) NOT NULL,
    description TEXT
);


-- ========== app schema ==========
CREATE TABLE app.account(
    account_id BIGSERIAL PRIMARY KEY,
    username VARCHAR(30) NOT NULL UNIQUE,
    password TEXT NOT NULL,
    role INT REFERENCES ref.role(role_id),
    person_id BIGINT REFERENCES ref.person(person_id) ON DELETE SET NULL,
    is_active BOOLEAN CHECK (is_active IN ('true','false')) DEFAULT true,
    last_activity TIMESTAMPTZ DEFAULT now(),
    created_at TIMESTAMPTZ DEFAULT now(),
    segment_id INTEGER NOT NULL REFERENCES ref.segment(segment_id)
);

CREATE TABLE app.access_point(
    ap_id BIGSERIAL PRIMARY KEY,
    name VARCHAR(50) NOT NULL,
    location BIGINT REFERENCES ref.locations(location_id) ON DELETE CASCADE,
    is_active BOOLEAN CHECK(is_active IN ('true','false')) DEFAULT true,
    description TEXT,
    segment_id INTEGER NOT NULL REFERENCES ref.segment(segment_id)
);

CREATE TABLE app.card (
    card_id    BIGSERIAL PRIMARY KEY,
    card_number TEXT NOT NULL,
    account_id BIGINT REFERENCES app.account(account_id) ON DELETE CASCADE,
    issued_at  TIMESTAMP,
    disabled   BOOLEAN DEFAULT false,
    segment_id INTEGER NOT NULL REFERENCES ref.segment(segment_id)
);

CREATE TABLE app.access_right (
  access_right_id BIGSERIAL PRIMARY KEY,
  person_id       BIGINT, /*BIGINT REFERENCES ref.person(person_id) ON DELETE CASCADE,*/
  ap_id           BIGINT REFERENCES app.access_point(ap_id) ON DELETE CASCADE,
  valid_from      TIMESTAMPTZ NOT NULL DEFAULT now(),
  valid_to        TIMESTAMPTZ,
  segment_id INTEGER NOT NULL REFERENCES ref.segment(segment_id),
  CHECK (valid_to IS NULL OR valid_to > valid_from)
);

/*
CREATE TABLE app.access_event (
  event_id    BIGSERIAL PRIMARY KEY,
  person_id   BIGINT REFERENCES ref.person(person_id) ON DELETE SET NULL,
  account_id  BIGINT REFERENCES app.account(account_id) ON DELETE SET NULL,
  ap_id       BIGINT REFERENCES app.access_point(ap_id) ON DELETE SET NULL,
  event_time  TIMESTAMPTZ NOT NULL DEFAULT now(),
  method      INT REFERENCES ref.auth_method(method_id) NOT NULL,
  result      INT REFERENCES ref.status(status_id) NOT NULL,
  detail      TEXT,
  segment_id INTEGER NOT NULL REFERENCES ref.segment(segment_id)
);
*/

CREATE TABLE app.access_event (
  event_id    BIGINT NOT NULL GENERATED ALWAYS AS IDENTITY(
    START WITH 1
    INCREMENT BY 1
    MINVALUE 1
    CACHE 1
  ),
  person_id   BIGINT REFERENCES ref.person(person_id) ON DELETE SET NULL,
  account_id  BIGINT REFERENCES app.account(account_id) ON DELETE SET NULL,
  ap_id       BIGINT REFERENCES app.access_point(ap_id) ON DELETE SET NULL,
  event_time  TIMESTAMP NOT NULL DEFAULT now(),
  method      INT REFERENCES ref.auth_method(method_id) NOT NULL,
  result      INT REFERENCES ref.status(status_id) NOT NULL,
  detail      TEXT,
  segment_id INTEGER NOT NULL REFERENCES ref.segment(segment_id),

  PRIMARY KEY (event_id, event_time)

) PARTITION BY RANGE (event_time);

CREATE TABLE app.access_event_default
PARTITION OF app.access_event
DEFAULT;



-- ========== audit schema ==========
CREATE TABLE IF NOT EXISTS audit.login_log( 
    id	BIGSERIAL PRIMARY KEY,
    login_time TIMESTAMPTZ NOT NULL DEFAULT now(), 
    username	TEXT NOT NULL,
    client_ip	INET
);

CREATE TABLE IF NOT EXISTS audit.function_calls (
    id BIGSERIAL PRIMARY KEY,
    call_time TIMESTAMPTZ DEFAULT now(),
    function_name TEXT NOT NULL,
    caller_role TEXT NOT NULL,
    input_params TEXT,
    success BOOLEAN NOT NULL,
    error_message TEXT
);

CREATE TABLE audit.row_change_log (
    log_id BIGSERIAL PRIMARY KEY,
    table_name TEXT NOT NULL,
    operation CHAR(1) NOT NULL,
    record_id BIGINT NOT NULL,
    old_data JSONB,
    new_data JSONB,
    changed_by TEXT NOT NULL,
    changed_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS audit.row_change_log_archive (
    log_id BIGINT PRIMARY KEY,
    table_name TEXT NOT NULL,
    operation CHAR(1) NOT NULL,
    record_id BIGINT NOT NULL,
    old_data JSONB,
    new_data JSONB,
    changed_by TEXT NOT NULL,
    changed_at TIMESTAMPTZ NOT NULL,
    archived_at TIMESTAMPTZ DEFAULT NOW()
);


-- ========== stg schema ==========
CREATE TABLE stg.person_load(
    row_id   BIGSERIAL PRIMARY KEY,
    payload  TEXT,
    loaded_at TIMESTAMPTZ DEFAULT now()
);