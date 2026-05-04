CREATE TABLE app.access_event_archive
PARTITION OF app.access_event
FOR VALUES FROM ('2020-01-01') TO ('2026-02-01');

CREATE TABLE app.access_event_current
PARTITION OF app.access_event
FOR VALUES FROM ('2026-02-01') TO ('2026-03-01');

CREATE INDEX idx_access_event_current_time
ON app.access_event_current (event_time);

CREATE INDEX idx_access_event_archive_time
ON app.access_event_archive (event_time);

CREATE INDEX idx_access_event_ap_time
ON app.access_event (ap_id, event_time);

ALTER TABLE app.access_event_archive ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.access_event_archive FORCE ROW LEVEL SECURITY;

ALTER TABLE app.access_event_current ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.access_event_current FORCE ROW LEVEL SECURITY;

REVOKE ALL ON app.access_event_archive FROM PUBLIC;
REVOKE ALL ON app.access_event_current FROM PUBLIC;
REVOKE ALL ON app.access_event_default FROM PUBLIC;

GRANT ALL ON app.access_event_archive TO user_security, app_owner;
GRANT ALL ON app.access_event_current TO user_security, app_owner;
GRANT ALL ON app.access_event_default TO user_security, app_owner;

CREATE OR REPLACE FUNCTION app.check_monthly_activity_risk()
RETURNS TRIGGER AS
$$
DECLARE
    user_monthly_count INTEGER;
    avg_monthly_count NUMERIC;
BEGIN
    -- Считаем количество событий пользователя за текущий месяц
    SELECT COUNT(*)
    INTO user_monthly_count
    FROM app.access_event
    WHERE person_id = NEW.person_id
      AND event_time >= date_trunc('month', current_date)
      AND event_time <  date_trunc('month', current_date) + INTERVAL '1 month';

    -- Считаем среднюю активность пользователей за текущий месяц
    SELECT AVG(cnt)
    INTO avg_monthly_count
    FROM (
        SELECT COUNT(*) AS cnt
        FROM app.access_event
        WHERE event_time >= date_trunc('month', current_date)
          AND event_time <  date_trunc('month', current_date) + INTERVAL '1 month'
        GROUP BY person_id
    ) t;

    -- Если активность выше 3× среднего & помечаем как high
    IF avg_monthly_count IS NOT NULL 
       AND user_monthly_count > 3 * avg_monthly_count THEN
        
        UPDATE ref.person
        SET activity_risk_level = 'high'
        WHERE person_id = NEW.person_id;
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_check_activity_risk
AFTER INSERT ON app.access_event
FOR EACH ROW
EXECUTE FUNCTION app.check_monthly_activity_risk();






CREATE OR REPLACE FUNCTION app.update_last_activity()
RETURNS TRIGGER AS
$$
BEGIN
    UPDATE app.account
    SET last_activity = NEW.event_time
    WHERE account_id = NEW.account_id;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_update_last_activity
AFTER INSERT ON app.access_event
FOR EACH ROW
WHEN (NEW.account_id IS NOT NULL)
EXECUTE FUNCTION app.update_last_activity();



CREATE OR REPLACE FUNCTION app.disable_inactive_cards()
RETURNS VOID AS
$$
BEGIN
    UPDATE app.card c
    SET disabled = true
    FROM app.account a
    WHERE c.account_id = a.account_id
      AND a.last_activity IS NOT NULL
      AND a.last_activity < current_date - INTERVAL '3 months'
      AND c.disabled = false;
END;
$$ LANGUAGE plpgsql;

SELECT app.disable_inactive_cards();






CREATE OR REPLACE VIEW app.v_monthly_statistics AS
WITH monthly_events AS (
    SELECT *
    FROM app.access_event
    WHERE event_time >= date_trunc('month', current_date)
      AND event_time <  date_trunc('month', current_date) + INTERVAL '1 month'
),
total_stats AS (
    SELECT 
        COUNT(*) AS total_events,
        COUNT(DISTINCT person_id) AS unique_users,
        COUNT(DISTINCT ap_id) AS active_access_points
    FROM monthly_events
),
all_active_users AS (
    SELECT COUNT(DISTINCT person_id) AS total_active_users
    FROM app.access_event
)
SELECT
    date_trunc('month', current_date)::date AS stat_month,
    t.total_events,
    t.unique_users,
    t.active_access_points,
    ROUND(t.total_events::numeric / NULLIF(a.total_active_users, 0), 2) AS arpu,
    ROUND(t.total_events::numeric / NULLIF(t.unique_users, 0), 2) AS arppu,
    now() AS calculated_at
FROM total_stats t, all_active_users a;CREATE OR REPLACE VIEW app.v_monthly_statistics AS
WITH monthly_events AS (
    SELECT *
    FROM app.access_event
    WHERE event_time >= date_trunc('month', current_date)
      AND event_time <  date_trunc('month', current_date) + INTERVAL '1 month'
),
total_stats AS (
    SELECT 
        COUNT(*) AS total_events,
        COUNT(DISTINCT person_id) AS unique_users,
        COUNT(DISTINCT ap_id) AS active_access_points
    FROM monthly_events
),
all_active_users AS (
    SELECT COUNT(DISTINCT person_id) AS total_active_users
    FROM app.access_event
)
SELECT
    date_trunc('month', current_date)::date AS stat_month,
    t.total_events,
    t.unique_users,
    t.active_access_points,
    ROUND(t.total_events::numeric / NULLIF(a.total_active_users, 0), 2) AS arpu,
    ROUND(t.total_events::numeric / NULLIF(t.unique_users, 0), 2) AS arppu,
    now() AS calculated_at
FROM total_stats t, all_active_users a;
--SELECT * FROM app.v_monthly_statistics;






















--TRIGGERS

CREATE OR REPLACE FUNCTION app.check_card_unique()
RETURNS TRIGGER AS
$$
BEGIN
    IF EXISTS (
        SELECT 1 FROM app.card
        WHERE card_number = NEW.card_number
    ) THEN
        RAISE EXCEPTION 'Карта с таким номером уже существует';
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_check_card_unique
BEFORE INSERT ON app.card
FOR EACH ROW
EXECUTE FUNCTION app.check_card_unique();





