

CREATE VIEW app.card_view AS
SELECT
    card_number,
    account_id,
    segment_id
FROM
    app.card
WHERE
    disabled = false
WITH CHECK OPTION;

CREATE OR REPLACE VIEW app.access_point_with_rights
WITH (security_barrier = true)
AS
SELECT
    ap.ap_id,
    ap.name AS ap_name,
    ap.location,
    ap.is_active,
    ap.segment_id,
    ap.description,
    COUNT(ar.access_right_id) AS active_rights_count
FROM
    app.access_point ap
LEFT JOIN app.access_right ar ON ap.ap_id = ar.ap_id AND (ar.valid_to IS NULL OR ar.valid_to > NOW())
WHERE
    ap.segment_id IN (SELECT segment_id FROM ref.user_segment WHERE role_name = current_user)
GROUP BY
    ap.ap_id, ap.name, ap.location, ap.is_active, ap.segment_id, ap.description;









CREATE OR REPLACE FUNCTION audit.access_point_audit_trigger()
RETURNS TRIGGER AS $$
DECLARE
    v_operation CHAR(1);
    v_old_data JSONB;
    v_new_data JSONB;
BEGIN
    IF TG_OP = 'DELETE' THEN
        v_operation := 'D';
        v_old_data := row_to_json(OLD)::JSONB;
        v_new_data := NULL;
    ELSIF TG_OP = 'UPDATE' THEN
        v_operation := 'U';
        v_old_data := row_to_json(OLD)::JSONB;
        v_new_data := row_to_json(NEW)::JSONB;
    END IF;

    IF v_old_data IS NOT NULL THEN
        IF v_old_data ? 'description' AND v_old_data->>'description' IS NOT NULL THEN
            v_old_data = jsonb_set(v_old_data, '{description}', '"***masked***"');
        END IF;
    END IF;

    IF v_new_data IS NOT NULL THEN
        IF v_new_data ? 'description' AND v_new_data->>'description' IS NOT NULL THEN
            v_new_data = jsonb_set(v_new_data, '{description}', '"***masked***"');
        END IF;
    END IF;

    INSERT INTO audit.row_change_log (
        table_name,
        operation,
        record_id,
        old_data,
        new_data,
        changed_by,
        changed_at
    ) VALUES (
        TG_TABLE_SCHEMA || '.' || TG_TABLE_NAME,
        v_operation,
        COALESCE(OLD.ap_id, NEW.ap_id),
        v_old_data,
        v_new_data,
        current_user,
        now()
    );

    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    ELSE
        RETURN NEW;
    END IF;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- Триггеры для app.access_point
DROP TRIGGER IF EXISTS access_point_audit_update ON app.access_point;
CREATE TRIGGER access_point_audit_update
    AFTER UPDATE ON app.access_point
    FOR EACH ROW
    EXECUTE FUNCTION audit.access_point_audit_trigger();

DROP TRIGGER IF EXISTS access_point_audit_delete ON app.access_point;
CREATE TRIGGER access_point_audit_delete
    AFTER DELETE ON app.access_point
    FOR EACH ROW
    EXECUTE FUNCTION audit.access_point_audit_trigger();


CREATE OR REPLACE FUNCTION audit.access_event_audit_trigger()
RETURNS TRIGGER AS $$
DECLARE
    v_operation CHAR(1);
    v_old_data JSONB;
    v_new_data JSONB;
BEGIN
    IF TG_OP = 'DELETE' THEN
        v_operation := 'D';
        v_old_data := row_to_json(OLD)::JSONB;
        v_new_data := NULL;
    ELSIF TG_OP = 'UPDATE' THEN
        v_operation := 'U';
        v_old_data := row_to_json(OLD)::JSONB;
        v_new_data := row_to_json(NEW)::JSONB;
    END IF;

    IF v_old_data IS NOT NULL THEN
        IF v_old_data ? 'detail' AND v_old_data->>'detail' IS NOT NULL THEN
            v_old_data = jsonb_set(v_old_data, '{detail}', '"***masked***"');
        END IF;
    END IF;

    IF v_new_data IS NOT NULL THEN
        IF v_new_data ? 'detail' AND v_new_data->>'detail' IS NOT NULL THEN
            v_new_data = jsonb_set(v_new_data, '{detail}', '"***masked***"');
        END IF;
    END IF;

    INSERT INTO audit.row_change_log (
        table_name,
        operation,
        record_id,
        old_data,
        new_data,
        changed_by,
        changed_at
    ) VALUES (
        TG_TABLE_SCHEMA || '.' || TG_TABLE_NAME,
        v_operation,
        COALESCE(OLD.event_id, NEW.event_id),
        v_old_data,
        v_new_data,
        current_user,
        now()
    );

    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    ELSE
        RETURN NEW;
    END IF;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- Триггеры для app.access_event
DROP TRIGGER IF EXISTS access_event_audit_update ON app.access_event;
CREATE TRIGGER access_event_audit_update
    AFTER UPDATE ON app.access_event
    FOR EACH ROW
    EXECUTE FUNCTION audit.access_event_audit_trigger();

DROP TRIGGER IF EXISTS access_event_audit_delete ON app.access_event;
CREATE TRIGGER access_event_audit_delete
    AFTER DELETE ON app.access_event
    FOR EACH ROW
    EXECUTE FUNCTION audit.access_event_audit_trigger();




CREATE OR REPLACE FUNCTION audit.backup_audit_logs(days_interval INT)
RETURNS TABLE(
    records_archived BIGINT,
    records_remaining BIGINT
) 
LANGUAGE plpgsql
AS $$
DECLARE
    cutoff_date TIMESTAMPTZ;
    archived_count BIGINT;
    remaining_count BIGINT;
BEGIN
    cutoff_date := NOW() - (days_interval || ' days')::INTERVAL;
    
    -- Переносим записи в архив
    WITH moved_records AS (
        DELETE FROM audit.row_change_log 
        WHERE changed_at < cutoff_date
        RETURNING *
    )
    INSERT INTO audit.row_change_log_archive 
    (log_id, table_name, operation, record_id, old_data, new_data, changed_by, changed_at)
    SELECT log_id, table_name, operation, record_id, old_data, new_data, changed_by, changed_at
    FROM moved_records;
    
    -- Получаем количество перенесенных записей
    GET DIAGNOSTICS archived_count = ROW_COUNT;
    
    -- Получаем количество оставшихся записей
    SELECT COUNT(*) INTO remaining_count FROM audit.row_change_log;
    
    -- Возвращаем результаты
    records_archived := archived_count;
    records_remaining := remaining_count;
    
    RETURN NEXT;
    
    -- Логируем выполнение
    RAISE NOTICE 'Архивация завершена: перенесено % записей, осталось % записей', 
        archived_count, remaining_count;
END;
$$;