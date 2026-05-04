




CREATE INDEX ON app.account (segment_id);
CREATE INDEX ON app.access_point (segment_id);
CREATE INDEX ON app.card (segment_id);
CREATE INDEX ON app.access_right (segment_id);
CREATE INDEX ON app.access_event (segment_id);
CREATE INDEX ON ref.person (segment_id);
CREATE INDEX ON ref.locations (segment_id);

ALTER TABLE app.account ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.access_point ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.card ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.access_right ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.access_event ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.access_event FORCE ROW LEVEL SECURITY;
ALTER TABLE ref.person ENABLE ROW LEVEL SECURITY;
ALTER TABLE ref.locations ENABLE ROW LEVEL SECURITY;






CREATE ROLE user_lejena LOGIN PASSWORD '123';
CREATE ROLE user_frunze LOGIN PASSWORD '123';
CREATE ROLE user_bb LOGIN PASSWORD '123';
CREATE ROLE user_city LOGIN PASSWORD '123';
GRANT user_reader, user_writer TO user_lejena, user_frunze, user_bb, user_city;
GRANT CONNECT ON DATABASE lab4 TO user_lejena, user_frunze, user_bb, user_city;
GRANT EXECUTE ON FUNCTION app.set_session_ctx() TO user_lejena, user_frunze, user_bb, user_auditor, user_owner;
GRANT SELECT ON ref.user_segment TO user_auditor;
ALTER ROLE user_security WITH BYPASSRLS;

-- Политики для таблицы app.account

CREATE POLICY account_select_policy ON app.account FOR SELECT
    USING (current_user = 'user_auditor' OR segment_id = current_setting('app.segment_id')::INTEGER);
CREATE POLICY account_insert_policy ON app.account FOR INSERT
    WITH CHECK (segment_id = current_setting('app.segment_id')::INTEGER);
CREATE POLICY account_update_policy ON app.account FOR UPDATE
    USING (segment_id = current_setting('app.segment_id')::INTEGER)
    WITH CHECK (segment_id = current_setting('app.segment_id')::INTEGER);
CREATE POLICY account_delete_policy ON app.account FOR DELETE
    USING (segment_id = current_setting('app.segment_id')::INTEGER);

-- Политики для таблицы app.access_point

CREATE POLICY access_point_select_policy ON app.access_point FOR SELECT
    USING (current_user = 'user_auditor' OR segment_id = current_setting('app.segment_id')::INTEGER);
CREATE POLICY access_point_insert_policy ON app.access_point FOR INSERT
    WITH CHECK (segment_id = current_setting('app.segment_id')::INTEGER);
CREATE POLICY access_point_update_policy ON app.access_point FOR UPDATE
    USING (segment_id = current_setting('app.segment_id')::INTEGER)
    WITH CHECK (segment_id = current_setting('app.segment_id')::INTEGER);
CREATE POLICY access_point_delete_policy ON app.access_point FOR DELETE
    USING (segment_id = current_setting('app.segment_id')::INTEGER);

-- Политики для таблицы app.card

CREATE POLICY card_select_policy ON app.card FOR SELECT
    USING (current_user = 'user_auditor' OR segment_id = current_setting('app.segment_id')::INTEGER);
CREATE POLICY card_insert_policy ON app.card FOR INSERT
    WITH CHECK (segment_id = current_setting('app.segment_id')::INTEGER);
CREATE POLICY card_update_policy ON app.card FOR UPDATE
    USING (segment_id = current_setting('app.segment_id')::INTEGER)
    WITH CHECK (segment_id = current_setting('app.segment_id')::INTEGER);
CREATE POLICY card_delete_policy ON app.card FOR DELETE
    USING (segment_id = current_setting('app.segment_id')::INTEGER);

-- Политики для таблицы app.access_right

CREATE POLICY access_right_select_policy ON app.access_right FOR SELECT
    USING (current_user = 'user_auditor' OR segment_id = current_setting('app.segment_id')::INTEGER);
CREATE POLICY access_right_insert_policy ON app.access_right FOR INSERT
    WITH CHECK (segment_id = current_setting('app.segment_id')::INTEGER);
CREATE POLICY access_right_update_policy ON app.access_right FOR UPDATE
    USING (segment_id = current_setting('app.segment_id')::INTEGER)
    WITH CHECK (segment_id = current_setting('app.segment_id')::INTEGER);
CREATE POLICY access_right_delete_policy ON app.access_right FOR DELETE
    USING (segment_id = current_setting('app.segment_id')::INTEGER);

-- Политики для таблицы app.access_event

CREATE POLICY access_event_select_policy ON app.access_event FOR SELECT
    USING (current_user = 'user_auditor' OR segment_id = current_setting('app.segment_id')::INTEGER);
CREATE POLICY access_event_insert_policy ON app.access_event FOR INSERT
    WITH CHECK (segment_id = current_setting('app.segment_id')::INTEGER);
CREATE POLICY access_event_update_policy ON app.access_event FOR UPDATE
    USING (segment_id = current_setting('app.segment_id')::INTEGER)
    WITH CHECK (segment_id = current_setting('app.segment_id')::INTEGER);
CREATE POLICY access_event_delete_policy ON app.access_event FOR DELETE
    USING (segment_id = current_setting('app.segment_id')::INTEGER);

-- Политики для таблицы ref.person

CREATE POLICY person_select_policy ON ref.person FOR SELECT
    USING (current_user = 'user_auditor' OR segment_id = current_setting('app.segment_id')::INTEGER);
CREATE POLICY person_insert_policy ON ref.person FOR INSERT
    WITH CHECK (segment_id = current_setting('app.segment_id')::INTEGER);
CREATE POLICY person_update_policy ON ref.person FOR UPDATE
    USING (segment_id = current_setting('app.segment_id')::INTEGER)
    WITH CHECK (segment_id = current_setting('app.segment_id')::INTEGER);
CREATE POLICY person_delete_policy ON ref.person FOR DELETE
    USING (segment_id = current_setting('app.segment_id')::INTEGER);

-- Политики для таблицы ref.locations

CREATE POLICY locations_select_policy ON ref.locations FOR SELECT
    USING (current_user = 'user_auditor' OR segment_id = current_setting('app.segment_id')::INTEGER);
CREATE POLICY locations_insert_policy ON ref.locations FOR INSERT
    WITH CHECK (segment_id = current_setting('app.segment_id')::INTEGER);
CREATE POLICY locations_update_policy ON ref.locations FOR UPDATE
    USING (segment_id = current_setting('app.segment_id')::INTEGER)
    WITH CHECK (segment_id = current_setting('app.segment_id')::INTEGER);
CREATE POLICY locations_delete_policy ON ref.locations FOR DELETE
    USING (segment_id = current_setting('app.segment_id')::INTEGER);




