/* ============================================================
   0. Отключение PUBLIC-доступа
   ============================================================ */

REVOKE ALL ON DATABASE lab4 FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;



/* ============================================================
   1. Создание функциональных ролей (без LOGIN)
   ============================================================ */

CREATE ROLE app_reader     NOLOGIN;
CREATE ROLE app_writer     NOLOGIN;
CREATE ROLE app_owner      NOLOGIN;
CREATE ROLE auditor        NOLOGIN;


/* ============================================================
   2. Роли разделения обязанностей
   ============================================================ */

CREATE ROLE ddl_admin      NOLOGIN;  -- DDL операции
CREATE ROLE dml_admin      NOLOGIN;  -- Работа с данными
CREATE ROLE security_admin NOLOGIN;  -- Комплексная роль безопасности



/* ============================================================
   3. Привилегии на схемы
   ============================================================ */

-- --- Доступ к схемам ---
GRANT USAGE ON SCHEMA app, ref            TO app_reader;
GRANT USAGE ON SCHEMA app                 TO app_writer;
GRANT USAGE ON SCHEMA audit, app, ref     TO auditor;


-- --- app_reader ---
GRANT SELECT
ON ALL TABLES IN SCHEMA app, ref
TO app_reader;


-- --- app_writer ---
GRANT INSERT, UPDATE, DELETE
ON ALL TABLES IN SCHEMA app
TO app_writer;

GRANT USAGE
ON ALL SEQUENCES IN SCHEMA app, ref, stg
TO app_writer;


-- --- app_owner ---
GRANT ALL PRIVILEGES
ON ALL TABLES IN SCHEMA app, ref, stg
TO app_owner;

GRANT ALL PRIVILEGES
ON ALL SEQUENCES IN SCHEMA app, ref, stg
TO app_owner;

GRANT ALL
ON SCHEMA app, ref, stg
TO app_owner;


-- --- ddl_admin (DDL операции) ---
GRANT CREATE, USAGE
ON SCHEMA app, ref, stg
TO ddl_admin;


-- --- dml_admin (операции с данными) ---
GRANT USAGE
ON SCHEMA app, ref, stg
TO dml_admin;

GRANT SELECT, INSERT, UPDATE, DELETE
ON ALL TABLES IN SCHEMA app, ref, stg
TO dml_admin;

GRANT USAGE, SELECT, UPDATE
ON ALL SEQUENCES IN SCHEMA app, ref, stg
TO dml_admin;


-- --- auditor ---
GRANT SELECT
ON ALL TABLES IN SCHEMA audit, app, ref
TO auditor;


-- --- Ограничение audit-схемы ---
REVOKE INSERT, UPDATE, DELETE
ON ALL TABLES IN SCHEMA audit
FROM PUBLIC;

REVOKE INSERT, UPDATE, DELETE
ON ALL TABLES IN SCHEMA audit
FROM app_writer, app_owner;



/* ============================================================
   4. Default Privileges
   ============================================================ */

-- --- Таблицы ---
ALTER DEFAULT PRIVILEGES IN SCHEMA app, ref, stg
GRANT SELECT ON TABLES TO app_reader;

ALTER DEFAULT PRIVILEGES IN SCHEMA app, ref, stg
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO app_writer;

ALTER DEFAULT PRIVILEGES IN SCHEMA app, ref, stg
GRANT ALL ON TABLES TO app_owner;


-- --- Последовательности ---
ALTER DEFAULT PRIVILEGES IN SCHEMA app, ref, stg
GRANT USAGE ON SEQUENCES TO app_writer;

ALTER DEFAULT PRIVILEGES IN SCHEMA app, ref, stg
GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO dml_admin;

GRANT USAGE, SELECT, UPDATE
ON ALL SEQUENCES IN SCHEMA app, ref, stg
TO dml_admin;

GRANT USAGE
ON ALL SEQUENCES IN SCHEMA app, ref
TO app_reader;



/* ============================================================
   5. Ограничение выполнения функций
   ============================================================ */

REVOKE EXECUTE
ON FUNCTION
    app.issue_card_for_account,
    app.grant_access_to_point,
    app.log_access_attempt
FROM app_reader;



/* ============================================================
   6. Тестовые пользователи (LOGIN)
   ============================================================ */

-- --- Reader ---
CREATE ROLE user_reader LOGIN PASSWORD 'reader123';
GRANT app_reader TO user_reader;
GRANT CONNECT ON DATABASE lab4 TO user_reader;


-- --- Writer ---
CREATE ROLE user_writer LOGIN PASSWORD 'writer123';
GRANT app_writer TO user_writer;
GRANT CONNECT ON DATABASE lab4 TO user_writer;


-- --- Auditor ---
CREATE ROLE user_auditor LOGIN PASSWORD 'audit123';
GRANT auditor TO user_auditor;
GRANT CONNECT ON DATABASE lab4 TO user_auditor;


-- --- Owner ---
CREATE ROLE user_owner LOGIN PASSWORD 'owner123';
GRANT app_owner TO user_owner;
GRANT CONNECT ON DATABASE lab4 TO user_owner;


-- --- Security Admin ---
GRANT ddl_admin  TO security_admin;
GRANT dml_admin  TO security_admin;
GRANT app_owner  TO security_admin;

CREATE ROLE user_security LOGIN PASSWORD 'security123';
GRANT security_admin TO user_security;
GRANT CONNECT ON DATABASE lab4 TO user_security;


-- --- Отдельные DML / DDL пользователи ---
CREATE ROLE user_dml LOGIN PASSWORD 'dml';
GRANT dml_admin TO user_dml;
GRANT CONNECT ON DATABASE lab4 TO user_dml;

CREATE ROLE user_ddl LOGIN PASSWORD 'ddl';
GRANT ddl_admin TO user_ddl;
GRANT CONNECT ON DATABASE lab4 TO user_ddl;



/* ============================================================
   7. Права на выполнение функций
   ============================================================ */

GRANT EXECUTE ON FUNCTION app.issue_card_for_account TO app_writer;
GRANT EXECUTE ON FUNCTION app.grant_access_to_point  TO app_writer;
GRANT EXECUTE ON FUNCTION app.log_access_attempt     TO app_writer;

GRANT EXECUTE
ON ALL FUNCTIONS IN SCHEMA app
TO dml_admin;