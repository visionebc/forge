-- 0.29.0: an authorisation expires, and the audit trail cannot be rewritten unnoticed.

-- Authorisations recorded before this version keep working for 30 days, then need a new one.
ALTER TABLE engagements ADD COLUMN IF NOT EXISTS authorised_until timestamptz;
UPDATE engagements SET authorised_until = now() + interval '30 days' WHERE authorised;

-- Every audit row carries the hash of the row before it: editing, deleting or inserting one breaks the chain.
-- Rows from before this version are chained as they are now; the chain says nothing about their earlier life.
ALTER TABLE audit_log ADD COLUMN prev_hash text, ADD COLUMN hash text;

CREATE FUNCTION audit_row_hash(a audit_log, prev text) RETURNS text LANGUAGE sql STABLE AS $$
    SELECT encode(sha256(convert_to(jsonb_build_array(prev, a.id, extract(epoch FROM a.at), a.actor_user_id, a.actor_kind,
        a.action, a.target_type, a.target_id, a.detail)::text, 'UTF8')), 'hex')
$$;

DO $$
DECLARE r audit_log; prev text := '';
BEGIN
    FOR r IN SELECT * FROM audit_log ORDER BY id LOOP
        UPDATE audit_log SET prev_hash = prev, hash = audit_row_hash(r, prev) WHERE id = r.id RETURNING hash INTO prev;
    END LOOP;
END $$;
ALTER TABLE audit_log ALTER COLUMN prev_hash SET NOT NULL, ALTER COLUMN hash SET NOT NULL;

-- One writer at a time; the id is taken inside the lock so that id order is chain order.
ALTER TABLE audit_log ALTER COLUMN id DROP DEFAULT;
CREATE FUNCTION audit_chain() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('forge.audit_log'));
    NEW.id := nextval(pg_get_serial_sequence('audit_log', 'id'));
    NEW.prev_hash := coalesce((SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1), '');
    NEW.hash := audit_row_hash(NEW, NEW.prev_hash);
    RETURN NEW;
END $$;
CREATE TRIGGER audit_chain BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION audit_chain();

CREATE FUNCTION audit_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only: % refused', TG_OP;
END $$;
CREATE TRIGGER audit_append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION audit_append_only();
