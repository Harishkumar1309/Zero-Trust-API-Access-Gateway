-- Additive idempotency support for Redis Stream audit ingestion.
-- Nullable so existing rows and direct management-side audit writes remain unaffected.

ALTER TABLE security_events
    ADD COLUMN stream_record_id VARCHAR(64);

CREATE UNIQUE INDEX uq_security_events_stream_record_id
    ON security_events (stream_record_id)
    WHERE stream_record_id IS NOT NULL;

ALTER TABLE threat_alerts
    ADD COLUMN stream_record_id VARCHAR(64);

CREATE UNIQUE INDEX uq_threat_alerts_stream_record_id
    ON threat_alerts (stream_record_id)
    WHERE stream_record_id IS NOT NULL;
