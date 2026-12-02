-- Separate ENISA/SRP submission, authority receipt acknowledgement, and
-- internal triage as distinct events on CRA stage submissions.
--
-- The November 2026 BSI/CRA reporting figures showed that "final report"
-- accounting can be ambiguous when headline counts, per-class breakdowns, and
-- operational hand-offs are collapsed. These columns make the three events
-- explicit and preserve their timestamps as immutable facts.
--
-- submitted_at remains the submission fact (and the severe-incident
-- final-report anchor). acknowledged_at records authority receipt/ack. triaged_at
-- records internal operational hand-off. None of these timestamps may be
-- overwritten once set.

ALTER TABLE compliance.cra_submissions
    ADD COLUMN IF NOT EXISTS acknowledged_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS acknowledged_by TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS triaged_at      TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS triaged_by      TEXT NOT NULL DEFAULT '';

COMMENT ON COLUMN compliance.cra_submissions.submitted_at IS
    'Immutable ENISA/SRP submission instant. Distinct from authority acknowledgement and internal triage.';
COMMENT ON COLUMN compliance.cra_submissions.acknowledged_at IS
    'Immutable authority/CSIRT receipt acknowledgement instant. NULL until acknowledged.';
COMMENT ON COLUMN compliance.cra_submissions.triaged_at IS
    'Immutable internal triage/hand-off instant. NULL until triaged.';
