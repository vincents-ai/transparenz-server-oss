-- NIS2 Directive Article 23 incident reporting records.
--
-- Mirrors the CRA reporting pattern (000045+) but for the NIS2 Art. 23 regime.
-- CRA and NIS2 are different obligations with different reportable events,
-- recipients, and deadline anchors; they do not share tables.
--
-- The domain rules live in pkg/regulatory/nis2. This schema encodes the
-- load-bearing invariants so they hold even for a process that bypasses the
-- service layer.

-- ---------------------------------------------------------------------------
-- Reports
-- ---------------------------------------------------------------------------
CREATE TABLE compliance.nis2_reports (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES compliance.organizations(id) ON DELETE CASCADE,

    -- The essential/important entity the obligation is owed by.
    provider_id TEXT NOT NULL DEFAULT '',

    state TEXT NOT NULL DEFAULT 'DETECTED' CHECK (state IN (
        'DETECTED',
        'ASSESSING_SIGNIFICANCE',
        'REPORTABLE_SIGNIFICANT_INCIDENT',
        'EARLY_WARNING_DRAFT',
        'EARLY_WARNING_SUBMITTED',
        'NOTIFICATION_DRAFT',
        'NOTIFICATION_SUBMITTED',
        'FINAL_REPORT_DRAFT',
        'FINAL_REPORT_SUBMITTED',
        'CLOSED',
        'NOT_REPORTABLE',
        'FALSE_POSITIVE',
        'DUPLICATE',
        'UNDER_INVESTIGATION'
    )),

    -- Versioned reporting windows; stored so historical deadlines remain
    -- interpretable.
    policy_version TEXT NOT NULL DEFAULT 'art23-default',

    -- Art. 23 clock anchor and provenance. Nullable on purpose: a detected
    -- incident is not yet an awareness event. Never backfilled from detection
    -- or ingestion time.
    awareness_at TIMESTAMPTZ,
    awareness_source TEXT CHECK (awareness_source IS NULL OR awareness_source IN (
        'internal_telemetry', 'cert', 'vendor_advisory', 'intelligence',
        'exploit_evidence', 'other'
    )),
    awareness_evidence TEXT NOT NULL DEFAULT '',
    awareness_reasoning TEXT NOT NULL DEFAULT '',
    awareness_recorded_at TIMESTAMPTZ,
    awareness_recorded_by TEXT NOT NULL DEFAULT '',

    -- When the incident was recorded/detected by the system. NOT the Art. 23
    -- clock anchor.
    detected_at TIMESTAMPTZ,

    title TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',

    -- Routing metadata, not a submission fact.
    national_csirt TEXT NOT NULL DEFAULT '',

    -- Operator-supplied classification. Draft annex taxonomy is not assumed.
    incident_category TEXT NOT NULL DEFAULT '',

    -- Operator's significance determination. NULL means not determined yet.
    significant_incident BOOLEAN,

    -- A non-reportable exit must say why.
    disposition_reason TEXT NOT NULL DEFAULT '',
    duplicate_of UUID REFERENCES compliance.nis2_reports(id) ON DELETE SET NULL,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT nis2_reports_awareness_evidence_required
        CHECK (awareness_at IS NULL OR btrim(awareness_evidence) <> ''),

    CONSTRAINT nis2_reports_disposition_requires_reason
        CHECK (state NOT IN ('NOT_REPORTABLE', 'FALSE_POSITIVE', 'DUPLICATE')
               OR btrim(disposition_reason) <> '')
);

CREATE INDEX idx_nis2_reports_org_state ON compliance.nis2_reports(org_id, state);
CREATE INDEX idx_nis2_reports_org_provider ON compliance.nis2_reports(org_id, provider_id);
-- Partial index: the reporting clock only queries rows that have an anchor.
CREATE INDEX idx_nis2_reports_awareness ON compliance.nis2_reports(awareness_at)
    WHERE awareness_at IS NOT NULL;

-- ---------------------------------------------------------------------------
-- Decision log (append-only)
-- ---------------------------------------------------------------------------
CREATE TABLE compliance.nis2_report_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES compliance.organizations(id) ON DELETE CASCADE,
    report_id UUID NOT NULL REFERENCES compliance.nis2_reports(id) ON DELETE CASCADE,
    from_state TEXT NOT NULL DEFAULT '',
    to_state TEXT NOT NULL,
    actor TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    evidence TEXT[] NOT NULL DEFAULT '{}',
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT nis2_report_events_requires_actor CHECK (btrim(actor) <> ''),
    CONSTRAINT nis2_report_events_disposition_requires_reason
        CHECK (to_state NOT IN ('NOT_REPORTABLE', 'FALSE_POSITIVE', 'DUPLICATE')
               OR btrim(reason) <> '')
);

CREATE INDEX idx_nis2_report_events_report
    ON compliance.nis2_report_events(report_id, occurred_at);

CREATE OR REPLACE FUNCTION compliance.nis2_report_events_append_only()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'compliance.nis2_report_events is append-only (attempted %)', TG_OP;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER nis2_report_events_no_update
    BEFORE UPDATE OR DELETE ON compliance.nis2_report_events
    FOR EACH ROW EXECUTE FUNCTION compliance.nis2_report_events_append_only();

-- ---------------------------------------------------------------------------
-- Submissions
-- ---------------------------------------------------------------------------
-- What was actually sent, when, and the digest of the exact package.
-- submitted_at is immutable: it anchors the final-report deadline and is the
-- proof a deadline was met. Authority acknowledgement and internal triage are
-- distinct events with immutable timestamps once recorded.
CREATE TABLE compliance.nis2_submissions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES compliance.organizations(id) ON DELETE CASCADE,
    report_id UUID NOT NULL REFERENCES compliance.nis2_reports(id) ON DELETE CASCADE,
    stage TEXT NOT NULL CHECK (stage IN ('early_warning', 'notification', 'final_report')),
    submitted_at TIMESTAMPTZ NOT NULL,
    case_reference TEXT NOT NULL DEFAULT '',
    package_digest TEXT NOT NULL DEFAULT '',
    submitted_by TEXT NOT NULL DEFAULT '',
    via TEXT NOT NULL DEFAULT '',

    -- Authority/CSIRT receipt acknowledgement. Distinct from submission.
    -- Immutable once recorded.
    acknowledged_at TIMESTAMPTZ,
    acknowledged_by TEXT NOT NULL DEFAULT '',

    -- Internal triage/hand-off. Distinct from submission and acknowledgement.
    -- Immutable once recorded.
    triaged_at TIMESTAMPTZ,
    triaged_by TEXT NOT NULL DEFAULT '',

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    -- One recorded submission per stage. Re-submission updates reference
    -- metadata, never the original submitted_at instant.
    CONSTRAINT uq_nis2_submissions_report_stage UNIQUE (report_id, stage)
);

CREATE INDEX idx_nis2_submissions_org ON compliance.nis2_submissions(org_id, submitted_at);

COMMENT ON COLUMN compliance.nis2_submissions.submitted_at IS
    'Immutable submission instant. Anchors the final-report deadline; distinct from authority acknowledgement and internal triage.';
COMMENT ON COLUMN compliance.nis2_submissions.acknowledged_at IS
    'Immutable authority/CSIRT receipt acknowledgement instant. NULL until acknowledged.';
COMMENT ON COLUMN compliance.nis2_submissions.triaged_at IS
    'Immutable internal triage/hand-off instant. NULL until triaged.';
