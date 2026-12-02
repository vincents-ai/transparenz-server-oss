-- CRA dissemination evidence.
--
-- Dissemination is separate from the original submission. A CRASubmission
-- records the manufacturer's filing to the coordinating CSIRT via the SRP.
-- Dissemination records downstream sharing/availability evidence: simultaneous
-- availability to ENISA, sharing with other concerned CSIRTs, and any
-- exceptional dissemination decisions (delayed/withheld) with their reasons.
--
-- Rows are append-only evidence: a dissemination decision must not be rewritten
-- after the fact.

CREATE TABLE compliance.cra_disseminations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES compliance.organizations(id) ON DELETE CASCADE,
    report_id UUID NOT NULL REFERENCES compliance.cra_reports(id) ON DELETE CASCADE,

    target TEXT NOT NULL CHECK (target IN ('enisa', 'coordinating_csirt', 'concerned_csirt')),
    target_id TEXT NOT NULL DEFAULT '',
    country TEXT NOT NULL DEFAULT '',
    decision TEXT NOT NULL CHECK (decision IN ('shared', 'delayed', 'withheld', 'pending')),
    decided_at TIMESTAMPTZ,
    actor TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    evidence TEXT[] NOT NULL DEFAULT '{}',
    submission_stage TEXT NOT NULL DEFAULT '' CHECK (submission_stage = '' OR submission_stage IN (
        'EARLY_WARNING', 'NOTIFICATION_72H', 'FINAL_REPORT'
    )),

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT cra_disseminations_delayed_withheld_requires_reason
        CHECK (decision NOT IN ('delayed', 'withheld') OR btrim(reason) <> '')
);

CREATE INDEX idx_cra_disseminations_report
    ON compliance.cra_disseminations(report_id, created_at);
CREATE INDEX idx_cra_disseminations_org
    ON compliance.cra_disseminations(org_id);

CREATE OR REPLACE FUNCTION compliance.cra_disseminations_append_only()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'compliance.cra_disseminations is append-only (attempted %)', TG_OP;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER cra_disseminations_append_only
    BEFORE UPDATE OR DELETE ON compliance.cra_disseminations
    FOR EACH ROW EXECUTE FUNCTION compliance.cra_disseminations_append_only();
