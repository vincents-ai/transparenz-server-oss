-- Draft (non-binding) NIS2 incident reporting template payloads.
--
-- Stores operator-supplied draft template payloads extracted against the
-- Commission draft implementing act annex (Ares(2026)10961481, initiative 19595).
-- These payloads are DRAFT / NON-BINDING and MUST NOT be treated as an adopted
-- Official Journal template or as an authority submission.

CREATE TABLE compliance.nis2_report_draft_payloads (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES compliance.organizations(id) ON DELETE CASCADE,
    report_id UUID NOT NULL REFERENCES compliance.nis2_reports(id) ON DELETE CASCADE,
    stage TEXT NOT NULL CHECK (stage IN ('early_warning', 'notification', 'final_report')),
    version TEXT NOT NULL,
    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    draft BOOLEAN NOT NULL DEFAULT TRUE,
    draft_status TEXT NOT NULL DEFAULT 'draft_extracted_non_binding',
    created_by TEXT NOT NULL DEFAULT '',
    updated_by TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_nis2_report_draft_payloads_report_stage UNIQUE (report_id, stage),
    CONSTRAINT nis2_report_draft_payloads_version_not_empty CHECK (btrim(version) <> ''),
    CONSTRAINT nis2_report_draft_payloads_draft_true CHECK (draft = TRUE),
    CONSTRAINT nis2_report_draft_payloads_non_binding_status CHECK (draft_status = 'draft_extracted_non_binding')
);

CREATE INDEX idx_nis2_report_draft_payloads_org_report
    ON compliance.nis2_report_draft_payloads(org_id, report_id, stage);

COMMENT ON TABLE compliance.nis2_report_draft_payloads IS
    'DRAFT/NON-BINDING NIS2 template payloads (Ares 2026-10961481 extracted annex). Not an adopted template and not an authority submission.';
