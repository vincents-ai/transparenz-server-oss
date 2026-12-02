ALTER TABLE compliance.cra_submissions
    DROP COLUMN IF EXISTS acknowledged_by,
    DROP COLUMN IF EXISTS acknowledged_at,
    DROP COLUMN IF EXISTS triaged_by,
    DROP COLUMN IF EXISTS triaged_at;
