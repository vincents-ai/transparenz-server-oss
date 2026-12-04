DROP TRIGGER IF EXISTS nis2_report_events_no_update ON compliance.nis2_report_events;
DROP FUNCTION IF EXISTS compliance.nis2_report_events_append_only();

DROP TABLE IF EXISTS compliance.nis2_submissions;
DROP TABLE IF EXISTS compliance.nis2_report_events;
DROP TABLE IF EXISTS compliance.nis2_reports;
