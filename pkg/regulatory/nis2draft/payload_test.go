package nis2draft

import (
	"testing"
	"time"
)

func minimalEarlyWarningFields() map[string]string {
	return map[string]string{
		"A.1":  "early warning",
		"A.3":  "2026-12-04T10:00:00Z",
		"A.5":  "Example Entity",
		"A.6":  "essential",
		"A.7":  "Jane Doe",
		"A.8":  "jane@example.eu",
		"A.9":  "+31123456789",
		"A.13": "2026-12-04T09:00:00Z",
		"A.15": "Significant outage affecting service availability.",
		"A.17": "energy",
		"A.18": "No",
		"A.20": "No",
	}
}

func TestValidateDraftTemplatePayload_EarlyWarningOK(t *testing.T) {
	got, err := ValidateDraftTemplatePayload(DraftTemplatePayload{
		Version: PayloadVersionDraftAres202610961481V0,
		Stage:   StageEarlyWarning,
		Fields:  minimalEarlyWarningFields(),
	})
	if err != nil {
		t.Fatalf("validate: %v", err)
	}
	if got["A.1"] != "early warning" {
		t.Fatalf("A.1=%q", got["A.1"])
	}
}

func TestValidateDraftTemplatePayload_RejectsUnknownVersion(t *testing.T) {
	_, err := ValidateDraftTemplatePayload(DraftTemplatePayload{Version: "v1-final", Stage: StageEarlyWarning, Fields: minimalEarlyWarningFields()})
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestValidateDraftTemplatePayload_RejectsUnknownField(t *testing.T) {
	fields := minimalEarlyWarningFields()
	fields["Z.9"] = "nope"
	_, err := ValidateDraftTemplatePayload(DraftTemplatePayload{Version: PayloadVersionDraftAres202610961481V0, Stage: StageEarlyWarning, Fields: fields})
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestValidateDraftTemplatePayload_RejectsUnknownStage(t *testing.T) {
	_, err := ValidateDraftTemplatePayload(DraftTemplatePayload{Version: PayloadVersionDraftAres202610961481V0, Stage: "progress", Fields: minimalEarlyWarningFields()})
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestValidateDraftTemplatePayload_RejectsIntermediateNoTemplate(t *testing.T) {
	_, err := ValidateDraftTemplatePayload(DraftTemplatePayload{Version: PayloadVersionDraftAres202610961481V0, Stage: StageIntermediate, Fields: minimalEarlyWarningFields()})
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestValidateDraftTemplatePayload_RejectsFieldNotApplicableToStage(t *testing.T) {
	fields := minimalEarlyWarningFields()
	fields["C.1"] = "cyber attacks" // final report only
	_, err := ValidateDraftTemplatePayload(DraftTemplatePayload{Version: PayloadVersionDraftAres202610961481V0, Stage: StageEarlyWarning, Fields: fields})
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestValidateDraftTemplatePayload_RejectsMissingRequiredField(t *testing.T) {
	fields := minimalEarlyWarningFields()
	delete(fields, "A.13")
	_, err := ValidateDraftTemplatePayload(DraftTemplatePayload{Version: PayloadVersionDraftAres202610961481V0, Stage: StageEarlyWarning, Fields: fields})
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestValidateDraftTemplatePayload_RejectsA1Mismatch(t *testing.T) {
	fields := minimalEarlyWarningFields()
	fields["A.1"] = "final report"
	_, err := ValidateDraftTemplatePayload(DraftTemplatePayload{Version: PayloadVersionDraftAres202610961481V0, Stage: StageEarlyWarning, Fields: fields})
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestValidateDraftTemplatePayload_FinalReportRequiresB1CFields(t *testing.T) {
	fields := map[string]string{
		"A.1":  "final report",
		"A.3":  "2026-12-04T10:00:00Z",
		"A.14": "2026-12-04T08:00:00Z",
		"A.15": "Final description.",
		"A.16": "duration",
		"B.1":  "Observed impact was severe; expected impact reduced.",
		"C.1":  "system failures and software bugs",
		"C.2":  "software bug",
		"C.3":  "2026-12-04T09:30:00Z",
		"C.4":  "Patched and monitored.",
	}
	got, err := ValidateDraftTemplatePayload(DraftTemplatePayload{Version: PayloadVersionDraftAres202610961481V0, Stage: StageFinalReport, Fields: fields})
	if err != nil {
		t.Fatalf("validate: %v", err)
	}
	if got["C.3"] == "" {
		t.Fatal("C.3 missing")
	}
	// Conditional/where-available fields must not be required (A.2 has 'where available' note).
}

func TestValidateDraftTemplatePayload_DoesNotRequireConditionalFields(t *testing.T) {
	fields := minimalEarlyWarningFields()
	// A.19/A.24 are conditional by semantics; must not be required.
	_, err := ValidateDraftTemplatePayload(DraftTemplatePayload{Version: PayloadVersionDraftAres202610961481V0, Stage: StageEarlyWarning, Fields: fields})
	if err != nil {
		t.Fatalf("conditional fields should not be required: %v", err)
	}
}

func TestBuildDraftTemplatePayloadDocument_Metadata(t *testing.T) {
	doc, err := BuildDraftTemplatePayloadDocument("r1", DraftTemplatePayload{
		Version: PayloadVersionDraftAres202610961481V0,
		Stage:   StageEarlyWarning,
		Fields:  minimalEarlyWarningFields(),
	}, time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if !doc.Draft || !doc.NonBinding || doc.Binding {
		t.Fatalf("draft metadata wrong: %+v", doc)
	}
	if doc.DraftStatus != DraftStatusExtracted {
		t.Fatalf("status=%s", doc.DraftStatus)
	}
	if doc.SourceInitiative == "" || doc.SourceDocument == "" {
		t.Fatalf("missing source metadata")
	}
}
