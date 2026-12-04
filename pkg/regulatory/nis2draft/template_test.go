package nis2draft

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func sampleIncident() IncidentInput {
	awareness := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	detected := time.Date(2026, 12, 1, 10, 15, 0, 0, time.UTC)
	notified := time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC)
	return IncidentInput{
		ID:                "11111111-1111-1111-1111-111111111111",
		OrgID:             "22222222-2222-2222-2222-222222222222",
		Title:             "Example significant incident",
		Description:       "Non-binding example for template mapping tests.",
		Category:          "outage",
		Severity:          "high",
		EntityClass:       "essential",
		PolicyVersion:     "art23-default",
		DetectedAt:        &detected,
		AwarenessAt:       &awareness,
		AwarenessSource:   "internal_telemetry",
		AwarenessEvidence: "ticket:INC-42",
		NotifiedAt:        &notified,
		CsirtReference:    "CSIRT-CASE-123",
	}
}

func TestBuildEarlyWarningDraft_ContainsConfirmedFields(t *testing.T) {
	in := sampleIncident()
	got, err := BuildDraft(StageEarlyWarning, in, time.Date(2026, 12, 1, 11, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("BuildDraft: %v", err)
	}
	if !got.Draft {
		t.Fatalf("expected draft=true")
	}
	if got.Version != TemplateVersionDraftV0 {
		t.Fatalf("version=%s", got.Version)
	}
	if got.Stage != StageEarlyWarning {
		t.Fatalf("stage=%s", got.Stage)
	}
	if len(got.UnknownAnnexFields) == 0 {
		t.Fatalf("expected unknown annex fields to be reported")
	}
	seen := map[string]bool{}
	for _, f := range got.Fields {
		seen[f.ID] = true
	}
	for _, id := range []string{"incident_id", "awareness_at", "policy_version", "csirt_reference"} {
		if !seen[id] {
			t.Fatalf("missing confirmed field %s", id)
		}
	}
}

func TestBuildDraft_ReportsUnknownAnnexFields(t *testing.T) {
	in := sampleIncident()
	got, err := BuildDraft(StageNotification, in, time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("BuildDraft: %v", err)
	}
	if len(got.UnknownAnnexFields) < 3 {
		t.Fatalf("expected explicit unknown annex placeholders, got %d", len(got.UnknownAnnexFields))
	}
}

func TestBuildFinalReportDraft_RequiresNotificationAnchor(t *testing.T) {
	in := sampleIncident()
	in.NotifiedAt = nil
	_, err := BuildDraft(StageFinalReport, in, time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC))
	if err == nil {
		t.Fatalf("expected error when notified_at missing")
	}
}

func TestDraftJSONFixture_RoundTrip(t *testing.T) {
	in := sampleIncident()
	in.NotifiedAt = nil
	got, err := BuildDraft(StageEarlyWarning, in, time.Date(2026, 12, 1, 11, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("BuildDraft: %v", err)
	}
	b, err := json.MarshalIndent(got, "", "  ")
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	fixture := filepath.Join("testdata", "early_warning.minimal.json")
	want, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	var gotMap, wantMap any
	if err := json.Unmarshal(b, &gotMap); err != nil {
		t.Fatalf("unmarshal got: %v", err)
	}
	if err := json.Unmarshal(want, &wantMap); err != nil {
		t.Fatalf("unmarshal want: %v", err)
	}
	gb, _ := json.Marshal(gotMap)
	wb, _ := json.Marshal(wantMap)
	if string(gb) != string(wb) {
		t.Fatalf("fixture drift\n got: %s\nwant: %s", string(gb), string(wb))
	}
}

func TestDraftAnnexCatalog_ContainsExtractedFields(t *testing.T) {
	all := DraftAnnexCatalogV0()
	if len(all) != 33 {
		t.Fatalf("expected 33 extracted fields (A.1-A.26,B.1-B.2,C.1-C.5), got %d", len(all))
	}
	seen := map[string]AnnexFieldSpec{}
	for _, f := range all {
		seen[f.Code] = f
	}
	for _, code := range []string{"A.1", "A.13", "A.20", "B.1", "B.2", "C.1", "C.5"} {
		if _, ok := seen[code]; !ok {
			t.Fatalf("missing catalog field %s", code)
		}
	}
	if !seen["A.13"].MandatoryEarlyWarning {
		t.Fatalf("A.13 should be mandatory for early warning per extracted annex")
	}
	if seen["A.13"].Notes == "" {
		t.Fatalf("A.13 should note awareness semantics")
	}
	ew := CatalogFieldsForStage(StageEarlyWarning)
	if len(ew) != 26 {
		t.Fatalf("early warning should include A.1-A.26 (26 fields), got %d", len(ew))
	}
	n := CatalogFieldsForStage(StageNotification)
	if len(n) != 28 {
		t.Fatalf("notification should include A.1-A.26+B.1-B.2 (28 fields), got %d", len(n))
	}
	fr := CatalogFieldsForStage(StageFinalReport)
	if len(fr) != 33 {
		t.Fatalf("final report should include A.1-A.26+B.1-B.2+C.1-C.5 (33 fields), got %d", len(fr))
	}
	// No intermediate template in draft annex: catalog has no intermediate-only stage.
	inter := CatalogFieldsForStage(StageIntermediate)
	if len(inter) != 0 {
		t.Fatalf("draft annex has no intermediate template; got %d fields", len(inter))
	}
}

func TestIntermediateDraft_ReportsNoTemplateGap(t *testing.T) {
	in := sampleIncident()
	got, err := BuildDraft(StageIntermediate, in, time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("BuildDraft: %v", err)
	}
	found := false
	for _, s := range got.UnknownAnnexFields {
		if s == "DRAFT-EXTRACTED: no intermediate/progress report template present in draft annex (only early warning/notification/final report); confirm on adoption" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected intermediate no-template gap to be reported, got %#v", got.UnknownAnnexFields)
	}
}
