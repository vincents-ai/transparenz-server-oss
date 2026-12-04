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
