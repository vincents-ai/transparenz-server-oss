package repository

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vincents-ai/transparenz-server-oss/internal/testutil"
	"github.com/vincents-ai/transparenz-server-oss/pkg/middleware"
	"github.com/vincents-ai/transparenz-server-oss/pkg/regulatory/nis2"
)

func mustTime(t *testing.T, s string) time.Time {
	t.Helper()
	tm, err := time.Parse(time.RFC3339, s)
	require.NoError(t, err)
	return tm
}

func ptrTime(t time.Time) *time.Time { return &t }

func baseNIS2Report(t *testing.T, orgID uuid.UUID) nis2.Report {
	t.Helper()
	now := mustTime(t, "2026-09-20T09:05:00Z")
	return nis2.Report{
		ID:            uuid.New(),
		OrgID:         orgID,
		ProviderID:    "provider-1",
		State:         nis2.StateDetected,
		PolicyVersion: nis2.PolicyDefault,
		Awareness: nis2.Awareness{
			AwarenessAt: mustTime(t, "2026-09-20T09:00:00Z"),
			Source:      nis2.AwarenessSourceCERT,
			Evidence:    "cert-ticket-123",
			Reasoning:   "CSIRT notification received",
			RecordedBy:  "user:sec@example.eu",
			RecordedAt:  mustTime(t, "2026-09-20T09:00:00Z"),
		},
		DetectedAt:  ptrTime(mustTime(t, "2026-09-20T09:01:00Z")),
		Title:       "Significant incident",
		Description: "outage",
		CreatedAt:   now,
		UpdatedAt:   now,
		Decisions: []nis2.Decision{{
			At:     now,
			From:   "",
			To:     nis2.StateDetected,
			Actor:  "user:sec@example.eu",
			Reason: "report opened",
		}},
	}
}

func TestNIS2Repository_CreateGetListUpdate(t *testing.T) {
	db := testutil.SetupTestDB(t, "organizations", "nis2_reports", "nis2_report_events", "nis2_submissions")
	org := testutil.CreateTestOrg(t, db)
	repo := NewNIS2Repository(db)
	ctx := middleware.ContextWithOrgID(context.Background(), org.ID)

	report := baseNIS2Report(t, org.ID)
	require.NoError(t, repo.Create(ctx, report))

	got, err := repo.GetByID(ctx, org.ID, report.ID)
	require.NoError(t, err)
	require.Equal(t, string(nis2.StateDetected), got.State)
	require.Equal(t, "provider-1", got.ProviderID)
	require.Equal(t, "Significant incident", got.Title)
	require.NotNil(t, got.AwarenessAt)
	require.Equal(t, "cert-ticket-123", got.AwarenessEvidence)
	require.Len(t, got.Events, 1)

	list, err := repo.List(ctx, org.ID, 10, 0)
	require.NoError(t, err)
	require.Len(t, list, 1)

	err = repo.Update(ctx, org.ID, report.ID, map[string]any{
		"title":          "Updated title",
		"national_csirt": "csirt-de",
	})
	require.NoError(t, err)

	got, err = repo.GetByID(ctx, org.ID, report.ID)
	require.NoError(t, err)
	require.Equal(t, "Updated title", got.Title)
	require.Equal(t, "csirt-de", got.NationalCSIRT)

	// Forbidden field
	err = repo.Update(ctx, org.ID, report.ID, map[string]any{"state": "CLOSED"})
	require.Error(t, err)
}

func TestNIS2Repository_Transition_AppendsDecision(t *testing.T) {
	db := testutil.SetupTestDB(t, "organizations", "nis2_reports", "nis2_report_events", "nis2_submissions")
	org := testutil.CreateTestOrg(t, db)
	repo := NewNIS2Repository(db)
	ctx := middleware.ContextWithOrgID(context.Background(), org.ID)

	report := baseNIS2Report(t, org.ID)
	require.NoError(t, repo.Create(ctx, report))

	updated, err := repo.Transition(ctx, report, nis2.StateAssessingSignificance, "user:sec@example.eu", "triaging", mustTime(t, "2026-09-20T09:10:00Z"))
	require.NoError(t, err)
	require.Equal(t, nis2.StateAssessingSignificance, updated.State)

	got, err := repo.GetByID(ctx, org.ID, report.ID)
	require.NoError(t, err)
	require.Equal(t, string(nis2.StateAssessingSignificance), got.State)
	require.Len(t, got.Events, 2)

	// Stale transition should fail.
	_, err = repo.Transition(ctx, report, nis2.StateAssessingSignificance, "user:sec@example.eu", "again", mustTime(t, "2026-09-20T09:11:00Z"))
	require.Error(t, err)
}

func TestNIS2Repository_RecordSubmission_ImmutableAndAckTriage(t *testing.T) {
	db := testutil.SetupTestDB(t, "organizations", "nis2_reports", "nis2_report_events", "nis2_submissions")
	org := testutil.CreateTestOrg(t, db)
	repo := NewNIS2Repository(db)
	ctx := middleware.ContextWithOrgID(context.Background(), org.ID)

	report := baseNIS2Report(t, org.ID)
	require.NoError(t, repo.Create(ctx, report))

	// Move to early warning draft.
	report, err := repo.Transition(ctx, report, nis2.StateAssessingSignificance, "user:sec@example.eu", "triage", mustTime(t, "2026-09-20T09:10:00Z"))
	require.NoError(t, err)
	report, err = repo.Transition(ctx, report, nis2.StateReportable, "user:sec@example.eu", "significant", mustTime(t, "2026-09-20T09:30:00Z"))
	require.NoError(t, err)
	report, err = repo.Transition(ctx, report, nis2.StateEarlyWarningDraft, "user:sec@example.eu", "draft", mustTime(t, "2026-09-20T10:00:00Z"))
	require.NoError(t, err)

	submittedAt := mustTime(t, "2026-09-20T20:00:00Z")
	report, err = repo.RecordSubmission(ctx, report, nis2.Submission{
		Stage:         nis2.StageEarlyWarning,
		SubmittedAt:   submittedAt,
		CaseReference: "CSIRT-1",
		PackageDigest: "sha256:abc",
		SubmittedBy:   "user:sec@example.eu",
		Via:           "portal",
	}, "user:sec@example.eu", mustTime(t, "2026-09-20T20:01:00Z"))
	require.NoError(t, err)
	require.Equal(t, nis2.StateEarlyWarningSubmitted, report.State)

	// Attempt to rewrite submission instant/reference/digest - must keep first.
	report, err = repo.RecordSubmission(ctx, report, nis2.Submission{
		Stage:         nis2.StageEarlyWarning,
		SubmittedAt:   mustTime(t, "2026-09-20T23:59:00Z"),
		CaseReference: "CHANGED",
		PackageDigest: "sha256:bad",
		SubmittedBy:   "other",
		Via:           "email",
	}, "user:sec@example.eu", mustTime(t, "2026-09-20T23:59:01Z"))
	require.NoError(t, err)

	got, err := repo.GetByID(ctx, org.ID, report.ID)
	require.NoError(t, err)
	require.Len(t, got.Submissions, 1)
	sub := got.Submissions[0]
	require.Equal(t, "2026-09-20T20:00:00Z", sub.SubmittedAt.UTC().Format(time.RFC3339))
	require.Equal(t, "CSIRT-1", sub.CaseReference)
	require.Equal(t, "sha256:abc", sub.PackageDigest)
	require.Equal(t, "user:sec@example.eu", sub.SubmittedBy)
	require.Equal(t, "portal", sub.Via)
	require.Nil(t, sub.AcknowledgedAt)
	require.Nil(t, sub.TriagedAt)

	// Ack/triage.
	ackAt := mustTime(t, "2026-09-20T20:10:00Z")
	require.NoError(t, repo.RecordSubmissionAcknowledgement(ctx, org.ID, report.ID, nis2.StageEarlyWarning, ackAt, "csirt:bot"))
	triageAt := mustTime(t, "2026-09-20T21:00:00Z")
	require.NoError(t, repo.RecordSubmissionTriage(ctx, org.ID, report.ID, nis2.StageEarlyWarning, triageAt, "user:triage@example.eu"))

	got, err = repo.GetByID(ctx, org.ID, report.ID)
	require.NoError(t, err)
	sub = got.Submissions[0]
	require.NotNil(t, sub.AcknowledgedAt)
	require.NotNil(t, sub.TriagedAt)
	require.Equal(t, "2026-09-20T20:10:00Z", sub.AcknowledgedAt.UTC().Format(time.RFC3339))
	require.Equal(t, "csirt:bot", sub.AcknowledgedBy)
	require.Equal(t, "2026-09-20T21:00:00Z", sub.TriagedAt.UTC().Format(time.RFC3339))
	require.Equal(t, "user:triage@example.eu", sub.TriagedBy)

	// Immutable once recorded.
	err = repo.RecordSubmissionAcknowledgement(ctx, org.ID, report.ID, nis2.StageEarlyWarning, mustTime(t, "2026-09-20T22:00:00Z"), "other")
	require.Error(t, err)
	err = repo.RecordSubmissionTriage(ctx, org.ID, report.ID, nis2.StageEarlyWarning, mustTime(t, "2026-09-20T22:30:00Z"), "other")
	require.Error(t, err)

	got, err = repo.GetByID(ctx, org.ID, report.ID)
	require.NoError(t, err)
	sub = got.Submissions[0]
	require.Equal(t, "2026-09-20T20:10:00Z", sub.AcknowledgedAt.UTC().Format(time.RFC3339))
	require.Equal(t, "2026-09-20T21:00:00Z", sub.TriagedAt.UTC().Format(time.RFC3339))
}

func TestNIS2Repository_AckTriageRequireSubmission(t *testing.T) {
	db := testutil.SetupTestDB(t, "organizations", "nis2_reports", "nis2_report_events", "nis2_submissions")
	org := testutil.CreateTestOrg(t, db)
	repo := NewNIS2Repository(db)
	ctx := middleware.ContextWithOrgID(context.Background(), org.ID)

	report := baseNIS2Report(t, org.ID)
	require.NoError(t, repo.Create(ctx, report))

	err := repo.RecordSubmissionAcknowledgement(ctx, org.ID, report.ID, nis2.StageEarlyWarning, mustTime(t, "2026-09-20T20:10:00Z"), "csirt:bot")
	require.Error(t, err)
	err = repo.RecordSubmissionTriage(ctx, org.ID, report.ID, nis2.StageEarlyWarning, mustTime(t, "2026-09-20T20:10:00Z"), "user")
	require.Error(t, err)
}
