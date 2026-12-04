// SPDX-FileCopyrightText: 2026 Vincent Palmer
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of Transparenz, an open-source CRA compliance server.
// It is licensed under the GNU Affero General Public License v3.0; see LICENSE.

package services

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vincents-ai/transparenz-server-oss/internal/testutil"
	"github.com/vincents-ai/transparenz-server-oss/pkg/middleware"
	"github.com/vincents-ai/transparenz-server-oss/pkg/regulatory/nis2"
	"github.com/vincents-ai/transparenz-server-oss/pkg/repository"
)

func TestNIS2Service_Lifecycle(t *testing.T) {
	db := testutil.SetupTestDB(t, "organizations", "nis2_reports", "nis2_report_events", "nis2_submissions")
	org := testutil.CreateTestOrg(t, db)
	ctx := middleware.ContextWithOrgID(context.Background(), org.ID)

	repo := repository.NewNIS2Repository(db)
	svc := NewNIS2Service(repo)

	detectedAt := time.Date(2026, 9, 20, 9, 1, 0, 0, time.UTC)
	created, err := svc.CreateReport(ctx, org.ID, "user:sec@example.eu", CreateNIS2ReportInput{
		ProviderID:  "provider-1",
		Title:       "Significant incident",
		Description: "outage",
		DetectedAt:  &detectedAt,
		Awareness: &NIS2AwarenessInput{
			AwarenessAt: time.Date(2026, 9, 20, 9, 0, 0, 0, time.UTC),
			Source:      string(nis2.AwarenessSourceCERT),
			Evidence:    "cert-ticket-123",
			Reasoning:   "CSIRT notification received",
		},
	})
	require.NoError(t, err)
	require.NotEqual(t, uuid.Nil, created.ID)
	require.Equal(t, string(nis2.StateDetected), created.State)
	require.NotNil(t, created.AwarenessAt)

	got, err := svc.GetReport(ctx, org.ID, created.ID)
	require.NoError(t, err)
	require.Equal(t, created.ID, got.ID)

	list, err := svc.ListReports(ctx, org.ID, 10, 0)
	require.NoError(t, err)
	require.Len(t, list, 1)

	// Transition through to early warning submission.
	_, err = svc.TransitionReport(ctx, org.ID, created.ID, string(nis2.StateAssessingSignificance), "user:sec@example.eu", "triage", time.Date(2026, 9, 20, 9, 10, 0, 0, time.UTC))
	require.NoError(t, err)
	_, err = svc.TransitionReport(ctx, org.ID, created.ID, string(nis2.StateReportable), "user:sec@example.eu", "significant", time.Date(2026, 9, 20, 9, 30, 0, 0, time.UTC))
	require.NoError(t, err)
	_, err = svc.TransitionReport(ctx, org.ID, created.ID, string(nis2.StateEarlyWarningDraft), "user:sec@example.eu", "draft", time.Date(2026, 9, 20, 10, 0, 0, 0, time.UTC))
	require.NoError(t, err)

	submitted, err := svc.RecordSubmission(ctx, org.ID, created.ID, "user:sec@example.eu", NIS2SubmissionInput{
		Stage:         string(nis2.StageEarlyWarning),
		SubmittedAt:   time.Date(2026, 9, 20, 20, 0, 0, 0, time.UTC),
		CaseReference: "CSIRT-1",
		PackageDigest: "sha256:abc",
		Via:           "portal",
	}, time.Date(2026, 9, 20, 20, 1, 0, 0, time.UTC))
	require.NoError(t, err)
	require.Equal(t, string(nis2.StateEarlyWarningSubmitted), submitted.State)
	require.Len(t, submitted.Submissions, 1)

	acked, err := svc.RecordSubmissionAcknowledgement(ctx, org.ID, created.ID, string(nis2.StageEarlyWarning), time.Date(2026, 9, 20, 20, 10, 0, 0, time.UTC), "csirt:bot")
	require.NoError(t, err)
	require.NotNil(t, acked.Submissions[0].AcknowledgedAt)

	triaged, err := svc.RecordSubmissionTriage(ctx, org.ID, created.ID, string(nis2.StageEarlyWarning), time.Date(2026, 9, 20, 21, 0, 0, 0, time.UTC), "user:triage@example.eu")
	require.NoError(t, err)
	require.NotNil(t, triaged.Submissions[0].TriagedAt)

	// Immutable ack.
	_, err = svc.RecordSubmissionAcknowledgement(ctx, org.ID, created.ID, string(nis2.StageEarlyWarning), time.Date(2026, 9, 20, 22, 0, 0, 0, time.UTC), "other")
	require.Error(t, err)
}

func TestNIS2Service_RejectsUnknownPolicyVersion(t *testing.T) {
	db := testutil.SetupTestDB(t, "organizations", "nis2_reports", "nis2_report_events", "nis2_submissions")
	org := testutil.CreateTestOrg(t, db)
	ctx := middleware.ContextWithOrgID(context.Background(), org.ID)

	svc := NewNIS2Service(repository.NewNIS2Repository(db))
	_, err := svc.CreateReport(ctx, org.ID, "user", CreateNIS2ReportInput{PolicyVersion: "nope"})
	require.Error(t, err)
}

func TestNIS2Service_DraftPayload_UpsertGetExport(t *testing.T) {
	db := testutil.SetupTestDB(t, "organizations", "nis2_reports", "nis2_report_events", "nis2_submissions", "nis2_report_draft_payloads")
	org := testutil.CreateTestOrg(t, db)
	ctx := middleware.ContextWithOrgID(context.Background(), org.ID)

	repo := repository.NewNIS2Repository(db)
	svc := NewNIS2Service(repo)

	report, err := svc.CreateReport(ctx, org.ID, "user:sec@example.eu", CreateNIS2ReportInput{
		ProviderID: "provider-1",
		Title:      "Significant incident",
	})
	require.NoError(t, err)

	fields := map[string]string{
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
	row, doc, err := svc.UpsertDraftPayload(ctx, org.ID, report.ID, NIS2DraftPayloadInput{
		Version: "draft_ares_2026_10961481_v0",
		Stage:   "early_warning",
		Fields:  fields,
		Actor:   "user:sec@example.eu",
	}, time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC))
	require.NoError(t, err)
	require.NotNil(t, row)
	require.Equal(t, "early_warning", row.Stage)
	require.Equal(t, "draft_ares_2026_10961481_v0", row.Version)
	require.True(t, row.Draft)
	require.Equal(t, "draft_extracted_non_binding", row.DraftStatus)
	require.NotNil(t, doc)
	require.True(t, doc.Draft)
	require.True(t, doc.NonBinding)
	require.False(t, doc.Binding)

	got, err := svc.GetDraftPayload(ctx, org.ID, report.ID, "early_warning")
	require.NoError(t, err)
	require.Equal(t, row.ID, got.ID)

	exported, err := svc.ExportDraftPayload(ctx, org.ID, report.ID, "early_warning", time.Date(2026, 12, 4, 13, 0, 0, 0, time.UTC))
	require.NoError(t, err)
	require.True(t, exported.Draft)
	require.True(t, exported.NonBinding)
	require.False(t, exported.Binding)
	require.Equal(t, "draft_extracted_non_binding", exported.DraftStatus)
	require.Equal(t, "early_warning", exported.Stage)
	require.Equal(t, "Example Entity", exported.Fields["A.5"])

	// Update (upsert) keeps same stage row.
	fields["A.15"] = "Updated description."
	row2, _, err := svc.UpsertDraftPayload(ctx, org.ID, report.ID, NIS2DraftPayloadInput{
		Version: "draft_ares_2026_10961481_v0",
		Stage:   "early_warning",
		Fields:  fields,
		Actor:   "user:sec@example.eu",
	}, time.Date(2026, 12, 4, 14, 0, 0, 0, time.UTC))
	require.NoError(t, err)
	require.Equal(t, row.ID, row2.ID)

	exported2, err := svc.ExportDraftPayload(ctx, org.ID, report.ID, "early_warning", time.Date(2026, 12, 4, 15, 0, 0, 0, time.UTC))
	require.NoError(t, err)
	require.Equal(t, "Updated description.", exported2.Fields["A.15"])
}

func TestNIS2Service_DraftPayload_ValidationFailClosed(t *testing.T) {
	db := testutil.SetupTestDB(t, "organizations", "nis2_reports", "nis2_report_events", "nis2_submissions", "nis2_report_draft_payloads")
	org := testutil.CreateTestOrg(t, db)
	ctx := middleware.ContextWithOrgID(context.Background(), org.ID)
	svc := NewNIS2Service(repository.NewNIS2Repository(db))
	report, err := svc.CreateReport(ctx, org.ID, "user:sec@example.eu", CreateNIS2ReportInput{Title: "x"})
	require.NoError(t, err)

	_, _, err = svc.UpsertDraftPayload(ctx, org.ID, report.ID, NIS2DraftPayloadInput{
		Version: "final-v1", Stage: "early_warning", Fields: map[string]string{"A.1": "early warning"}, Actor: "u",
	}, time.Now())
	require.Error(t, err)

	_, _, err = svc.UpsertDraftPayload(ctx, org.ID, report.ID, NIS2DraftPayloadInput{
		Version: "draft_ares_2026_10961481_v0", Stage: "early_warning", Fields: map[string]string{"A.1": "early warning", "Z.9": "bad"}, Actor: "u",
	}, time.Now())
	require.Error(t, err)

	_, _, err = svc.UpsertDraftPayload(ctx, org.ID, report.ID, NIS2DraftPayloadInput{
		Version: "draft_ares_2026_10961481_v0", Stage: "intermediate", Fields: map[string]string{"A.1": "early warning"}, Actor: "u",
	}, time.Now())
	require.Error(t, err)

	_, err = svc.GetDraftPayload(ctx, org.ID, report.ID, "progress")
	require.Error(t, err)
}
