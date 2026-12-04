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
