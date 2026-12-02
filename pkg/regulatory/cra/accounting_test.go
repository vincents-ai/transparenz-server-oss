// SPDX-FileCopyrightText: 2026 Vincent Palmer
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of Transparenz, an open-source CRA compliance server.
// It is licensed under the GNU Affero General Public License v3.0; see LICENSE.

package cra

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewAccounting_CountsStageSubmissionsByStageAndEventType(t *testing.T) {
	now := time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)
	reports := []Report{
		{
			ID: uuid.New(), EventType: EventTypeAEV,
			Submissions: []Submission{
				{Stage: StageEarlyWarning, SubmittedAt: now},
				{Stage: StageNotification72h, SubmittedAt: now},
				{Stage: StageFinalReport, SubmittedAt: now},
			},
		},
		{
			ID: uuid.New(), EventType: EventTypeAEV,
			Submissions: []Submission{
				{Stage: StageEarlyWarning, SubmittedAt: now},
				{Stage: StageNotification72h, SubmittedAt: now},
			},
		},
		{
			ID: uuid.New(), EventType: EventTypeSI,
			Submissions: []Submission{
				{Stage: StageEarlyWarning, SubmittedAt: now},
				{Stage: StageFinalReport, SubmittedAt: now},
			},
		},
		{
			ID:          uuid.New(), // event type undetermined - must remain visible, not dropped
			Submissions: []Submission{{Stage: StageEarlyWarning, SubmittedAt: now}},
		},
	}

	a := NewAccounting(reports)

	assert.Equal(t, 4, a.TotalReports)
	assert.Equal(t, 4, a.SubmissionsByStage[StageEarlyWarning])
	assert.Equal(t, 2, a.SubmissionsByStage[StageNotification72h])
	assert.Equal(t, 2, a.SubmissionsByStage[StageFinalReport])

	aevFinal, err := a.FinalReportCountByEventType(EventTypeAEV)
	require.NoError(t, err)
	siFinal, err := a.FinalReportCountByEventType(EventTypeSI)
	require.NoError(t, err)
	assert.Equal(t, 1, aevFinal)
	assert.Equal(t, 1, siFinal)
	assert.Equal(t, 0, a.SubmissionsByStageAndEventType[StageFinalReport][""])
}

func TestNewAccounting_FinalReportCountIsStageSubmissionCount(t *testing.T) {
	now := time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)
	reports := []Report{
		{
			ID: uuid.New(), EventType: EventTypeAEV,
			State: StateFinalReportSubmitted, // state alone does not create a submission record
		},
		{
			ID: uuid.New(), EventType: EventTypeAEV,
			State:       StateClosed,
			Submissions: []Submission{{Stage: StageFinalReport, SubmittedAt: now}},
		},
	}

	a := NewAccounting(reports)
	assert.Equal(t, 1, a.FinalReportCount(), "only recorded FINAL_REPORT stage submissions count as final reports")
}

func TestReconcileFinalReportBreakdown_RejectsBSI2026Inconsistency(t *testing.T) {
	// Bundestag government response (as of 5 Nov 2026) reported 7 final reports
	// headline, but the breakdown listed 54 AEV and 21 SI final reports (=75).
	// These figures cannot describe the same population under the same
	// definition. Transparenz must reject the inconsistency rather than pick a
	// winner or normalise the numbers.
	headline := 7
	err := ReconcileFinalReportBreakdown(&headline, 54, 21)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "headline=7")
	assert.Contains(t, err.Error(), "AEV+SI breakdown=75")
	assert.Contains(t, err.Error(), "54+21")
	assert.Contains(t, err.Error(), "do not use either figure")
}

func TestReconcileFinalReportBreakdown_AcceptsConsistentBreakdown(t *testing.T) {
	headline := 75
	require.NoError(t, ReconcileFinalReportBreakdown(&headline, 54, 21))
	require.NoError(t, ReconcileFinalReportBreakdown(nil, 54, 21))
}

func TestReconcileFinalReportBreakdown_RejectsNegativeCounts(t *testing.T) {
	require.Error(t, ReconcileFinalReportBreakdown(nil, -1, 0))
	headline := -1
	require.Error(t, ReconcileFinalReportBreakdown(&headline, 0, 0))
}

func TestFinalReportCountByEventType_RequiresValidClass(t *testing.T) {
	a := NewAccounting(nil)
	_, err := a.FinalReportCountByEventType("")
	require.Error(t, err)
	_, err = a.FinalReportCountByEventType(EventType("NOT_A_CLASS"))
	require.Error(t, err)
}

func TestSubmission_SeparatesSubmissionReceiptAndTriageEvents(t *testing.T) {
	submitted := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	ack := submitted.Add(2 * time.Hour)
	triaged := submitted.Add(3 * time.Hour)

	s := Submission{
		Stage:          StageFinalReport,
		SubmittedAt:    submitted,
		CaseReference:  "SRP-2026-0001",
		AcknowledgedAt: &ack,
		AcknowledgedBy: "authority:csirt",
		TriagedAt:      &triaged,
		TriagedBy:      "user:triage@example.eu",
	}

	assert.Equal(t, submitted, s.SubmittedAt, "submission instant is the manufacturer filing event")
	require.NotNil(t, s.AcknowledgedAt)
	assert.Equal(t, ack, *s.AcknowledgedAt, "acknowledgement is a distinct authority receipt event")
	require.NotNil(t, s.TriagedAt)
	assert.Equal(t, triaged, *s.TriagedAt, "triage is a distinct internal hand-off event")
	assert.NotEqual(t, s.SubmittedAt, *s.AcknowledgedAt)
	assert.NotEqual(t, *s.AcknowledgedAt, *s.TriagedAt)
}
