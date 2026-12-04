// SPDX-FileCopyrightText: 2026 Vincent Palmer
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of Transparenz, an open-source CRA compliance server.
// It is licensed under the GNU Affero General Public License v3.0; see LICENSE.

package nis2

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func mustTime(t *testing.T, s string) time.Time {
	t.Helper()
	tm, err := time.Parse(time.RFC3339, s)
	require.NoError(t, err)
	return tm
}

func ptrTime(t time.Time) *time.Time { return &t }

func awareAt(t *testing.T, s string) Awareness {
	t.Helper()
	return Awareness{
		AwarenessAt: mustTime(t, s),
		Source:      AwarenessSourceCERT,
		Evidence:    "cert-ticket-123",
		Reasoning:   "CSIRT notification received and validated",
		RecordedBy:  "user:sec@example.eu",
		RecordedAt:  mustTime(t, s),
	}
}

func newDetectedReport(t *testing.T) Report {
	t.Helper()
	now := mustTime(t, "2026-09-20T09:05:00Z")
	return Report{
		ID:            uuid.New(),
		OrgID:         uuid.New(),
		State:         StateDetected,
		PolicyVersion: PolicyDefault,
		Awareness:     awareAt(t, "2026-09-20T09:00:00Z"),
		DetectedAt:    ptrTime(mustTime(t, "2026-09-20T09:01:00Z")),
		Title:         "Significant ransomware incident",
		Description:   "Production outage with suspected unlawful access",
		CreatedAt:     now,
		UpdatedAt:     now,
	}
}

func classifyReport(t *testing.T) Report {
	t.Helper()
	r := newDetectedReport(t)
	var err error
	r, err = r.TransitionTo(StateAssessingSignificance, "user:sec@example.eu", "triaging significance", mustTime(t, "2026-09-20T09:10:00Z"))
	require.NoError(t, err)
	r, err = r.TransitionTo(StateReportable, "user:sec@example.eu", "confirmed significant incident", mustTime(t, "2026-09-20T09:30:00Z"))
	require.NoError(t, err)
	return r
}

func TestDeadlines_AwarenessAnchored_DefaultProfile(t *testing.T) {
	r := classifyReport(t)
	deadlines, err := r.Deadlines()
	require.NoError(t, err)
	require.Len(t, deadlines, 2, "early warning and notification are derivable; final report waits for notification submission")

	assert.Equal(t, StageEarlyWarning, deadlines[0].Stage)
	assert.Equal(t, "2026-09-21T09:00:00Z", deadlines[0].Due.Format(time.RFC3339))
	assert.Equal(t, AnchorAwareness, deadlines[0].AnchorName)

	assert.Equal(t, StageNotification, deadlines[1].Stage)
	assert.Equal(t, "2026-09-23T09:00:00Z", deadlines[1].Due.Format(time.RFC3339))
	assert.Equal(t, AnchorAwareness, deadlines[1].AnchorName)
}

func TestDeadlines_TrustServiceProvider_NotificationIs24h(t *testing.T) {
	r := classifyReport(t)
	r.PolicyVersion = PolicyTrustServiceProvider
	deadlines, err := r.Deadlines()
	require.NoError(t, err)
	require.Len(t, deadlines, 2)
	assert.Equal(t, "2026-09-21T09:00:00Z", deadlines[0].Due.Format(time.RFC3339))
	assert.Equal(t, "2026-09-21T09:00:00Z", deadlines[1].Due.Format(time.RFC3339), "trust service provider notification shares 24h window")
	assert.Contains(t, deadlines[1].Rule, "trust-service-provider")
}

func TestFinalReportDeadline_OneCalendarMonthFromNotificationSubmission(t *testing.T) {
	r := classifyReport(t)
	var err error
	r, err = r.TransitionTo(StateEarlyWarningDraft, "user:sec@example.eu", "drafting", mustTime(t, "2026-09-20T10:00:00Z"))
	require.NoError(t, err)
	r, err = r.RecordSubmission(Submission{
		Stage:       StageEarlyWarning,
		SubmittedAt: mustTime(t, "2026-09-20T20:00:00Z"),
		SubmittedBy: "user:sec@example.eu",
		Via:         "national_csirt_portal",
	}, "user:sec@example.eu", mustTime(t, "2026-09-20T20:05:00Z"))
	require.NoError(t, err)
	r, err = r.TransitionTo(StateNotificationDraft, "user:sec@example.eu", "drafting notification", mustTime(t, "2026-09-21T08:00:00Z"))
	require.NoError(t, err)
	r, err = r.RecordSubmission(Submission{
		Stage:       StageNotification,
		SubmittedAt: mustTime(t, "2026-09-22T20:00:00Z"),
		SubmittedBy: "user:sec@example.eu",
		Via:         "national_csirt_portal",
	}, "user:sec@example.eu", mustTime(t, "2026-09-22T20:05:00Z"))
	require.NoError(t, err)

	deadlines, err := r.Deadlines()
	require.NoError(t, err)
	require.Len(t, deadlines, 3)
	fr := deadlines[2]
	assert.Equal(t, StageFinalReport, fr.Stage)
	assert.Equal(t, "2026-10-22T20:00:00Z", fr.Due.Format(time.RFC3339), "one calendar month from notification submission")
	assert.Equal(t, AnchorNotificationSubmitted, fr.AnchorName)
}

func TestFinalReportDeadline_MonthEndClamp(t *testing.T) {
	r := classifyReport(t)
	r.Awareness = Awareness{AwarenessAt: mustTime(t, "2026-01-31T10:00:00Z"), Source: AwarenessSourceCERT, Evidence: "cert-1"}
	r, err := r.TransitionTo(StateEarlyWarningDraft, "a", "d", mustTime(t, "2026-01-31T10:10:00Z"))
	require.NoError(t, err)
	r, err = r.RecordSubmission(Submission{Stage: StageEarlyWarning, SubmittedAt: mustTime(t, "2026-01-31T11:00:00Z")}, "a", mustTime(t, "2026-01-31T11:01:00Z"))
	require.NoError(t, err)
	r, err = r.TransitionTo(StateNotificationDraft, "a", "d", mustTime(t, "2026-01-31T12:00:00Z"))
	require.NoError(t, err)
	r, err = r.RecordSubmission(Submission{Stage: StageNotification, SubmittedAt: mustTime(t, "2026-01-31T15:00:00Z")}, "a", mustTime(t, "2026-01-31T15:01:00Z"))
	require.NoError(t, err)

	d, err := ComputeDeadline(r.Anchors(), StageFinalReport, DefaultPolicyProfile())
	require.NoError(t, err)
	assert.Equal(t, "2026-02-28T15:00:00Z", d.Due.Format(time.RFC3339), "Jan 31 + 1 calendar month clamps to Feb 28, not Mar 3")
}

func TestLifecycle_NoSkippingStages(t *testing.T) {
	r := classifyReport(t)
	_, err := r.TransitionTo(StateNotificationDraft, "a", "skip", mustTime(t, "2026-09-20T10:00:00Z"))
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrInvalidReport)
}

func TestLifecycle_HappyPath(t *testing.T) {
	r := classifyReport(t)
	var err error
	r, err = r.TransitionTo(StateEarlyWarningDraft, "u", "draft", mustTime(t, "2026-09-20T10:00:00Z"))
	require.NoError(t, err)
	r, err = r.RecordSubmission(Submission{Stage: StageEarlyWarning, SubmittedAt: mustTime(t, "2026-09-20T20:00:00Z"), CaseReference: "CSIRT-1"}, "u", mustTime(t, "2026-09-20T20:01:00Z"))
	require.NoError(t, err)
	assert.Equal(t, StateEarlyWarningSubmitted, r.State)

	r, err = r.TransitionTo(StateNotificationDraft, "u", "draft", mustTime(t, "2026-09-21T08:00:00Z"))
	require.NoError(t, err)
	r, err = r.RecordSubmission(Submission{Stage: StageNotification, SubmittedAt: mustTime(t, "2026-09-22T10:00:00Z"), CaseReference: "CSIRT-1"}, "u", mustTime(t, "2026-09-22T10:01:00Z"))
	require.NoError(t, err)
	assert.Equal(t, StateNotificationSubmitted, r.State)

	r, err = r.TransitionTo(StateFinalReportDraft, "u", "draft", mustTime(t, "2026-10-01T08:00:00Z"))
	require.NoError(t, err)
	r, err = r.RecordSubmission(Submission{Stage: StageFinalReport, SubmittedAt: mustTime(t, "2026-10-10T10:00:00Z"), CaseReference: "CSIRT-1"}, "u", mustTime(t, "2026-10-10T10:01:00Z"))
	require.NoError(t, err)
	r, err = r.TransitionTo(StateClosed, "u", "complete", mustTime(t, "2026-10-10T10:02:00Z"))
	require.NoError(t, err)
	assert.True(t, r.State.Terminal())
}

func TestSubmission_ImmutableSubmittedAtAndSeparatedAckTriage(t *testing.T) {
	r := classifyReport(t)
	var err error
	r, err = r.TransitionTo(StateEarlyWarningDraft, "u", "draft", mustTime(t, "2026-09-20T10:00:00Z"))
	require.NoError(t, err)
	r, err = r.RecordSubmission(Submission{
		Stage:         StageEarlyWarning,
		SubmittedAt:   mustTime(t, "2026-09-20T20:00:00Z"),
		SubmittedBy:   "user:sec@example.eu",
		Via:           "portal",
		CaseReference: "CSIRT-1",
		PackageDigest: "sha256:abc",
	}, "user:sec@example.eu", mustTime(t, "2026-09-20T20:01:00Z"))
	require.NoError(t, err)

	// Attempt to rewrite submission instant/reference/digest - must keep first.
	r, err = r.RecordSubmission(Submission{
		Stage:         StageEarlyWarning,
		SubmittedAt:   mustTime(t, "2026-09-20T23:59:00Z"),
		SubmittedBy:   "other",
		Via:           "email",
		CaseReference: "CSIRT-CHANGED",
		PackageDigest: "sha256:bad",
	}, "user:sec@example.eu", mustTime(t, "2026-09-20T23:59:01Z"))
	require.NoError(t, err)

	s, ok := r.SubmissionFor(StageEarlyWarning)
	require.True(t, ok)
	assert.Equal(t, "2026-09-20T20:00:00Z", s.SubmittedAt.Format(time.RFC3339))
	assert.Equal(t, "user:sec@example.eu", s.SubmittedBy)
	assert.Equal(t, "portal", s.Via)
	assert.Equal(t, "CSIRT-1", s.CaseReference)
	assert.Equal(t, "sha256:abc", s.PackageDigest)
	assert.Nil(t, s.AcknowledgedAt)
	assert.Nil(t, s.TriagedAt)

	// Record acknowledgement (authority receipt) separately.
	ackAt := mustTime(t, "2026-09-20T20:10:00Z")
	r, err = r.AcknowledgeSubmission(StageEarlyWarning, ackAt, "csirt:bot", mustTime(t, "2026-09-20T20:10:01Z"))
	require.NoError(t, err)
	// Record internal triage separately.
	triageAt := mustTime(t, "2026-09-20T21:00:00Z")
	r, err = r.TriageSubmission(StageEarlyWarning, triageAt, "user:triage@example.eu", mustTime(t, "2026-09-20T21:00:01Z"))
	require.NoError(t, err)

	s, _ = r.SubmissionFor(StageEarlyWarning)
	require.NotNil(t, s.AcknowledgedAt)
	require.NotNil(t, s.TriagedAt)
	assert.Equal(t, "2026-09-20T20:10:00Z", s.AcknowledgedAt.Format(time.RFC3339))
	assert.Equal(t, "csirt:bot", s.AcknowledgedBy)
	assert.Equal(t, "2026-09-20T21:00:00Z", s.TriagedAt.Format(time.RFC3339))
	assert.Equal(t, "user:triage@example.eu", s.TriagedBy)
	// SubmittedAt unchanged.
	assert.Equal(t, "2026-09-20T20:00:00Z", s.SubmittedAt.Format(time.RFC3339))

	// Ack/triage immutable once recorded.
	r, err = r.AcknowledgeSubmission(StageEarlyWarning, mustTime(t, "2026-09-20T22:00:00Z"), "other", mustTime(t, "2026-09-20T22:00:01Z"))
	require.NoError(t, err)
	r, err = r.TriageSubmission(StageEarlyWarning, mustTime(t, "2026-09-20T22:30:00Z"), "other", mustTime(t, "2026-09-20T22:30:01Z"))
	require.NoError(t, err)
	s, _ = r.SubmissionFor(StageEarlyWarning)
	assert.Equal(t, "2026-09-20T20:10:00Z", s.AcknowledgedAt.Format(time.RFC3339))
	assert.Equal(t, "2026-09-20T21:00:00Z", s.TriagedAt.Format(time.RFC3339))
}

func TestSubmission_CannotAcknowledgeOrTriageBeforeSubmission(t *testing.T) {
	r := classifyReport(t)
	_, err := r.AcknowledgeSubmission(StageEarlyWarning, mustTime(t, "2026-09-20T20:10:00Z"), "csirt", mustTime(t, "2026-09-20T20:10:01Z"))
	require.Error(t, err)
	_, err = r.TriageSubmission(StageEarlyWarning, mustTime(t, "2026-09-20T20:10:00Z"), "u", mustTime(t, "2026-09-20T20:10:01Z"))
	require.Error(t, err)
}

func TestDeadlineEvaluate_LateAndMissed(t *testing.T) {
	anchors := Anchors{Awareness: awareAt(t, "2026-09-20T09:00:00Z")}
	d, err := ComputeDeadline(anchors, StageEarlyWarning, DefaultPolicyProfile())
	require.NoError(t, err)
	assert.Equal(t, StatusPending, d.Evaluate(mustTime(t, "2026-09-20T10:00:00Z"), time.Time{}))
	assert.Equal(t, StatusDue, d.Evaluate(mustTime(t, "2026-09-21T06:00:00Z"), time.Time{}))
	assert.Equal(t, StatusMissed, d.Evaluate(mustTime(t, "2026-09-21T09:01:00Z"), time.Time{}))
	assert.Equal(t, StatusSubmitted, d.Evaluate(mustTime(t, "2026-09-21T10:00:00Z"), mustTime(t, "2026-09-21T08:59:59Z")))
	assert.Equal(t, StatusLate, d.Evaluate(mustTime(t, "2026-09-21T10:00:00Z"), mustTime(t, "2026-09-21T09:00:01Z")))
}

func TestUnknownPolicyVersionErrors(t *testing.T) {
	_, err := PolicyProfileFor("art23-made-up")
	require.Error(t, err)
}

func TestReportableRequiresValidAwareness(t *testing.T) {
	r := newDetectedReport(t)
	r.Awareness = Awareness{} // missing
	var err error
	r, err = r.TransitionTo(StateAssessingSignificance, "u", "assess", mustTime(t, "2026-09-20T09:10:00Z"))
	require.NoError(t, err)
	_, err = r.TransitionTo(StateReportable, "u", "sig", mustTime(t, "2026-09-20T09:30:00Z"))
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrInvalidReport)
}

func TestOutstanding_DropsSatisfiedStages(t *testing.T) {
	r := classifyReport(t)
	var err error
	r, err = r.TransitionTo(StateEarlyWarningDraft, "u", "d", mustTime(t, "2026-09-20T10:00:00Z"))
	require.NoError(t, err)
	r, err = r.RecordSubmission(Submission{Stage: StageEarlyWarning, SubmittedAt: mustTime(t, "2026-09-20T20:00:00Z")}, "u", mustTime(t, "2026-09-20T20:01:00Z"))
	require.NoError(t, err)

	out, err := r.Outstanding(mustTime(t, "2026-09-20T21:00:00Z"))
	require.NoError(t, err)
	require.Len(t, out, 1)
	assert.Equal(t, StageNotification, out[0].Stage)
}

func TestAwarenessValidation(t *testing.T) {
	var a Awareness
	require.Error(t, a.Validate())
	a.AwarenessAt = mustTime(t, "2026-09-20T09:00:00Z")
	require.Error(t, a.Validate())
	a.Source = AwarenessSourceCERT
	require.Error(t, a.Validate())
	a.Evidence = "ticket-1"
	require.NoError(t, a.Validate())
}
