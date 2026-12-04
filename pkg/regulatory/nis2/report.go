// SPDX-FileCopyrightText: 2026 Vincent Palmer
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of Transparenz, an open-source CRA compliance server.
// It is licensed under the GNU Affero General Public License v3.0; see LICENSE.

package nis2

import (
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// Report is the regulatory object: one NIS2 Art. 23 reporting cycle for one
// significant incident.
type Report struct {
	ID    uuid.UUID `json:"id"`
	OrgID uuid.UUID `json:"org_id"`

	// ProviderID is the essential/important entity the obligation is owed by.
	// Optional at model level but should be set by callers that know it.
	ProviderID string `json:"provider_id,omitempty"`

	State State `json:"state"`

	// PolicyVersion selects the reporting windows. It is stored on the report so
	// historical deadlines remain interpretable.
	PolicyVersion PolicyVersion `json:"policy_version"`

	// Awareness is the clock anchor for early warning and notification.
	Awareness Awareness `json:"awareness"`

	// DetectedAt is when the incident was recorded/detected by the system. It is
	// NOT the Art. 23 clock anchor.
	DetectedAt *time.Time `json:"detected_at,omitempty"`

	Title       string `json:"title"`
	Description string `json:"description,omitempty"`

	// NationalCSIRT identifies the receiving CSIRT/competent authority channel
	// selected by the operator. This is routing metadata, not a submission fact.
	NationalCSIRT string `json:"national_csirt,omitempty"`

	// IncidentCategory is an operator-supplied classification. Draft annex
	// taxonomy is not assumed.
	IncidentCategory string `json:"incident_category,omitempty"`

	// SignificantIncident is the operator's significance determination.
	// nil means not determined yet.
	SignificantIncident *bool `json:"significant_incident,omitempty"`

	// Submissions records actual stage submissions and their receipt/triage
	// facts. These are immutable once recorded.
	Submissions []Submission `json:"submissions,omitempty"`

	// Decisions is the ordered decision log.
	Decisions []Decision `json:"decisions,omitempty"`

	// DispositionReason explains a non-reportable exit.
	DispositionReason string `json:"disposition_reason,omitempty"`

	// DuplicateOf references the report that already carries this duty.
	DuplicateOf *uuid.UUID `json:"duplicate_of,omitempty"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Submission records an actual submission of a NIS2 stage.
//
// SubmittedAt, AcknowledgedAt and TriagedAt are distinct events with distinct
// timestamps. The first recorded instant is immutable for each.
type Submission struct {
	Stage Stage `json:"stage"`

	// SubmittedAt is the real submission instant to the selected CSIRT/authority
	// channel. It anchors the final-report deadline.
	SubmittedAt time.Time `json:"submitted_at"`

	// CaseReference is the identifier returned by the receiving authority.
	CaseReference string `json:"case_reference,omitempty"`

	// PackageDigest is the SHA-256 of the submitted package bytes, when a
	// package was produced.
	PackageDigest string `json:"package_digest,omitempty"`

	// SubmittedBy is the principal that made the submission.
	SubmittedBy string `json:"submitted_by,omitempty"`

	// Via records the transport/channel used (e.g. national_csirt_portal).
	Via string `json:"via,omitempty"`

	// AcknowledgedAt is when the receiving authority acknowledged receipt.
	// Immutable once recorded.
	AcknowledgedAt *time.Time `json:"acknowledged_at,omitempty"`
	AcknowledgedBy string     `json:"acknowledged_by,omitempty"`

	// TriagedAt is when the submission was triaged internally for hand-off.
	// Immutable once recorded.
	TriagedAt *time.Time `json:"triaged_at,omitempty"`
	TriagedBy string     `json:"triaged_by,omitempty"`
}

// Decision is one entry in the retained decision log.
type Decision struct {
	At       time.Time `json:"at"`
	From     State     `json:"from,omitempty"`
	To       State     `json:"to"`
	Actor    string    `json:"actor"`
	Reason   string    `json:"reason,omitempty"`
	Evidence []string  `json:"evidence,omitempty"`
}

// ErrInvalidReport is returned when a report cannot legally change state.
var ErrInvalidReport = errors.New("nis2: report is not in a state that permits this change")

// ErrInvalidSubmission is returned when a submission record is invalid.
var ErrInvalidSubmission = errors.New("nis2: invalid submission")

// State is a position in the NIS2 reporting lifecycle.
type State string

const (
	StateDetected              State = "DETECTED"
	StateAssessingSignificance State = "ASSESSING_SIGNIFICANCE"
	StateReportable            State = "REPORTABLE_SIGNIFICANT_INCIDENT"
	StateEarlyWarningDraft     State = "EARLY_WARNING_DRAFT"
	StateEarlyWarningSubmitted State = "EARLY_WARNING_SUBMITTED"
	StateNotificationDraft     State = "NOTIFICATION_DRAFT"
	StateNotificationSubmitted State = "NOTIFICATION_SUBMITTED"
	StateFinalReportDraft      State = "FINAL_REPORT_DRAFT"
	StateFinalReportSubmitted  State = "FINAL_REPORT_SUBMITTED"
	StateClosed                State = "CLOSED"
	StateNotReportable         State = "NOT_REPORTABLE"
	StateFalsePositive         State = "FALSE_POSITIVE"
	StateDuplicate             State = "DUPLICATE"
	StateUnderInvestigation    State = "UNDER_INVESTIGATION"
)

// Terminal reports whether no further transition is expected.
func (s State) Terminal() bool {
	switch s {
	case StateClosed, StateNotReportable, StateFalsePositive, StateDuplicate:
		return true
	}
	return false
}

// Classified reports whether s is a disposition reached from assessment.
func (s State) Classified() bool {
	switch s {
	case StateReportable, StateNotReportable, StateFalsePositive, StateDuplicate:
		return true
	}
	return false
}

var transitionTable = map[State]map[State]bool{
	StateDetected: {
		StateAssessingSignificance: true,
		StateFalsePositive:         true,
		StateDuplicate:             true,
	},
	StateAssessingSignificance: {
		StateReportable:         true,
		StateNotReportable:      true,
		StateFalsePositive:      true,
		StateDuplicate:          true,
		StateUnderInvestigation: true,
	},
	StateUnderInvestigation: {
		StateAssessingSignificance: true,
		StateReportable:            true,
		StateNotReportable:         true,
		StateFalsePositive:         true,
		StateDuplicate:             true,
	},
	StateReportable: {
		StateEarlyWarningDraft:     true,
		StateAssessingSignificance: true,
		StateNotReportable:         true,
	},
	StateEarlyWarningDraft: {
		StateEarlyWarningSubmitted: true,
		StateAssessingSignificance: true,
	},
	StateEarlyWarningSubmitted: {
		StateNotificationDraft: true,
	},
	StateNotificationDraft: {
		StateNotificationSubmitted: true,
		StateAssessingSignificance: true,
	},
	StateNotificationSubmitted: {
		StateFinalReportDraft: true,
	},
	StateFinalReportDraft: {
		StateFinalReportSubmitted:  true,
		StateAssessingSignificance: true,
	},
	StateFinalReportSubmitted: {
		StateClosed: true,
	},
	StateClosed:        {},
	StateNotReportable: {},
	StateFalsePositive: {},
	StateDuplicate:     {},
}

// CanTransition reports whether from -> to is permitted.
func CanTransition(from, to State) bool {
	if from == to {
		return false
	}
	return transitionTable[from][to]
}

// TransitionTo validates and applies a state transition, returning a new report.
// A rejected transition leaves the original report untouched.
func (r Report) TransitionTo(to State, actor, reason string, now time.Time) (Report, error) {
	if now.IsZero() {
		now = time.Now()
	}
	if !CanTransition(r.State, to) {
		return r, fmt.Errorf("%w: %s -> %s", ErrInvalidReport, r.State, to)
	}
	if to.Classified() && to != StateReportable {
		if reason == "" {
			return r, fmt.Errorf("%w: %s requires a stated reason", ErrInvalidReport, to)
		}
	}
	if to == StateReportable {
		if err := r.Awareness.Validate(); err != nil {
			return r, fmt.Errorf("%w: cannot mark reportable without valid awareness: %v", ErrInvalidReport, err)
		}
	}
	from := r.State
	r.State = to
	if reason != "" && (to.Classified() && to != StateReportable) {
		r.DispositionReason = reason
	}
	if now.After(r.UpdatedAt) {
		r.UpdatedAt = now
	}
	r.Decisions = append(r.Decisions, Decision{At: now, From: from, To: to, Actor: actor, Reason: reason})
	return r, nil
}

// SubmissionFor returns the submission recorded for a stage.
func (r *Report) SubmissionFor(stage Stage) (Submission, bool) {
	for _, s := range r.Submissions {
		if s.Stage == stage {
			return s, true
		}
	}
	return Submission{}, false
}

func (r *Report) submissionIndex(stage Stage) int {
	for i, s := range r.Submissions {
		if s.Stage == stage {
			return i
		}
	}
	return -1
}

func (r *Report) policy() (PolicyProfile, error) {
	return PolicyProfileFor(r.PolicyVersion)
}

// Anchors projects the report into the deadline anchor set.
func (r *Report) Anchors() Anchors {
	a := Anchors{Awareness: r.Awareness}
	if s, ok := r.SubmissionFor(StageNotification); ok && !s.SubmittedAt.IsZero() {
		t := s.SubmittedAt
		a.NotificationSubmittedAt = &t
	}
	return a
}

// Deadlines computes every deadline that is currently derivable.
func (r *Report) Deadlines() ([]Deadline, error) {
	p, err := r.policy()
	if err != nil {
		return nil, err
	}
	anchors := r.Anchors()
	var out []Deadline
	for _, stage := range []Stage{StageEarlyWarning, StageNotification, StageFinalReport} {
		d, err := ComputeDeadline(anchors, stage, p)
		if err != nil {
			if stage == StageFinalReport {
				continue // undefined until notification submitted
			}
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}

// OutstandingStage is a stage with a computable deadline that is not yet satisfied.
type OutstandingStage struct {
	Deadline
	Status Status `json:"status"`
}

// Outstanding reports stages that are not yet satisfied.
func (r *Report) Outstanding(now time.Time) ([]OutstandingStage, error) {
	deadlines, err := r.Deadlines()
	if err != nil {
		return nil, err
	}
	var out []OutstandingStage
	for _, d := range deadlines {
		sub, ok := r.SubmissionFor(d.Stage)
		var submittedAt time.Time
		if ok {
			submittedAt = sub.SubmittedAt
		}
		st := d.Evaluate(now, submittedAt)
		switch st {
		case StatusSubmitted, StatusLate:
			continue
		}
		out = append(out, OutstandingStage{Deadline: d, Status: st})
	}
	return out, nil
}

func validateSubmission(s Submission) error {
	if !s.Stage.Valid() {
		return fmt.Errorf("%w: unknown stage %q", ErrInvalidSubmission, s.Stage)
	}
	if s.SubmittedAt.IsZero() {
		return fmt.Errorf("%w: submitted_at is required", ErrInvalidSubmission)
	}
	if s.AcknowledgedAt != nil && s.AcknowledgedAt.IsZero() {
		return fmt.Errorf("%w: acknowledged_at must not be zero", ErrInvalidSubmission)
	}
	if s.TriagedAt != nil && s.TriagedAt.IsZero() {
		return fmt.Errorf("%w: triaged_at must not be zero", ErrInvalidSubmission)
	}
	return nil
}

func submissionStageState(stage Stage) (State, error) {
	switch stage {
	case StageEarlyWarning:
		return StateEarlyWarningSubmitted, nil
	case StageNotification:
		return StateNotificationSubmitted, nil
	case StageFinalReport:
		return StateFinalReportSubmitted, nil
	default:
		return "", fmt.Errorf("%w: unknown stage %q", ErrInvalidSubmission, stage)
	}
}

// RecordSubmission records an actual stage submission. The original SubmittedAt
// is immutable; acknowledgement/triage may be recorded later but not rewritten.
func (r Report) RecordSubmission(s Submission, actor string, now time.Time) (Report, error) {
	if now.IsZero() {
		now = time.Now()
	}
	if err := validateSubmission(s); err != nil {
		return r, err
	}
	target, err := submissionStageState(s.Stage)
	if err != nil {
		return r, err
	}
	if !CanTransition(r.State, target) {
		// Allow enriching an existing submission record while already in the
		// submitted state for that stage (e.g. adding ack/triage later).
		if r.State != target {
			return r, fmt.Errorf("%w: cannot record %s submission from state %s", ErrInvalidReport, s.Stage, r.State)
		}
	}

	idx := r.submissionIndex(s.Stage)
	if idx >= 0 {
		existing := r.Submissions[idx]
		// Immutable facts: never overwrite original submission instant/reference/digest.
		merged := existing
		if !existing.SubmittedAt.IsZero() {
			merged.SubmittedAt = existing.SubmittedAt
			merged.SubmittedBy = existing.SubmittedBy
			merged.Via = existing.Via
		}
		if existing.CaseReference != "" {
			merged.CaseReference = existing.CaseReference
		}
		if existing.PackageDigest != "" {
			merged.PackageDigest = existing.PackageDigest
		}
		if existing.AcknowledgedAt != nil {
			merged.AcknowledgedAt = existing.AcknowledgedAt
			merged.AcknowledgedBy = existing.AcknowledgedBy
		} else if s.AcknowledgedAt != nil {
			merged.AcknowledgedAt = s.AcknowledgedAt
			merged.AcknowledgedBy = s.AcknowledgedBy
		}
		if existing.TriagedAt != nil {
			merged.TriagedAt = existing.TriagedAt
			merged.TriagedBy = existing.TriagedBy
		} else if s.TriagedAt != nil {
			merged.TriagedAt = s.TriagedAt
			merged.TriagedBy = s.TriagedBy
		}
		// Allow filling missing case reference / digest only if not yet recorded.
		if merged.CaseReference == "" {
			merged.CaseReference = s.CaseReference
		}
		if merged.PackageDigest == "" {
			merged.PackageDigest = s.PackageDigest
		}
		r.Submissions[idx] = merged
	} else {
		// First record for this stage.
		r.Submissions = append(r.Submissions, s)
	}

	if r.State != target {
		r, err = r.TransitionTo(target, actor, fmt.Sprintf("%s submitted", s.Stage), now)
		if err != nil {
			return r, err
		}
	} else {
		// Record enrichment decision without state change.
		r.Decisions = append(r.Decisions, Decision{At: now, From: r.State, To: r.State, Actor: actor, Reason: fmt.Sprintf("%s submission metadata updated", s.Stage)})
		if now.After(r.UpdatedAt) {
			r.UpdatedAt = now
		}
	}
	return r, nil
}

// AcknowledgeSubmission records authority receipt acknowledgement for a stage.
// The acknowledgement timestamp is immutable once recorded.
func (r Report) AcknowledgeSubmission(stage Stage, at time.Time, actor string, now time.Time) (Report, error) {
	if now.IsZero() {
		now = time.Now()
	}
	if at.IsZero() {
		return r, fmt.Errorf("%w: acknowledgement time is required", ErrInvalidSubmission)
	}
	idx := r.submissionIndex(stage)
	if idx < 0 {
		return r, fmt.Errorf("%w: cannot acknowledge %s before submission is recorded", ErrInvalidReport, stage)
	}
	existing := r.Submissions[idx]
	if existing.AcknowledgedAt != nil {
		return r, nil // immutable; keep first
	}
	existing.AcknowledgedAt = &at
	existing.AcknowledgedBy = actor
	r.Submissions[idx] = existing
	r.Decisions = append(r.Decisions, Decision{At: now, From: r.State, To: r.State, Actor: actor, Reason: fmt.Sprintf("%s acknowledged by authority", stage)})
	if now.After(r.UpdatedAt) {
		r.UpdatedAt = now
	}
	return r, nil
}

// TriageSubmission records internal triage for a stage. Immutable once recorded.
func (r Report) TriageSubmission(stage Stage, at time.Time, actor string, now time.Time) (Report, error) {
	if now.IsZero() {
		now = time.Now()
	}
	if at.IsZero() {
		return r, fmt.Errorf("%w: triage time is required", ErrInvalidSubmission)
	}
	idx := r.submissionIndex(stage)
	if idx < 0 {
		return r, fmt.Errorf("%w: cannot triage %s before submission is recorded", ErrInvalidReport, stage)
	}
	existing := r.Submissions[idx]
	if existing.TriagedAt != nil {
		return r, nil // immutable; keep first
	}
	existing.TriagedAt = &at
	existing.TriagedBy = actor
	r.Submissions[idx] = existing
	r.Decisions = append(r.Decisions, Decision{At: now, From: r.State, To: r.State, Actor: actor, Reason: fmt.Sprintf("%s triaged internally", stage)})
	if now.After(r.UpdatedAt) {
		r.UpdatedAt = now
	}
	return r, nil
}
