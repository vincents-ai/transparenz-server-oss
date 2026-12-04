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
)

// NIS2 Art. 23 reporting windows (default profile for significant incidents).
const (
	// EarlyWarningWindow is Art. 23(4)(a): early warning within 24 hours of
	// becoming aware.
	EarlyWarningWindow = 24 * time.Hour

	// NotificationWindow is Art. 23(4)(b): incident notification within 72 hours
	// of becoming aware (general case).
	NotificationWindow = 72 * time.Hour

	// FinalReportMonths is Art. 23(4)(e): final report not later than one month
	// after the incident notification submission. Calendar month, not 30 days.
	FinalReportMonths = 1
)

// Stage is a NIS2 Art. 23 reporting milestone.
type Stage string

const (
	StageEarlyWarning Stage = "early_warning"
	StageNotification Stage = "notification"
	StageFinalReport  Stage = "final_report"
)

// Valid reports whether s is a known stage.
func (s Stage) Valid() bool {
	switch s {
	case StageEarlyWarning, StageNotification, StageFinalReport:
		return true
	}
	return false
}

// String implements fmt.Stringer.
func (s Stage) String() string { return string(s) }

// Anchor names used in deadline provenance.
const (
	AnchorAwareness             = "awareness_at"
	AnchorNotificationSubmitted = "notification_submitted_at"
)

// Anchors are the clock events a NIS2 deadline can be measured from.
type Anchors struct {
	// Awareness anchors the early warning and notification. Required for those
	// stages.
	Awareness Awareness

	// NotificationSubmittedAt anchors the final report. It is the actual
	// submission instant of the Art. 23(4)(b) incident notification.
	NotificationSubmittedAt *time.Time
}

// DeadlineAt computes the statutory deadline for a stage under the given policy.
//
// Early warning and notification are anchored to awareness. The final report is
// anchored to the actual notification submission time and uses calendar-month
// arithmetic (not 30 days) to avoid missing end-of-month boundaries.
func DeadlineAt(anchors Anchors, stage Stage, policy PolicyProfile) (time.Time, error) {
	switch stage {
	case StageEarlyWarning:
		if err := anchors.Awareness.Validate(); err != nil {
			return time.Time{}, err
		}
		return anchors.Awareness.AwarenessAt.Add(policy.EarlyWarningWindow), nil

	case StageNotification:
		if err := anchors.Awareness.Validate(); err != nil {
			return time.Time{}, err
		}
		return anchors.Awareness.AwarenessAt.Add(policy.NotificationWindow), nil

	case StageFinalReport:
		if anchors.NotificationSubmittedAt == nil || anchors.NotificationSubmittedAt.IsZero() {
			return time.Time{}, errors.New("nis2: final report deadline is undefined: the incident notification has not been submitted")
		}
		return addMonths(*anchors.NotificationSubmittedAt, policy.FinalReportMonths), nil

	default:
		return time.Time{}, fmt.Errorf("nis2: unknown stage %q", stage)
	}
}

// addMonths adds calendar months, clamping the day-of-month to the last day of
// the target month when the target month is shorter. This avoids time.AddDate
// normalisation (e.g. Jan 31 + 1 month => Mar 3) which would move the deadline
// past the legal due date.
func addMonths(t time.Time, months int) time.Time {
	year, month, day := t.Date()
	total := int(month) - 1 + months
	year += total / 12
	m := total % 12
	if m < 0 {
		m += 12
		year--
	}
	target := time.Month(m + 1)
	if last := time.Date(year, target+1, 0, 0, 0, 0, 0, t.Location()).Day(); day > last {
		day = last
	}
	return time.Date(year, target, day, t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), t.Location())
}

// Deadline is a computed statutory deadline with provenance.
type Deadline struct {
	Stage      Stage         `json:"stage"`
	Policy     PolicyVersion `json:"policy_version"`
	Due        time.Time     `json:"due"`
	Anchor     time.Time     `json:"anchor"`
	AnchorName string        `json:"anchor_name"`
	Rule       string        `json:"rule"`
}

// ComputeDeadline returns the Deadline for a stage together with its provenance.
func ComputeDeadline(anchors Anchors, stage Stage, policy PolicyProfile) (Deadline, error) {
	due, err := DeadlineAt(anchors, stage, policy)
	if err != nil {
		return Deadline{}, err
	}
	d := Deadline{Stage: stage, Policy: policy.Version, Due: due}
	switch stage {
	case StageEarlyWarning:
		d.Anchor = anchors.Awareness.AwarenessAt
		d.AnchorName = AnchorAwareness
		d.Rule = fmt.Sprintf("NIS2 Art.23: early warning within %s of becoming aware (%s)", policy.EarlyWarningWindow, policy.Version)
	case StageNotification:
		d.Anchor = anchors.Awareness.AwarenessAt
		d.AnchorName = AnchorAwareness
		d.Rule = fmt.Sprintf("NIS2 Art.23: incident notification within %s of becoming aware (%s)", policy.NotificationWindow, policy.Version)
	case StageFinalReport:
		d.Anchor = *anchors.NotificationSubmittedAt
		d.AnchorName = AnchorNotificationSubmitted
		d.Rule = fmt.Sprintf("NIS2 Art.23: final report within %d calendar month(s) of incident notification (%s)", policy.FinalReportMonths, policy.Version)
	}
	return d, nil
}

// Status is the compliance state of a single stage deadline.
type Status string

const (
	StatusPending       Status = "pending"
	StatusDue           Status = "due"
	StatusSubmitted     Status = "submitted"
	StatusLate          Status = "late"
	StatusMissed        Status = "missed"
	StatusNotApplicable Status = "not_applicable"
)

// DueWindow is an operational warning window, not a regulatory threshold.
const DueWindow = 4 * time.Hour

// Evaluate classifies the state of a stage at a given instant. It is a pure
// function of its inputs.
func (d Deadline) Evaluate(now, submittedAt time.Time) Status {
	if submittedAt.IsZero() {
		if now.Before(d.Due) {
			if d.Due.Sub(now) <= DueWindow {
				return StatusDue
			}
			return StatusPending
		}
		return StatusMissed
	}
	if submittedAt.After(d.Due) {
		return StatusLate
	}
	return StatusSubmitted
}

// Overdue reports how far past the deadline `now` is. Zero when not overdue.
func (d Deadline) Overdue(now time.Time) time.Duration {
	if !now.After(d.Due) {
		return 0
	}
	return now.Sub(d.Due)
}
