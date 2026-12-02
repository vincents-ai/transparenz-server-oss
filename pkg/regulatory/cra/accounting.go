// SPDX-FileCopyrightText: 2026 Vincent Palmer
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of Transparenz, an open-source CRA compliance server.
// It is licensed under the GNU Affero General Public License v3.0; see LICENSE.

package cra

import "fmt"

// StageCount is one cell in a CRA reporting accounting table.
//
// Counts are keyed by the regulatory stage they measure. A "final report"
// count is the number of FINAL_REPORT stage submissions recorded, not the
// number of reports in a final-report state and not the number of closed
// cases. Those are different facts, and conflating them is how headline
// figures become un-auditable.
type StageCount struct {
	Stage Stage `json:"stage"`
	Count int   `json:"count"`
	// EventType is set when the count is broken down by reportable class.
	// An empty EventType means the count spans event classes and must not be
	// added to or compared with a per-class breakdown as if they were the
	// same partition.
	EventType EventType `json:"event_type,omitempty"`
}

// Accounting is an explicit, auditable view over CRA stage submissions.
//
// The BSI/ENISA reporting figures published in November 2026 illustrated the
// failure mode this type exists to prevent: a headline "7 final reports" was
// reported alongside a breakdown of 54 AEV final reports and 21 severe
// incident final reports. The breakdown sums to 75, not 7. Both numbers
// cannot describe the same population under the same definition.
//
// Transparenz therefore does not infer, normalise, or "fix" external
// accounting figures. It records stage submissions as immutable facts per
// report and computes counts only from those records. Any external figure
// must be reconciled against the recorded submission population before it is
// used in a report, dashboard, or export.
type Accounting struct {
	// TotalReports is the number of CRA reports in the population being
	// accounted for. It is not a stage-submission count.
	TotalReports int `json:"total_reports"`

	// SubmissionsByStage counts recorded stage submissions. A report may have
	// at most one submission record per stage (re-submissions preserve the
	// first submitted_at), so this is a count of stage submission records,
	// not of submission attempts.
	SubmissionsByStage map[Stage]int `json:"submissions_by_stage"`

	// SubmissionsByStageAndEventType breaks stage submission counts down by
	// reportable event class. This partition is only meaningful for reports
	// whose EventType is determined; undetermined reports are counted under
	// the empty EventType key so they are visible rather than silently dropped.
	SubmissionsByStageAndEventType map[Stage]map[EventType]int `json:"submissions_by_stage_and_event_type"`
}

// NewAccounting computes accounting from domain reports.
//
// The input is the authoritative recorded population. Counts are derived,
// never stored as independent truth.
func NewAccounting(reports []Report) Accounting {
	a := Accounting{
		TotalReports:                   len(reports),
		SubmissionsByStage:             make(map[Stage]int, 3),
		SubmissionsByStageAndEventType: make(map[Stage]map[EventType]int, 3),
	}
	for _, stage := range []Stage{StageEarlyWarning, StageNotification72h, StageFinalReport} {
		a.SubmissionsByStage[stage] = 0
		a.SubmissionsByStageAndEventType[stage] = make(map[EventType]int, 2)
	}
	for _, r := range reports {
		eventType := r.EventType
		if !eventType.Valid() {
			eventType = ""
		}
		for _, stage := range []Stage{StageEarlyWarning, StageNotification72h, StageFinalReport} {
			if _, ok := r.SubmissionFor(stage); !ok {
				continue
			}
			a.SubmissionsByStage[stage]++
			a.SubmissionsByStageAndEventType[stage][eventType]++
		}
	}
	return a
}

// FinalReportCount returns the number of recorded FINAL_REPORT stage
// submissions. This is the accounting fact the name implies; callers must not
// treat it as "reports closed", "reports in final state", or an externally
// reported headline until reconciled.
func (a Accounting) FinalReportCount() int {
	return a.SubmissionsByStage[StageFinalReport]
}

// FinalReportCountByEventType returns FINAL_REPORT stage submissions for a
// reportable class. The class must be valid (AEV or SI).
func (a Accounting) FinalReportCountByEventType(eventType EventType) (int, error) {
	if !eventType.Valid() {
		return 0, fmt.Errorf("cra: final report accounting by event type requires AEV or SI, got %q", eventType)
	}
	return a.SubmissionsByStageAndEventType[StageFinalReport][eventType], nil
}

// ReconcileFinalReportBreakdown checks that a per-class final-report
// breakdown is internally consistent and, when a headline is supplied,
// consistent with the headline.
//
// It returns an error describing the inconsistency rather than silently
// picking a winner. This is deliberately strict: the November 2026 BSI/CRA
// figures showed that inconsistent published counts can exist; Transparenz
// must surface that contradiction, not normalize it away.
func ReconcileFinalReportBreakdown(headline *int, aev, si int) error {
	if aev < 0 || si < 0 {
		return fmt.Errorf("cra: final report accounting counts cannot be negative (aev=%d si=%d)", aev, si)
	}
	if headline != nil && *headline < 0 {
		return fmt.Errorf("cra: final report headline count cannot be negative (%d)", *headline)
	}
	breakdownTotal := aev + si
	if headline != nil && *headline != breakdownTotal {
		return fmt.Errorf(
			"cra: final report accounting is inconsistent: headline=%d but AEV+SI breakdown=%d (%d+%d); "+
				"do not use either figure until the reporting population and definitions are reconciled",
			*headline, breakdownTotal, aev, si,
		)
	}
	return nil
}
