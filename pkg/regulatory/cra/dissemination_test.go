// SPDX-FileCopyrightText: 2026 Vincent Palmer
// SPDX-License-Identifier: AGPL-3.0-only

package cra

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestReportDisseminationsAreSeparateFromSubmissions(t *testing.T) {
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	r := Report{
		Submissions: []Submission{{Stage: StageEarlyWarning, SubmittedAt: now}},
		Disseminations: []Dissemination{
			{Target: DisseminationTargetCoordinatingCSIRT, TargetID: "DE-CSIRT", Decision: DisseminationDecisionShared, DecidedAt: &now, SubmissionStage: StageEarlyWarning},
			{Target: DisseminationTargetENISA, Decision: DisseminationDecisionShared, DecidedAt: &now, SubmissionStage: StageEarlyWarning},
			{Target: DisseminationTargetConcernedCSIRT, Country: "NL", TargetID: "NL-CSIRT", Decision: DisseminationDecisionPending, SubmissionStage: StageEarlyWarning},
		},
	}

	assert.Len(t, r.Submissions, 1)
	assert.Len(t, r.Disseminations, 3)
	assert.Equal(t, DisseminationTargetENISA, r.Disseminations[1].Target)
	assert.Equal(t, DisseminationDecisionPending, r.Disseminations[2].Decision)
}
