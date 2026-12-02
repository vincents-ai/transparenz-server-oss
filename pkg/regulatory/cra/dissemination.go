// SPDX-FileCopyrightText: 2026 Vincent Palmer
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of Transparenz, an open-source CRA compliance server.
// It is licensed under the GNU Affero General Public License v3.0; see LICENSE.

package cra

import (
	"errors"
	"fmt"
	"time"
)

// DisseminationTarget identifies who received or was intended to receive a
// dissemination of a report notification.
type DisseminationTarget string

const (
	// DisseminationTargetENISA means the notification was made available to ENISA
	// (simultaneously, unless exceptional circumstances apply).
	DisseminationTargetENISA DisseminationTarget = "enisa"
	// DisseminationTargetCoordinatingCSIRT means the notification was addressed
	// to the coordinating CSIRT in the manufacturer's main-establishment Member
	// State.
	DisseminationTargetCoordinatingCSIRT DisseminationTarget = "coordinating_csirt"
	// DisseminationTargetConcernedCSIRT means the notification was shared with a
	// relevant/concerned CSIRT in another Member State where the product is made
	// available.
	DisseminationTargetConcernedCSIRT DisseminationTarget = "concerned_csirt"
)

// DisseminationDecision records whether dissemination happened, was delayed, or
// was withheld under exceptional circumstances.
type DisseminationDecision string

const (
	DisseminationDecisionShared   DisseminationDecision = "shared"
	DisseminationDecisionDelayed  DisseminationDecision = "delayed"
	DisseminationDecisionWithheld DisseminationDecision = "withheld"
	DisseminationDecisionPending  DisseminationDecision = "pending"
)

// Dissemination records evidence of submission routing/dissemination separately
// from the original submission. The original submission is the manufacturer's
// notification to the coordinating CSIRT via SRP; dissemination captures
// downstream sharing (ENISA simultaneous availability, other concerned CSIRTs)
// and any exceptional dissemination decisions.
type Dissemination struct {
	Target DisseminationTarget `json:"target"`
	// TargetID identifies the specific recipient (e.g. CSIRT ID, "ENISA"). Empty
	// when Target alone is sufficient.
	TargetID string `json:"target_id,omitempty"`
	// Country is the Member State of the concerned CSIRT, when applicable.
	Country  string                `json:"country,omitempty"`
	Decision DisseminationDecision `json:"decision"`
	// DecidedAt is when the dissemination decision/event was recorded.
	DecidedAt *time.Time `json:"decided_at,omitempty"`
	// Actor is who made/recorded the decision.
	Actor string `json:"actor,omitempty"`
	// Reason explains the decision, required for delayed/withheld.
	Reason string `json:"reason,omitempty"`
	// Evidence references supporting artifacts (case refs, receipts, logs).
	Evidence []string `json:"evidence,omitempty"`
	// SubmissionStage is the stage this dissemination relates to.
	SubmissionStage Stage `json:"submission_stage,omitempty"`
}

// Valid reports whether the target is a known dissemination target.
func (t DisseminationTarget) Valid() bool {
	switch t {
	case DisseminationTargetENISA, DisseminationTargetCoordinatingCSIRT, DisseminationTargetConcernedCSIRT:
		return true
	}
	return false
}

// Valid reports whether the decision is a known dissemination decision.
func (d DisseminationDecision) Valid() bool {
	switch d {
	case DisseminationDecisionShared, DisseminationDecisionDelayed, DisseminationDecisionWithheld, DisseminationDecisionPending:
		return true
	}
	return false
}

// Validate reports whether the dissemination record is complete enough to be
// preserved as evidence.
func (d Dissemination) Validate() error {
	if !d.Target.Valid() {
		return fmt.Errorf("cra: dissemination target %q is not valid", d.Target)
	}
	if !d.Decision.Valid() {
		return fmt.Errorf("cra: dissemination decision %q is not valid", d.Decision)
	}
	if d.SubmissionStage != "" && !d.SubmissionStage.Valid() {
		return fmt.Errorf("cra: dissemination submission stage %q is not valid", d.SubmissionStage)
	}
	if (d.Decision == DisseminationDecisionDelayed || d.Decision == DisseminationDecisionWithheld) && d.Reason == "" {
		return errors.New("cra: delayed or withheld dissemination requires a reason")
	}
	return nil
}
