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

// ErrNoAwareness is returned when a deadline is requested for an incident that
// has no recorded awareness. Callers must treat this as "clock not started"
// rather than falling back to another timestamp.
var ErrNoAwareness = errors.New("nis2: no awareness recorded; the reporting clock has no anchor")

// AwarenessSource classifies how the entity became aware of the significant
// incident.
type AwarenessSource string

const (
	AwarenessSourceInternalTelemetry AwarenessSource = "internal_telemetry"
	AwarenessSourceCERT              AwarenessSource = "cert"
	AwarenessSourceVendorAdvisory    AwarenessSource = "vendor_advisory"
	AwarenessSourceIntelligence      AwarenessSource = "intelligence"
	AwarenessSourceExploitEvidence   AwarenessSource = "exploit_evidence"
	AwarenessSourceOther             AwarenessSource = "other"
)

// Valid reports whether s is a known awareness source.
func (s AwarenessSource) Valid() bool {
	switch s {
	case AwarenessSourceInternalTelemetry, AwarenessSourceCERT,
		AwarenessSourceVendorAdvisory, AwarenessSourceIntelligence,
		AwarenessSourceExploitEvidence, AwarenessSourceOther:
		return true
	}
	return false
}

// Awareness is the Art. 23 clock anchor: when the entity became aware, with the
// provenance that makes that moment defensible. The clock runs from awareness,
// not from detection/record creation time.
type Awareness struct {
	// AwarenessAt is the instant the entity became aware. Required.
	AwarenessAt time.Time `json:"awareness_at"`

	// Source is the provenance class. Required.
	Source AwarenessSource `json:"source"`

	// Evidence is a durable reference to the artefact that establishes the
	// awareness instant. Required.
	Evidence string `json:"evidence"`

	// Reasoning is the human justification for the recorded instant when it is
	// not self-evident from the evidence. Optional.
	Reasoning string `json:"reasoning,omitempty"`

	// RecordedAt is when this system persisted the awareness fact.
	RecordedAt time.Time `json:"recorded_at,omitempty"`

	// RecordedBy identifies the actor that recorded the awareness.
	RecordedBy string `json:"recorded_by,omitempty"`
}

// Validate reports whether the awareness is fit to anchor a regulatory clock.
func (a Awareness) Validate() error {
	if a.AwarenessAt.IsZero() {
		return fmt.Errorf("%w: AwarenessAt is zero", ErrNoAwareness)
	}
	if !a.Source.Valid() {
		return fmt.Errorf("nis2: awareness source %q is not a known source", a.Source)
	}
	if a.Evidence == "" {
		return errors.New("nis2: awareness requires an evidence reference")
	}
	return nil
}
