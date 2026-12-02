// SPDX-FileCopyrightText: 2026 Vincent Palmer
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of Transparenz, an open-source CRA compliance server.
// It is licensed under the GNU Affero General Public License v3.0; see LICENSE.

package regulatory

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// ExternalDependencyKind classifies an external dependency that can block or
// constrain a regulatory workflow without being a legal obligation itself.
type ExternalDependencyKind string

const (
	// DependencyConformityAssessment tracks availability/capacity of conformity
	// assessment infrastructure (notified bodies, accreditation, schemes).
	DependencyConformityAssessment ExternalDependencyKind = "CONFORMITY_ASSESSMENT"
)

// ExternalDependencyStatus is the tracked state at the AsOf instant. It is a
// snapshot, not a claim of current truth; NeedsVerification must be set when
// the record has not been refreshed against primary sources.
type ExternalDependencyStatus string

const (
	DependencyStatusUnknown     ExternalDependencyStatus = "UNKNOWN"
	DependencyStatusPending     ExternalDependencyStatus = "PENDING"
	DependencyStatusUnavailable ExternalDependencyStatus = "UNAVAILABLE"
	DependencyStatusAvailable   ExternalDependencyStatus = "AVAILABLE"
	DependencyStatusPartial     ExternalDependencyStatus = "PARTIAL"
)

// ExternalDependencyCitation records where a status claim came from. It is
// intentionally lighter than Source/SourceArtifact: some dependencies are
// tracked from public disclosures before a retained artifact is available.
type ExternalDependencyCitation struct {
	Title       string    `json:"title"`
	URL         string    `json:"url,omitempty"`
	Publisher   string    `json:"publisher,omitempty"`
	PublishedAt time.Time `json:"published_at,omitempty"`
	Note        string    `json:"note,omitempty"`
}

// ExternalDependency is a versioned, reviewable record of an external condition
// that affects CRA/NIS2 compliance operations. It is not legal advice and not a
// substitute for checking primary registers (e.g. NANDO, DAkkS, national CSIRTs).
type ExternalDependency struct {
	ID                string                       `json:"id"`
	Kind              ExternalDependencyKind       `json:"kind"`
	Title             string                       `json:"title"`
	Summary           string                       `json:"summary"`
	Status            ExternalDependencyStatus     `json:"status"`
	AsOf              time.Time                    `json:"as_of"`
	NeedsVerification bool                         `json:"needs_verification"`
	VerificationNote  string                       `json:"verification_note,omitempty"`
	Impact            string                       `json:"impact,omitempty"`
	Citations         []ExternalDependencyCitation `json:"citations,omitempty"`
}

// Validate checks that a dependency record is explicit enough to audit.
func (d ExternalDependency) Validate() error {
	if strings.TrimSpace(d.ID) == "" {
		return errors.New("regulatory: external dependency requires an id")
	}
	if strings.TrimSpace(string(d.Kind)) == "" {
		return errors.New("regulatory: external dependency requires a kind")
	}
	if strings.TrimSpace(d.Title) == "" {
		return fmt.Errorf("regulatory: external dependency %s requires a title", d.ID)
	}
	if strings.TrimSpace(d.Summary) == "" {
		return fmt.Errorf("regulatory: external dependency %s requires a summary", d.ID)
	}
	if strings.TrimSpace(string(d.Status)) == "" {
		return fmt.Errorf("regulatory: external dependency %s requires a status", d.ID)
	}
	if d.AsOf.IsZero() {
		return fmt.Errorf("regulatory: external dependency %s requires as_of", d.ID)
	}
	if len(d.Citations) == 0 {
		return fmt.Errorf("regulatory: external dependency %s requires at least one citation", d.ID)
	}
	for i, c := range d.Citations {
		if strings.TrimSpace(c.Title) == "" {
			return fmt.Errorf("regulatory: external dependency %s citation %d requires a title", d.ID, i)
		}
	}
	if d.NeedsVerification && strings.TrimSpace(d.VerificationNote) == "" {
		return fmt.Errorf("regulatory: external dependency %s is marked needs_verification but has no verification_note", d.ID)
	}
	return nil
}

// DefaultExternalDependencies returns tracked external dependencies that affect
// Transparenz regulatory workflows. Records are snapshots and must be refreshed
// against primary sources before operational or legal decisions.
func DefaultExternalDependencies() []ExternalDependency {
	asOf := time.Date(2026, 11, 6, 0, 0, 0, 0, time.UTC)
	return []ExternalDependency{
		{
			ID:    "CRA-CONFORMITY-ASSESSMENT-BODY-AVAILABILITY",
			Kind:  DependencyConformityAssessment,
			Title: "CRA notified-body / conformity-assessment availability (DAkkS/NANDO)",
			Summary: "As of 2026-11-06, Bundestag disclosure reported 9 CRA conformity-assessment-body applications pending with DAkkS; " +
				"no CRA notified bodies were listed in NANDO anywhere in the EU; and the German government could not predict completion by the " +
				"11 December 2026 CRA Art. 35(2) target. This is a tracked external dependency for CRA conformity-assessment planning, not a legal determination.",
			Status:            DependencyStatusUnavailable,
			AsOf:              asOf,
			NeedsVerification: true,
			VerificationNote: "Refresh against primary sources before use: NANDO CRA notified-body listings, DAkkS accreditation/notification status, and current Bundestag/government disclosures. " +
				"Do not treat this snapshot as current status after the as_of date.",
			Impact: "Manufacturers needing third-party CRA conformity assessment may be unable to complete notified-body assessment on planned timelines. " +
				"Transparenz should surface this as a separate conformity-assessment dependency/risk in planning and evidence packages, distinct from Article 14 reporting workflows.",
			Citations: []ExternalDependencyCitation{
				{
					Title:     "Bundestag disclosure on CRA conformity-assessment-body applications (as reported in Transparenz task brief)",
					Publisher: "Deutscher Bundestag / German Federal Government",
					Note: "Brief states: 9 CRA conformity-assessment-body applications pending with DAkkS; no CRA notified bodies listed in NANDO anywhere in EU as of 6 Nov 2026; " +
						"government could not predict completion by 11 Dec 2026 Art. 35(2) target. Primary document URL/identifier not captured in this snapshot; verify against official Bundestag record.",
				},
				{
					Title: "NANDO (New Approach Notified and Designated Organisations) information system",
					URL:   "https://webgate.ec.europa.eu/single-market-compliance-space/#/notified-bodies",
					Note:  "Primary register for notified bodies. Verify CRA-specific listings at refresh time.",
				},
				{
					Title: "DAkkS - Deutsche Akkreditierungsstelle",
					URL:   "https://www.dakks.de/en/home.html",
					Note:  "Primary accreditation body for German conformity assessment bodies; verify CRA notification/accreditation status.",
				},
			},
		},
	}
}

// ValidateExternalDependencies validates all records and rejects duplicate IDs.
func ValidateExternalDependencies(deps []ExternalDependency) error {
	seen := map[string]struct{}{}
	for _, d := range deps {
		if err := d.Validate(); err != nil {
			return err
		}
		if _, ok := seen[d.ID]; ok {
			return fmt.Errorf("regulatory: duplicate external dependency id %q", d.ID)
		}
		seen[d.ID] = struct{}{}
	}
	return nil
}

// ExternalDependencyByID returns a dependency by ID.
func ExternalDependencyByID(deps []ExternalDependency, id string) (ExternalDependency, bool) {
	for _, d := range deps {
		if d.ID == id {
			return d, true
		}
	}
	return ExternalDependency{}, false
}

// SortedExternalDependencies returns dependencies sorted by ID for stable output.
func SortedExternalDependencies(deps []ExternalDependency) []ExternalDependency {
	out := append([]ExternalDependency(nil), deps...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
