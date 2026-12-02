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
	asOf := time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC)
	return []ExternalDependency{
		{
			ID:    "CRA-CONFORMITY-ASSESSMENT-BODY-AVAILABILITY",
			Kind:  DependencyConformityAssessment,
			Title: "CRA notified-body / conformity-assessment availability (DAkkS/NANDO)",
			Summary: "As of Bundestag Drucksache 21/9292 (19 November 2026), the German Federal Government reported: " +
				"no CRA conformity assessment bodies were published in NANDO for any EU member state (Stand 6 November 2026); " +
				"nine CRA accreditation applications were pending at DAkkS, with completion aimed for by 11 December 2026 but not guaranteed; " +
				"and it was not foreseeable whether BSI could notify CRA conformity assessment bodies by the 11 December 2026 Art. 35(2) target. " +
				"DAkkS opened the CRA accreditation process on 28 July 2026. This is a tracked external dependency for CRA conformity-assessment planning, not a legal determination.",
			Status:            DependencyStatusUnavailable,
			AsOf:              asOf,
			NeedsVerification: true,
			VerificationNote: "Refresh against primary sources before use: NANDO CRA notified-body listings (Regulation (EU) 2024/2847), DAkkS accreditation/notification status, and current BSI/Bundestag disclosures. " +
				"Direct NANDO machine-readable verification was attempted on 2026-12-02 from this environment: webfetch and curl probes to SMCS/NANDO endpoints (including /api/nb/public/legislations?search=2847 and /api/nb/public/notified-bodies?legislation=2847) returned SPA HTML shells or non-machine-readable content; no verifiable CRA notified-body listing was obtained. " +
				"BSI and DAkkS pages retrieved 2026-12-02 described the notification/accreditation process but published no CRA notified-body count. " +
				"Do not treat this snapshot as current status after the as_of date; verify NANDO directly in a browser or via an official export before operational or legal decisions.",
			Impact: "Manufacturers needing third-party CRA conformity assessment may be unable to complete notified-body assessment on planned timelines. " +
				"Transparenz should surface this as a separate conformity-assessment dependency/risk in planning and evidence packages, distinct from Article 14 reporting workflows.",
			Citations: []ExternalDependencyCitation{
				{
					Title:       "Antwort der Bundesregierung auf die Kleine Anfrage ..., Umsetzung des \"Cyber Resilience Act\" (Drucksache 21/9292)",
					URL:         "https://dserver.bundestag.de/btd/21/092/2109292.pdf",
					Publisher:   "Deutscher Bundestag / Bundesregierung",
					PublishedAt: time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC),
					Note: "Primary source. Q21 states no CRA conformity assessment bodies published in NANDO for any EU member state (Stand 6 November 2026). " +
						"Q12 states nine DAkkS CRA accreditation applications pending; completion by 11 December 2026 aimed for. " +
						"Q22 states it is not foreseeable whether BSI can notify CABs by 11 December 2026. Retrieved 2026-12-02.",
				},
				{
					Title:       "DAkkS starts accreditation process under the Cyber Resilience Act",
					URL:         "https://www.dakks.de/en/pressrelease/dakks-starts-accreditation-process-under-the-cyber-resilience-act.html",
					Publisher:   "Deutsche Akkreditierungsstelle (DAkkS)",
					PublishedAt: time.Date(2026, 7, 28, 0, 0, 0, 0, time.UTC),
					Note:        "Primary source. DAkkS opened CRA accreditation applications (Module B DIN EN ISO/IEC 17065, Module H DIN EN ISO/IEC 17021-1) in consultation with BSI. Retrieved 2026-12-02; page published no CRA notified/accredited-body count.",
				},
				{
					Title:     "BSI - Notification CRA",
					URL:       "https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen/Informationen-und-Empfehlungen/Cyber_Resilience_Act/Notifizierung-CRA/notifizierung-cra_node.html",
					Publisher: "Bundesamt für Sicherheit in der Informationstechnik (BSI)",
					Note:      "Primary source. BSI describes CRA notification procedure and role as German notifying authority; no notified-body count listed. Retrieved 2026-12-02.",
				},
				{
					Title: "NANDO (New Approach Notified and Designated Organisations) information system",
					URL:   "https://webgate.ec.europa.eu/single-market-compliance-space/#/notified-bodies",
					Note:  "Primary register for notified bodies. Direct machine-readable verification attempted 2026-12-02 from this environment (webfetch/curl, Accept: application/json on SMCS public API endpoints) returned SPA HTML shells/non-machine-readable content; CRA Regulation (EU) 2024/2847 listings must be verified directly in NANDO at refresh time.",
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
