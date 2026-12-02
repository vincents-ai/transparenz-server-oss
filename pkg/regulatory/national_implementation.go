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

// LegislativeStatus is the lifecycle state of a national implementation or
// transposition measure.
//
// The lifecycle is intentionally explicit: a draft adopted in first reading is
// not promulgated law, and promulgated law is not automatically effective on the
// same day for every provision. Callers must check LegallyEffective/IsDraft
// rather than inferring legal force from presence in the registry.
type LegislativeStatus string

const (
	// LegislativeStatusDraft is preparatory work with no parliamentary adoption.
	LegislativeStatusDraft LegislativeStatus = "DRAFT"

	// LegislativeStatusAssembleeAdopted means a chamber adopted the text in a
	// first reading or equivalent stage. It is not final legislative approval and
	// not enacted law.
	LegislativeStatusAssembleeAdopted LegislativeStatus = "ASSEMBLÉE ADOPTED"

	// LegislativeStatusFinalLegislativeApproval means the legislative process has
	// completed but promulgation/publication has not yet made the instrument law.
	LegislativeStatusFinalLegislativeApproval LegislativeStatus = "FINAL LEGISLATIVE APPROVAL"

	// LegislativeStatusPromulgated means the instrument has been promulgated or
	// published as law, but some or all provisions may not yet be effective.
	LegislativeStatusPromulgated LegislativeStatus = "PROMULGATED"

	// LegislativeStatusPartiallyEffective means the instrument is promulgated law
	// and at least some provisions are in force, while other provisions remain
	// pending under staggered commencement. Check EffectiveDates for scope-specific
	// dates; LegallyEffectiveAt reports whether any scoped provision is in force.
	LegislativeStatusPartiallyEffective LegislativeStatus = "PARTIALLY_EFFECTIVE"

	// LegislativeStatusEffective means the instrument is in force. For staggered
	// commencement where some provisions remain future, prefer
	// PARTIALLY_EFFECTIVE; EFFECTIVE indicates the covered provisions are in force.
	LegislativeStatusEffective LegislativeStatus = "EFFECTIVE"
)

// Valid reports whether s is a known legislative status.
func (s LegislativeStatus) Valid() bool {
	switch s {
	case LegislativeStatusDraft,
		LegislativeStatusAssembleeAdopted,
		LegislativeStatusFinalLegislativeApproval,
		LegislativeStatusPromulgated,
		LegislativeStatusPartiallyEffective,
		LegislativeStatusEffective:
		return true
	default:
		return false
	}
}

// IsDraft reports whether the status is pre-enactment and must not be treated as
// current legal obligation.
func (s LegislativeStatus) IsDraft() bool {
	switch s {
	case LegislativeStatusDraft,
		LegislativeStatusAssembleeAdopted,
		LegislativeStatusFinalLegislativeApproval:
		return true
	default:
		return false
	}
}

// IsEnacted reports whether the instrument has completed promulgation/publication
// as law. An enacted instrument may still have future or staggered effective dates.
func (s LegislativeStatus) IsEnacted() bool {
	switch s {
	case LegislativeStatusPromulgated, LegislativeStatusPartiallyEffective, LegislativeStatusEffective:
		return true
	default:
		return false
	}
}

// NationalAuthorityRole records a national authority's role for an instrument.
type NationalAuthorityRole struct {
	// Role is the function, e.g. "market_surveillance_authority",
	// "notifying_authority", "competent_authority".
	Role string `json:"role"`

	// Authority is the authority name.
	Authority string `json:"authority"`

	// Notes captures scope or legal-reference details.
	Notes string `json:"notes,omitempty"`
}

// NationalEffectiveDate captures a commencement/effective date for a scope.
// Staggered national implementation is represented as multiple entries.
type NationalEffectiveDate struct {
	// Scope identifies which provisions this date applies to.
	Scope string `json:"scope"`

	// Date is the effective date.
	Date time.Time `json:"date"`

	// Description provides human-readable context.
	Description string `json:"description,omitempty"`
}

// NationalImplementationSource records provenance for a national implementation
// record. It is intentionally lighter than regulatory.Source because national
// legislative tracking may include parliamentary records and official gazettes
// that are not EU regulatory obligations in this registry's Source model.
type NationalImplementationSource struct {
	// Name identifies the source document or page.
	Name string `json:"name"`

	// URL is the retrieval location.
	URL string `json:"url,omitempty"`

	// RetrievedAt is when the source was retrieved.
	RetrievedAt *time.Time `json:"retrieved_at,omitempty"`

	// SHA256 is the hex SHA-256 digest of retained bytes when available.
	SHA256 string `json:"sha256,omitempty"`

	// Notes records provenance limitations, e.g. dynamic page or no retained bytes.
	Notes string `json:"notes,omitempty"`
}

// NationalImplementation is a versioned record of a national implementation,
// transposition, or legislative-status measure related to an EU regulatory
// regime.
//
// It is deliberately separate from regulatory.Source/Obligation: EU obligations
// remain anchored in EU law sources, while national implementation records track
// jurisdiction-specific instruments and their legal status without mutating EU
// obligations.
type NationalImplementation struct {
	// ID is the stable record identifier.
	ID string `json:"id"`

	// Version identifies this record version. Records are immutable by ID+Version.
	Version string `json:"version"`

	// Jurisdiction is an ISO 3166-1 alpha-2 code.
	Jurisdiction string `json:"jurisdiction"`

	// Instrument is the national instrument name.
	Instrument string `json:"instrument"`

	// LegalBasis identifies the EU or national legal basis being implemented/tracked.
	LegalBasis string `json:"legal_basis"`

	// AuthorityRoles lists relevant national authority roles.
	AuthorityRoles []NationalAuthorityRole `json:"authority_roles,omitempty"`

	// EffectiveDates captures staggered commencement/effective dates.
	EffectiveDates []NationalEffectiveDate `json:"effective_dates,omitempty"`

	// Status is the legislative lifecycle status.
	Status LegislativeStatus `json:"status"`

	// PublishedAt is when the instrument/status was published or adopted.
	PublishedAt *time.Time `json:"published_at,omitempty"`

	// PromulgatedAt is when the instrument was promulgated/published into law, if applicable.
	PromulgatedAt *time.Time `json:"promulgated_at,omitempty"`

	// Sources records provenance for the record.
	Sources []NationalImplementationSource `json:"sources,omitempty"`

	// Supersedes is the previous version ID for this record lineage.
	Supersedes string `json:"supersedes,omitempty"`

	// Notes captures scope/guardrails. For draft records, include explicit non-effectiveness.
	Notes string `json:"notes,omitempty"`
}

// Key is the stable identity of a versioned national implementation record.
func (n NationalImplementation) Key() string {
	return n.ID + "@" + n.Version
}

// IsDraft reports whether this record must not be treated as enacted/effective law.
func (n NationalImplementation) IsDraft() bool {
	return n.Status.IsDraft()
}

// IsEnacted reports whether this record represents promulgated/published law.
func (n NationalImplementation) IsEnacted() bool {
	return n.Status.IsEnacted()
}

// LegallyEffectiveAt reports whether any provision of the record is legally
// effective at the given time. Draft/non-enacted records are never legally
// effective. For enacted records with EffectiveDates, at least one effective
// date must be <= at. EFFECTIVE with no scoped dates is treated as in force;
// PROMULGATED or PARTIALLY_EFFECTIVE without scoped dates is not treated as
// legally effective because commencement cannot be established.
func (n NationalImplementation) LegallyEffectiveAt(at time.Time) bool {
	if !n.Status.IsEnacted() {
		return false
	}
	if len(n.EffectiveDates) == 0 {
		return n.Status == LegislativeStatusEffective
	}
	for _, d := range n.EffectiveDates {
		if !d.Date.IsZero() && !d.Date.After(at) {
			return true
		}
	}
	return false
}

// HasEffectiveDateOnOrBefore reports whether any scoped effective date has commenced.
func (n NationalImplementation) HasEffectiveDateOnOrBefore(at time.Time) bool {
	for _, d := range n.EffectiveDates {
		if !d.Date.IsZero() && !d.Date.After(at) {
			return true
		}
	}
	return false
}

// Validate checks record completeness and internal consistency.
func (n NationalImplementation) Validate() error {
	if strings.TrimSpace(n.ID) == "" {
		return errors.New("regulatory: national implementation requires an id")
	}
	if strings.TrimSpace(n.Version) == "" {
		return fmt.Errorf("regulatory: national implementation %s requires a version", n.ID)
	}
	if strings.TrimSpace(n.Jurisdiction) == "" {
		return fmt.Errorf("regulatory: national implementation %s requires a jurisdiction", n.ID)
	}
	if len(n.Jurisdiction) != 2 {
		return fmt.Errorf("regulatory: national implementation %s jurisdiction must be ISO 3166-1 alpha-2", n.ID)
	}
	if strings.TrimSpace(n.Instrument) == "" {
		return fmt.Errorf("regulatory: national implementation %s requires an instrument", n.ID)
	}
	if strings.TrimSpace(n.LegalBasis) == "" {
		return fmt.Errorf("regulatory: national implementation %s requires a legal basis", n.ID)
	}
	if !n.Status.Valid() {
		return fmt.Errorf("regulatory: national implementation %s has unknown status %q", n.ID, n.Status)
	}
	for i, r := range n.AuthorityRoles {
		if strings.TrimSpace(r.Role) == "" || strings.TrimSpace(r.Authority) == "" {
			return fmt.Errorf("regulatory: national implementation %s authority role %d requires role and authority", n.ID, i)
		}
	}
	for i, d := range n.EffectiveDates {
		if strings.TrimSpace(d.Scope) == "" {
			return fmt.Errorf("regulatory: national implementation %s effective date %d requires scope", n.ID, i)
		}
		if d.Date.IsZero() {
			return fmt.Errorf("regulatory: national implementation %s effective date %d requires date", n.ID, i)
		}
	}
	if n.Status.IsDraft() && !containsDraftGuard(n.Notes) {
		return fmt.Errorf("regulatory: national implementation %s is draft-status and must include an explicit non-effectiveness guard in notes", n.ID)
	}
	if n.Status.IsEnacted() && n.PromulgatedAt == nil && n.PublishedAt == nil {
		return fmt.Errorf("regulatory: national implementation %s is enacted and requires promulgated_at or published_at", n.ID)
	}
	for i, s := range n.Sources {
		if strings.TrimSpace(s.Name) == "" {
			return fmt.Errorf("regulatory: national implementation %s source %d requires name", n.ID, i)
		}
		if strings.TrimSpace(s.URL) == "" && strings.TrimSpace(s.SHA256) == "" && strings.TrimSpace(s.Notes) == "" {
			return fmt.Errorf("regulatory: national implementation %s source %d requires url, sha256, or notes", n.ID, i)
		}
	}
	return nil
}

func containsDraftGuard(notes string) bool {
	n := strings.ToLower(notes)
	guards := []string{
		"not legally effective",
		"not enacted",
		"not in force",
		"draft",
		"must not be treated as current legal obligation",
		"must not be treated as enacted",
	}
	for _, g := range guards {
		if strings.Contains(n, g) {
			return true
		}
	}
	return false
}

// AddNationalImplementation registers a versioned national implementation record.
// Records are immutable by ID+Version.
func (r *Registry) AddNationalImplementation(n NationalImplementation) error {
	if r.nationalImplementations == nil {
		r.nationalImplementations = map[string]NationalImplementation{}
	}
	if err := n.Validate(); err != nil {
		return err
	}
	key := n.Key()
	if existing, ok := r.nationalImplementations[key]; ok {
		if !nationalImplementationsEqual(existing, n) {
			return fmt.Errorf("regulatory: national implementation %s already registered with different content; versioned records are immutable", key)
		}
		return nil
	}
	if n.Supersedes != "" {
		found := false
		for _, existing := range r.nationalImplementations {
			if existing.ID == n.ID && existing.Version == n.Supersedes {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("regulatory: national implementation %s supersedes unknown version %q", key, n.Supersedes)
		}
	}
	r.nationalImplementations[key] = n
	return nil
}

// NationalImplementation returns a versioned national implementation record.
func (r *Registry) NationalImplementation(id, version string) (NationalImplementation, bool) {
	if r.nationalImplementations == nil {
		return NationalImplementation{}, false
	}
	n, ok := r.nationalImplementations[id+"@"+version]
	return n, ok
}

// NationalImplementations returns all national implementation records sorted by
// jurisdiction, ID, then version.
func (r *Registry) NationalImplementations() []NationalImplementation {
	if r.nationalImplementations == nil {
		return nil
	}
	out := make([]NationalImplementation, 0, len(r.nationalImplementations))
	for _, n := range r.nationalImplementations {
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Jurisdiction != out[j].Jurisdiction {
			return out[i].Jurisdiction < out[j].Jurisdiction
		}
		if out[i].ID != out[j].ID {
			return out[i].ID < out[j].ID
		}
		return out[i].Version < out[j].Version
	})
	return out
}

// CurrentNationalImplementation returns the newest version for an ID by
// PublishedAt, then PromulgatedAt, then EffectiveDates max, then Version.
func (r *Registry) CurrentNationalImplementation(id string) (NationalImplementation, bool) {
	if r.nationalImplementations == nil {
		return NationalImplementation{}, false
	}
	var best NationalImplementation
	found := false
	for _, n := range r.nationalImplementations {
		if n.ID != id {
			continue
		}
		if !found || nationalImplementationNewer(n, best) {
			best = n
			found = true
		}
	}
	return best, found
}

func nationalImplementationNewer(a, b NationalImplementation) bool {
	at := nationalImplementationSortTime(a)
	bt := nationalImplementationSortTime(b)
	if !at.Equal(bt) {
		return at.After(bt)
	}
	return a.Version > b.Version
}

func nationalImplementationSortTime(n NationalImplementation) time.Time {
	var t time.Time
	if n.PublishedAt != nil && n.PublishedAt.After(t) {
		t = *n.PublishedAt
	}
	if n.PromulgatedAt != nil && n.PromulgatedAt.After(t) {
		t = *n.PromulgatedAt
	}
	for _, d := range n.EffectiveDates {
		if d.Date.After(t) {
			t = d.Date
		}
	}
	return t
}

func nationalImplementationsEqual(a, b NationalImplementation) bool {
	if a.ID != b.ID || a.Version != b.Version || a.Jurisdiction != b.Jurisdiction ||
		a.Instrument != b.Instrument || a.LegalBasis != b.LegalBasis ||
		a.Status != b.Status || a.Supersedes != b.Supersedes || a.Notes != b.Notes {
		return false
	}
	if !timePtrEqual(a.PublishedAt, b.PublishedAt) || !timePtrEqual(a.PromulgatedAt, b.PromulgatedAt) {
		return false
	}
	if len(a.AuthorityRoles) != len(b.AuthorityRoles) || len(a.EffectiveDates) != len(b.EffectiveDates) || len(a.Sources) != len(b.Sources) {
		return false
	}
	for i := range a.AuthorityRoles {
		if a.AuthorityRoles[i] != b.AuthorityRoles[i] {
			return false
		}
	}
	for i := range a.EffectiveDates {
		if a.EffectiveDates[i].Scope != b.EffectiveDates[i].Scope || !a.EffectiveDates[i].Date.Equal(b.EffectiveDates[i].Date) || a.EffectiveDates[i].Description != b.EffectiveDates[i].Description {
			return false
		}
	}
	for i := range a.Sources {
		as, bs := a.Sources[i], b.Sources[i]
		if as.Name != bs.Name || as.URL != bs.URL || as.SHA256 != bs.SHA256 || as.Notes != bs.Notes || !timePtrEqual(as.RetrievedAt, bs.RetrievedAt) {
			return false
		}
	}
	return true
}

func timePtrEqual(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(*b)
}
