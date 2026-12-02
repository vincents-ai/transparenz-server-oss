// SPDX-FileCopyrightText: 2026 Vincent Palmer
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of Transparenz, an open-source CRA compliance server.
// It is licensed under the GNU Affero General Public License v3.0; see LICENSE.

package regulatory

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLegislativeStatusLifecycle(t *testing.T) {
	draftStatuses := []LegislativeStatus{
		LegislativeStatusDraft,
		LegislativeStatusAssembleeAdopted,
		LegislativeStatusFinalLegislativeApproval,
	}
	for _, s := range draftStatuses {
		assert.True(t, s.Valid(), "%s should be valid", s)
		assert.True(t, s.IsDraft(), "%s should be draft/pre-enactment", s)
		assert.False(t, s.IsEnacted(), "%s should not be enacted", s)
	}

	enactedStatuses := []LegislativeStatus{
		LegislativeStatusPromulgated,
		LegislativeStatusPartiallyEffective,
		LegislativeStatusEffective,
	}
	for _, s := range enactedStatuses {
		assert.True(t, s.Valid(), "%s should be valid", s)
		assert.False(t, s.IsDraft(), "%s should not be draft", s)
		assert.True(t, s.IsEnacted(), "%s should be enacted", s)
	}
}

func TestNationalImplementationDraftGuard(t *testing.T) {
	adopted := time.Date(2026, 11, 17, 0, 0, 0, 0, time.UTC)
	n := NationalImplementation{
		ID:           "FR-TEST",
		Version:      "1",
		Jurisdiction: "FR",
		Instrument:   "Draft bill",
		LegalBasis:   "Directive (EU) 2022/2555",
		Status:       LegislativeStatusAssembleeAdopted,
		PublishedAt:  &adopted,
		Notes:        "Missing guard",
	}
	err := n.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "explicit non-effectiveness guard")

	n.Notes = "Not legally effective; must not be treated as enacted French law."
	require.NoError(t, n.Validate())
	assert.True(t, n.IsDraft())
	assert.False(t, n.IsEnacted())
	assert.False(t, n.LegallyEffectiveAt(time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)))
}

func TestNationalImplementationLegallyEffectiveAt(t *testing.T) {
	published := time.Date(2026, 11, 25, 0, 0, 0, 0, time.UTC)
	n := NationalImplementation{
		ID:           "DE-TEST",
		Version:      "1",
		Jurisdiction: "DE",
		Instrument:   "Test law",
		LegalBasis:   "Regulation (EU) 2024/2847",
		Status:       LegislativeStatusPartiallyEffective,
		PublishedAt:  &published,
		EffectiveDates: []NationalEffectiveDate{
			{Scope: "part-a", Date: time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC)},
			{Scope: "part-b", Date: time.Date(2027, 12, 11, 0, 0, 0, 0, time.UTC)},
		},
	}
	require.NoError(t, n.Validate())
	assert.False(t, n.LegallyEffectiveAt(time.Date(2026, 11, 25, 0, 0, 0, 0, time.UTC)))
	assert.True(t, n.LegallyEffectiveAt(time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC)))
	assert.True(t, n.HasEffectiveDateOnOrBefore(time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC)))
	assert.False(t, n.HasEffectiveDateOnOrBefore(time.Date(2026, 11, 25, 0, 0, 0, 0, time.UTC)))
}

func TestRegistryNationalImplementationsAreVersionedAndImmutable(t *testing.T) {
	r := NewRegistry()
	published := time.Date(2026, 11, 25, 0, 0, 0, 0, time.UTC)
	n := NationalImplementation{
		ID:           "DE-TEST",
		Version:      "1",
		Jurisdiction: "DE",
		Instrument:   "Test law",
		LegalBasis:   "Regulation (EU) 2024/2847",
		Status:       LegislativeStatusPromulgated,
		PublishedAt:  &published,
		Notes:        "Enacted record.",
	}
	require.NoError(t, r.AddNationalImplementation(n))
	require.NoError(t, r.AddNationalImplementation(n)) // idempotent

	changed := n
	changed.Notes = "Changed"
	err := r.AddNationalImplementation(changed)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "immutable")
}

func TestDefaultRegistryIncludesGermanCRANationalImplementation(t *testing.T) {
	r, _, err := BuildDefaultRegistry(retrieved)
	require.NoError(t, err)

	n, ok := r.NationalImplementation(NationalImplementationDECRABGBl355, "2026-11-25")
	require.True(t, ok, "DE CRA national implementation record should be present")

	assert.Equal(t, "DE", n.Jurisdiction)
	assert.Equal(t, LegislativeStatusPartiallyEffective, n.Status)
	assert.False(t, n.IsDraft())
	assert.True(t, n.IsEnacted())
	assert.Equal(t, "Regulation (EU) 2024/2847 (Cyber Resilience Act) — national implementation measure", n.LegalBasis)
	assert.Contains(t, n.Instrument, "BGBl. 2026 I Nr. 355")
	assert.Contains(t, n.Instrument, "Cyberresilienz-Verordnung")

	// Facts from brief / BGBl 2026 I Nr. 355 (published 25 Nov 2026, Ausfertigung 20 Nov 2026).
	require.NotNil(t, n.PublishedAt)
	assert.Equal(t, "2026-11-25", n.PublishedAt.Format("2006-01-02"))
	require.NotNil(t, n.PromulgatedAt)
	assert.Equal(t, "2026-11-20", n.PromulgatedAt.Format("2006-01-02"))

	require.Len(t, n.AuthorityRoles, 3)
	roles := map[string]string{}
	for _, role := range n.AuthorityRoles {
		roles[role.Role] = role.Authority
	}
	assert.Equal(t, "Bundesamt für Sicherheit in der Informationstechnik (BSI)", roles["market_surveillance_authority"])
	assert.Equal(t, "Bundesamt für Sicherheit in der Informationstechnik (BSI)", roles["notifying_authority"])

	require.Len(t, n.EffectiveDates, 2)
	effective := map[string]string{}
	for _, d := range n.EffectiveDates {
		effective[d.Scope] = d.Date.Format("2006-01-02")
	}
	assert.Equal(t, "2026-11-26", effective["specified_bsi_authority_provisions"])
	assert.Equal(t, "2027-12-11", effective["remaining_provisions"])

	// Staggered commencement: authority provisions already in force, remaining provisions not yet.
	assert.True(t, n.LegallyEffectiveAt(time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC)))
	assert.False(t, n.HasEffectiveDateOnOrBefore(time.Date(2026, 11, 25, 0, 0, 0, 0, time.UTC)))

	assert.Contains(t, n.Notes, "does not create a new EU-wide manufacturer obligation")
	require.NotEmpty(t, n.Sources)
	assert.Contains(t, n.Sources[0].URL, "recht.bund.de/bgbl/1/2026/355/VO.html")
}

func TestDefaultRegistryIncludesFranceNIS2DraftAsNotEffective(t *testing.T) {
	r, _, err := BuildDefaultRegistry(retrieved)
	require.NoError(t, err)

	n, ok := r.NationalImplementation(NationalImplementationFRNIS2Bill, "2026-11-17-first-reading")
	require.True(t, ok, "FR NIS2 draft record should be present")

	assert.Equal(t, "FR", n.Jurisdiction)
	assert.Equal(t, LegislativeStatusAssembleeAdopted, n.Status)
	assert.True(t, n.IsDraft(), "first-reading adoption is not enacted law")
	assert.False(t, n.IsEnacted())
	assert.False(t, n.LegallyEffectiveAt(time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)))
	assert.False(t, n.LegallyEffectiveAt(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)))
	assert.Empty(t, n.EffectiveDates, "draft record must not have effective dates")

	require.NotNil(t, n.PublishedAt)
	assert.Equal(t, "2026-11-17", n.PublishedAt.Format("2006-01-02"))
	assert.Contains(t, n.Notes, "NOT LEGALLY EFFECTIVE")
	assert.Contains(t, n.Notes, "must not be treated as enacted French law")
	assert.Contains(t, n.Notes, "must not activate draft French requirements as current legal obligations")
	assert.Contains(t, n.Notes, "464/64/16")
}

func TestDefaultRegistryNationalImplementationsDoNotCreateEUObligations(t *testing.T) {
	r, _, err := BuildDefaultRegistry(retrieved)
	require.NoError(t, err)

	// National implementation records are tracked separately; they must not add
	// EU obligations or mutate the CRA Article 14 obligation.
	obls := r.Obligations()
	for _, o := range obls {
		assert.NotContains(t, o.ID, "DE-CRA-BGBL")
		assert.NotContains(t, o.ID, "FR-NIS2")
	}
	_, ok := r.Obligation(ObligationCRAArticle14Report)
	require.True(t, ok)

	nationals := r.NationalImplementations()
	require.Len(t, nationals, 2)
}
