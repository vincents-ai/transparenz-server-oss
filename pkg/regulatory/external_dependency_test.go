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

func TestDefaultExternalDependenciesAreValid(t *testing.T) {
	deps := DefaultExternalDependencies()
	require.NotEmpty(t, deps)
	require.NoError(t, ValidateExternalDependencies(deps))
}

func TestCRANotifiedBodyDependencyIsTrackedAsVerificationRequired(t *testing.T) {
	deps := DefaultExternalDependencies()
	d, ok := ExternalDependencyByID(deps, "CRA-CONFORMITY-ASSESSMENT-BODY-AVAILABILITY")
	require.True(t, ok)

	assert.Equal(t, DependencyConformityAssessment, d.Kind)
	assert.Equal(t, DependencyStatusUnavailable, d.Status)
	assert.True(t, d.NeedsVerification)
	assert.NotEmpty(t, d.VerificationNote)
	assert.Equal(t, time.Date(2026, 11, 6, 0, 0, 0, 0, time.UTC), d.AsOf)
	assert.Contains(t, d.Summary, "9 CRA conformity-assessment-body applications pending with DAkkS")
	assert.Contains(t, d.Summary, "no CRA notified bodies were listed in NANDO")
	assert.Contains(t, d.Summary, "11 December 2026 CRA Art. 35(2) target")
	require.NotEmpty(t, d.Citations)
	assert.Contains(t, d.Citations[0].Title, "Bundestag disclosure")
}

func TestExternalDependencyValidationRequiresCitationAndVerificationNote(t *testing.T) {
	d := ExternalDependency{
		ID:                "DEP-1",
		Kind:              DependencyConformityAssessment,
		Title:             "Example",
		Summary:           "Summary",
		Status:            DependencyStatusUnknown,
		AsOf:              time.Unix(1, 0).UTC(),
		NeedsVerification: true,
	}
	err := d.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "citation")

	d.Citations = []ExternalDependencyCitation{{Title: "source"}}
	err = d.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "verification_note")

	d.VerificationNote = "check primary register"
	require.NoError(t, d.Validate())
}

func TestValidateExternalDependenciesRejectsDuplicateIDs(t *testing.T) {
	deps := []ExternalDependency{
		{ID: "DUP", Kind: DependencyConformityAssessment, Title: "A", Summary: "s", Status: DependencyStatusUnknown, AsOf: time.Unix(1, 0).UTC(), Citations: []ExternalDependencyCitation{{Title: "c"}}},
		{ID: "DUP", Kind: DependencyConformityAssessment, Title: "B", Summary: "s", Status: DependencyStatusUnknown, AsOf: time.Unix(1, 0).UTC(), Citations: []ExternalDependencyCitation{{Title: "c"}}},
	}
	err := ValidateExternalDependencies(deps)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "duplicate")
}
