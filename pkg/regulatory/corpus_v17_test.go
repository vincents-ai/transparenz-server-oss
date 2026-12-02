// SPDX-FileCopyrightText: 2026 Vincent Palmer
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of Transparenz, an open-source CRA compliance server.
// It is licensed under the GNU Affero General Public License v3.0; see LICENSE.

package regulatory

import (
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vincents-ai/transparenz-server-oss/pkg/regulatory/cra"
)

func v17Schema(t *testing.T) *ReportingSchema {
	t.Helper()
	_, sr := corpus(t)
	s, ok := sr.Schema(SchemaIDSRPGlossaryV17)
	require.True(t, ok, "the v1.7 schema must be registered")
	require.Equal(t, SchemaIDSRPGlossaryV17, s.ID)
	return s
}

func TestV17RequiredSetsMatchThePublishedMatrix(t *testing.T) {
	s := v17Schema(t)

	commonEW := []string{
		FieldV17NotificationType, FieldV17Title, FieldV17Summary,
		FieldV17ManufacturerName, FieldV17MemberStates,
		FieldV17ProductName, FieldV17ProductVersion,
	}

	cases := []struct {
		name     string
		stage    Stage
		class    EventClass
		expected []string
	}{
		{"AEV / early warning", StageEarlyWarning, EventClassAEV, append(append([]string{}, commonEW...), FieldV17AEVAwareness)},
		{"AEV / 72h", StageNotification72h, EventClassAEV, []string{FieldV17GeneralInfo}},
		{"AEV / final report", StageFinalReport, EventClassAEV, []string{
			FieldV17MeasuresTaken, FieldV17MeasuresForUsers,
			FieldV17MeasureDate, FieldV17UpdateDetails,
			FieldV17SeverityDesc, FieldV17ImpactDesc,
		}},
		{"SI / early warning", StageEarlyWarning, EventClassSI, append(append([]string{}, commonEW...), FieldV17IncidentSuspected, FieldV17IncidentAwareness)},
		{"SI / 72h", StageNotification72h, EventClassSI, []string{FieldV17IncidentNature, FieldV17IncidentAssessment}},
		{"SI / final report", StageFinalReport, EventClassSI, []string{
			FieldV17MeasuresTaken, FieldV17MeasuresForUsers,
			FieldV17IncidentMeasures, FieldV17IncidentSeverity,
			FieldV17IncidentImpact, FieldV17IncidentRootCause,
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			expected := append([]string{}, tc.expected...)
			sort.Strings(expected)
			assert.Equal(t, expected, requiredIDs(s, tc.stage, tc.class))
		})
	}
}

func TestEveryV17FieldIdentifierIsSourced(t *testing.T) {
	s := v17Schema(t)
	for _, f := range s.Fields() {
		assert.True(t, f.IdentifierSourced,
			"field %s (%s) is marked as a locally-assigned identifier, not a transcribed one", f.ID, f.Name)
		assert.Equal(t, f.ID, f.IdentifierPosition,
			"field %s must carry its own published position, got %q", f.ID, f.IdentifierPosition)
		require.NotEmpty(t, f.SourceKey, "field %s is not pinned to a source version", f.ID)
		require.NotEmpty(t, f.Format, "field %s has no format", f.ID)
	}
}

func TestV17CharacterLimitsAreEnforced(t *testing.T) {
	s := v17Schema(t)
	f, ok := s.Field(FieldV17Title)
	require.True(t, ok)
	require.Equal(t, 255, f.MaxLength)

	values := Values{}
	for _, id := range requiredIDs(s, StageEarlyWarning, EventClassAEV) {
		values[id] = "placeholder"
	}
	values[FieldV17NotificationType] = "Vulnerability"
	values[FieldV17AEVAwareness] = "2026-09-20 08:45 UTC"
	values[FieldV17Title] = strings.Repeat("x", 256)
	err := s.Validate(StageEarlyWarning, EventClassAEV, values)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "at most 255")

	values[FieldV17Title] = strings.Repeat("ä", 255)
	require.NoError(t, s.Validate(StageEarlyWarning, EventClassAEV, values))
}

func TestV17NonApplicableFieldsAreRejectedNotCarriedForward(t *testing.T) {
	s := v17Schema(t)
	cases := []struct {
		name  string
		stage Stage
		class EventClass
		field string
		value string
	}{
		{"CVE identifier at the 72-hour notification", StageNotification72h, EventClassAEV, FieldV17CVEID, "CVE-2026-31337"},
		{"CVE identifier at the final report", StageFinalReport, EventClassAEV, FieldV17CVEID, "CVE-2026-31337"},
		{"attack vector at early warning", StageEarlyWarning, EventClassAEV, FieldV17AttackVector, "network"},
		{"PEC at early warning", StageEarlyWarning, EventClassAEV, FieldV17PEC, "a)"},
		{"incident awareness at 72 hours", StageNotification72h, EventClassSI, FieldV17IncidentAwareness, "2026-09-20 08:45 UTC"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := s.Validate(tc.stage, tc.class, Values{tc.field: tc.value})
			require.Error(t, err)
			var found bool
			for _, i := range conformanceIssues(t, err) {
				if i.FieldID == tc.field && strings.Contains(i.Problem, "does not apply") {
					found = true
				}
			}
			assert.True(t, found, "expected a not-applicable issue for %s, got: %v", tc.field, conformanceIssues(t, err))
		})
	}
}

func TestV17ConditionalFieldsDoNotFailWhenAbsent(t *testing.T) {
	s := v17Schema(t)
	for _, tc := range []struct {
		field string
		stage Stage
		class EventClass
	}{
		{FieldV17Actor, StageFinalReport, EventClassAEV},
		{FieldV17AEVOccurred, StageNotification72h, EventClassAEV},
		{FieldV17IncidentSuspected, StageNotification72h, EventClassSI},
	} {
		f, ok := s.Field(tc.field)
		require.True(t, ok)
		require.Equal(t, RequirementInheritedOrUpdate, f.RequirementAt(tc.stage, tc.class))
		issues := conformanceIssues(t, s.Validate(tc.stage, tc.class, Values{}))
		require.NotEmpty(t, issues)
		for _, i := range issues {
			assert.False(t, i.FieldID == tc.field && strings.Contains(i.Problem, "but absent"),
				"%s must not be reported as a missing required field", tc.field)
		}
	}
}

func TestV17AwarenessFieldCarriesTheDeadlineAnchor(t *testing.T) {
	s := v17Schema(t)
	awarenessAt := time.Date(2026, 9, 20, 8, 45, 0, 0, time.UTC)
	awareness := cra.Awareness{
		AwarenessAt: awarenessAt,
		Source:      cra.AwarenessSourceInternalTelemetry,
		Evidence:    "advisory snapshot sha256:aa11 export of feed entry 2026-09-20T08:41Z",
	}
	require.NoError(t, awareness.Validate())
	deadline, err := cra.DeadlineAt(cra.Anchors{Awareness: awareness}, cra.EventTypeAEV, cra.StageEarlyWarning)
	require.NoError(t, err)

	for _, class := range []EventClass{EventClassAEV, EventClassSI} {
		field, ok := AwarenessFieldForV17(class)
		require.True(t, ok)
		value := SRPTimestamp(awarenessAt)
		values := Values{field: value}
		for _, i := range conformanceIssues(t, s.Validate(StageEarlyWarning, class, values)) {
			assert.NotEqual(t, field, i.FieldID, "awareness value %q must pass format check: %s", value, i.Problem)
		}
		parsed, err := ParseSRPTimestamp(value)
		require.NoError(t, err)
		assert.True(t, parsed.Equal(awarenessAt))
		rederived, err := cra.DeadlineAt(cra.Anchors{Awareness: cra.Awareness{
			AwarenessAt: parsed, Source: awareness.Source, Evidence: awareness.Evidence,
		}}, cra.EventTypeAEV, cra.StageEarlyWarning)
		require.NoError(t, err)
		assert.True(t, rederived.Equal(deadline))
	}
}

func TestV17Field13EnumIncludesAlreadyExists(t *testing.T) {
	s := v17Schema(t)
	f, ok := s.Field(FieldV17MitigationSoon)
	require.True(t, ok)
	assert.Equal(t, FormatEnum, f.Format)
	assert.Equal(t, []string{"Yes", "No", "Already exists"}, f.EnumValues)

	err := s.Validate(StageEarlyWarning, EventClassAEV, Values{FieldV17MitigationSoon: "Already exists"})
	for _, i := range conformanceIssues(t, err) {
		assert.NotEqual(t, FieldV17MitigationSoon, i.FieldID, "Already exists must be accepted by v1.7 field 13")
	}
}

func TestV17PECDelayReasonFormatIsCheckboxList(t *testing.T) {
	// Evidence: ENISA SRP Glossary v1.7 live page and retained HTML
	// (ENISA_SRP_GLOSSARY_v1.7_2026-11-27.html) show v29 "PEC Delay Reason" with
	// Expected format "Select applicable check box" and three checkbox rows for
	// the Art. 16(2) CRA third-subparagraph circumstances. v1.6.md states
	// "v29 is a checkbox select". v28 is the parallel PEC option selection and is
	// FormatList in both v1.6 and v1.7 schemas. This resolves the earlier
	// conservative FormatText transcription.
	s := v17Schema(t)

	v28, ok := s.Field(FieldV17PEC)
	require.True(t, ok)
	assert.Equal(t, FormatList, v28.Format, "v28 PEC is a select of applicable PEC option(s)")

	v29, ok := s.Field(FieldV17PECDelayReason)
	require.True(t, ok)
	assert.Equal(t, FormatList, v29.Format, "v29 PEC Delay Reason is a checkbox select per ENISA glossary format")
	assert.Equal(t, RequirementNotApplicable, v29.RequirementAt(StageEarlyWarning, EventClassAEV))
	assert.Equal(t, RequirementOptional, v29.RequirementAt(StageNotification72h, EventClassAEV))
	assert.Equal(t, RequirementNotApplicable, v29.RequirementAt(StageFinalReport, EventClassAEV))
	assert.True(t, v29.AppliesTo(EventClassAEV))
	assert.False(t, v29.AppliesTo(EventClassSI))
}

func TestV17AwarenessFieldMappingIsPerEventClass(t *testing.T) {
	aev, ok := AwarenessFieldForV17(EventClassAEV)
	require.True(t, ok)
	assert.Equal(t, "v26", aev)
	si, ok := AwarenessFieldForV17(EventClassSI)
	require.True(t, ok)
	assert.Equal(t, "i37", si)
	_, ok = AwarenessFieldForV17(EventClass("other"))
	assert.False(t, ok)
}

func TestV17ENISAConformanceFixtures(t *testing.T) {
	s := v17Schema(t)
	commonEW := Values{
		FieldV17Title:            "Active exploitation affecting Example Gateway 4.2",
		FieldV17Summary:          "An actively exploited authentication bypass affects Example Gateway 4.2.",
		FieldV17ManufacturerName: "Example Manufacturing GmbH",
		FieldV17MemberStates:     "Germany; Netherlands",
		FieldV17ProductName:      "Example Gateway",
		FieldV17ProductVersion:   "4.0 to 4.2.1",
	}
	aevEW := withFields(commonEW,
		FieldV17NotificationType, "Vulnerability",
		FieldV17CVEID, "CVE-2026-31337",
		FieldV17AEVAwareness, "2026-09-20 08:45 UTC",
	)
	aev72 := Values{FieldV17GeneralInfo: "Auth bypass in management interface."}
	aevFinal := Values{
		FieldV17MeasuresTaken: "Update 4.2.2 released.", FieldV17MeasuresForUsers: "Install 4.2.2.",
		FieldV17MeasureDate: "2026-09-22 14:00 UTC", FieldV17UpdateDetails: "Patch 4.2.2 fixes auth check.",
		FieldV17SeverityDesc: "High.", FieldV17ImpactDesc: "Remote compromise.",
	}
	siEW := withFields(commonEW,
		FieldV17NotificationType, "Incident",
		FieldV17IncidentSuspected, "Yes. Intentional modification.",
		FieldV17IncidentAwareness, "2026-09-20 08:45 UTC",
	)
	si72 := Values{FieldV17IncidentNature: "Malicious code in update service.", FieldV17IncidentAssessment: "Limited to 3 instances."}
	siFinal := Values{
		FieldV17MeasuresTaken: "Suspended updates.", FieldV17MeasuresForUsers: "Verify signatures.",
		FieldV17IncidentMeasures: "Monitoring extended.", FieldV17IncidentSeverity: "Low.",
		FieldV17IncidentImpact: "Minimal.", FieldV17IncidentRootCause: "Supply-chain compromise.",
	}

	fixtures := []struct {
		name   string
		class  EventClass
		stage  Stage
		values Values
	}{
		{"AEV / early warning", EventClassAEV, StageEarlyWarning, aevEW},
		{"AEV / 72h notification", EventClassAEV, StageNotification72h, aev72},
		{"AEV / final report", EventClassAEV, StageFinalReport, aevFinal},
		{"SI / early warning", EventClassSI, StageEarlyWarning, siEW},
		{"SI / 72h notification", EventClassSI, StageNotification72h, si72},
		{"SI / final report", EventClassSI, StageFinalReport, siFinal},
	}
	for _, fx := range fixtures {
		t.Run(fx.name, func(t *testing.T) {
			require.NoError(t, s.Validate(fx.stage, fx.class, fx.values))
		})
	}
}

func TestV17SourceIsRetainedArtifact(t *testing.T) {
	reg, _, err := BuildDefaultRegistry(time.Now().UTC())
	require.NoError(t, err)
	src, ok := reg.Source(AuthorityENISAOperationalGuidance, DocSRPGlossary, srpGlossaryV17Version)
	require.True(t, ok, "the v1.7 glossary must be registered as a source")
	require.True(t, src.IsVerifiable(), "v1.7 source carries retained bytes")
	require.True(t, src.VerifyHash(SRPGlossaryV17PageText()))

	artifact := SRPGlossaryV17Artifact()
	require.True(t, artifact.Verify())
	require.Equal(t, artifact.ContentHash, src.SourceHash)
}
