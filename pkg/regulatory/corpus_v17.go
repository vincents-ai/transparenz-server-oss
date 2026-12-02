// SPDX-FileCopyrightText: 2026 Vincent Palmer
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of Transparenz, an open-source CRA compliance server.
// It is licensed under the GNU Affero General Public License v3.0; see LICENSE.

package regulatory

import (
	_ "embed"
	"fmt"
	"time"
)

// SchemaIDSRPGlossaryV17 is the reporting schema transcribed from ENISA SRP
// Glossary v1.7 (last update 27 November 2026).
//
// v1.7 is a retained, field-by-field transcription from the published glossary
// page artifact (ENISA_SRP_GLOSSARY_v1.7_2026-11-27.html). Where the retained
// artifact is ambiguous or not machine-verifiable, the schema records the
// ambiguity explicitly rather than guessing; see the field descriptions and the
// v1.7 table/conformance tests.
const SchemaIDSRPGlossaryV17 = "ENISA-SRP-1.7"

// Field identifiers for the v1.7 glossary, transcribed verbatim.
//
// The positions are ENISA's own and are identical to the v1.6 set. They are kept
// as a separate V17 constant set for the same reason v1.6 has its own set: a
// field identifier is only meaningful together with the schema version that
// defines it.
const (
	FieldV17NotificationType   = "1"
	FieldV17Title              = "2"
	FieldV17Summary            = "3"
	FieldV17ManufacturerName   = "4"
	FieldV17MemberStates       = "5"
	FieldV17ProductName        = "6"
	FieldV17ProductVersion     = "7"
	FieldV17AdditionalInfo     = "7a"
	FieldV17ProductType        = "8"
	FieldV17ProductClass       = "9"
	FieldV17ProductCategory    = "10"
	FieldV17EndOfSupport       = "11"
	FieldV17ComponentName      = "12"
	FieldV17MitigationSoon     = "13"
	FieldV17UserAction         = "14"
	FieldV17Sensitivity        = "15"
	FieldV17MeasuresTaken      = "16"
	FieldV17MeasuresForUsers   = "17"
	FieldV17AttackVector       = "18"
	FieldV17CVEID              = "v19"
	FieldV17EUVDID             = "v20"
	FieldV17GeneralInfo        = "v21"
	FieldV17MeasureDate        = "v22"
	FieldV17UpdateDetails      = "v23"
	FieldV17SeverityDesc       = "v24"
	FieldV17ImpactDesc         = "v25"
	FieldV17AEVAwareness       = "v26"
	FieldV17AEVOccurred        = "v26a"
	FieldV17Actor              = "v27"
	FieldV17PEC                = "v28"
	FieldV17PECDelayReason     = "v29"
	FieldV17FurtherInfo        = "v30"
	FieldV17IncidentSuspected  = "i31"
	FieldV17IncidentNature     = "i32"
	FieldV17IncidentMeasures   = "i33"
	FieldV17IncidentSeverity   = "i34"
	FieldV17IncidentImpact     = "i35"
	FieldV17IncidentRootCause  = "i36"
	FieldV17IncidentAwareness  = "i37"
	FieldV17IncidentOccurred   = "i38"
	FieldV17IncidentAssessment = "i39"
	FieldV17ARNote             = "40"
	FieldV17CSIRTNote          = "41"
)

// AwarenessFieldForV17 returns the v1.7 field a report's awareness timestamp is
// filed in, per event class. Positions are the same as v1.6 (v26/i37).
func AwarenessFieldForV17(class EventClass) (string, bool) {
	switch class {
	case EventClassAEV:
		return FieldV17AEVAwareness, true
	case EventClassSI:
		return FieldV17IncidentAwareness, true
	default:
		return "", false
	}
}

// srp17Field is one row of the v1.7 field matrix. It mirrors srp16Field so the
// transcription can be reviewed line by line against the retained HTML.
type srp17Field struct {
	id                string
	name              string
	desc              string
	format            FieldFormat
	enum              []string
	maxLen            int
	applies           []EventClass
	authorityAuthored bool
	ew                Requirement
	n72               Requirement
	fr                Requirement
}

var srp17Matrix = []srp17Field{
	{
		id: FieldV17NotificationType, name: "Notification type (Actively Exploited Vulnerability/Severe Incident)",
		desc:   "Indicates whether the notification concerns an actively exploited vulnerability (AEV) or a severe incident (SI) having an impact on the security of a product with digital elements.",
		format: FormatEnum, enum: []string{"Vulnerability", "Incident"},
		applies: bothClasses,
		ew:      RequirementRequired, n72: RequirementNotApplicable, fr: RequirementNotApplicable,
	},
	{
		id: FieldV17Title, name: "Title",
		desc:    "Short human-readable name for the notification.",
		format:  FormatText,
		maxLen:  255,
		applies: bothClasses,
		ew:      RequirementRequired, n72: RequirementNotApplicable, fr: RequirementNotApplicable,
	},
	{
		id: FieldV17Summary, name: "Summary",
		desc:    "Concise overview of the facts, affected product, and issue being notified.",
		format:  FormatMultiline,
		maxLen:  4000,
		applies: bothClasses,
		ew:      RequirementRequired, n72: RequirementNotApplicable, fr: RequirementNotApplicable,
	},
	{
		id: FieldV17ManufacturerName, name: "Manufacturer name",
		desc:    "Name of the natural or legal person who develops or manufactures the product with digital elements or has the product with digital elements designed, developed or manufactured, and markets it under its name or trademark, whether for payment, monetisation or free of charge.",
		format:  FormatText,
		applies: bothClasses,
		ew:      RequirementRequired, n72: RequirementNotApplicable, fr: RequirementNotApplicable,
	},
	{
		id: FieldV17MemberStates, name: "Member States where product available (CSIRT Designated as Coordinator and Concerned CSIRTs)",
		desc:    "Member States in which territory the manufacturer is aware that the affected product has been made available; used to determine concerned CSIRTs.",
		format:  FormatList,
		applies: bothClasses,
		ew:      RequirementRequired, n72: RequirementNotApplicable, fr: RequirementNotApplicable,
	},
	{
		id: FieldV17ProductName, name: "Product Name",
		desc:    "Name that identifies the affected product with digital elements.",
		format:  FormatText,
		maxLen:  255,
		applies: bothClasses,
		ew:      RequirementRequired, n72: RequirementNotApplicable, fr: RequirementNotApplicable,
	},
	{
		id: FieldV17ProductVersion, name: "Product Version",
		desc:    "Version, release, build, model, or other revision information required to identify the affected product instance.",
		format:  FormatText,
		maxLen:  255,
		applies: bothClasses,
		ew:      RequirementRequired, n72: RequirementNotApplicable, fr: RequirementNotApplicable,
	},
	{
		id: FieldV17AdditionalInfo, name: "Additional Information",
		desc:    "Any extra details about the manufacturer that the standard fields don’t cover, but that help the CDaC correctly identify the entity.",
		format:  FormatText,
		maxLen:  255,
		applies: bothClasses,
		ew:      RequirementOptional, n72: RequirementNotApplicable, fr: RequirementNotApplicable,
	},
	{
		id: FieldV17ProductType, name: "Product Type (Default/Important Product with Digital Elements/Critical Product with Digital Elements)",
		desc:   "Regulatory category indicating whether the product is default, important, or critical under the CRA classification framework.",
		format: FormatEnum, enum: []string{"Default", "Important", "Critical"},
		applies: bothClasses,
		ew:      RequirementOptional, n72: RequirementNotApplicable, fr: RequirementNotApplicable,
	},
	{
		id: FieldV17ProductClass, name: "Product class",
		desc:    "For an Important Product with Digital Elements, the applicable Class I or Class II category used for conformity-assessment treatment.",
		format:  FormatText,
		applies: bothClasses,
		ew:      RequirementOptional, n72: RequirementNotApplicable, fr: RequirementNotApplicable,
	},
	{
		id: FieldV17ProductCategory, name: "Product category",
		desc:    "The applicable CRA product category, normally selected from the relevant category list, as mentioned in the CRA Annexes III or IV.",
		format:  FormatText,
		applies: bothClasses,
		ew:      RequirementOptional, n72: RequirementNotApplicable, fr: RequirementNotApplicable,
	},
	{
		id: FieldV17EndOfSupport, name: "End of the support indicator",
		desc:   "Indicates whether the product with digital elements has reached the end of the support period.",
		format: FormatEnum, enum: []string{"Yes", "No"},
		applies: bothClasses,
		ew:      RequirementOptional, n72: RequirementNotApplicable, fr: RequirementNotApplicable,
	},
	{
		id: FieldV17ComponentName, name: "Component name",
		desc:    "Name of the software or hardware component in which the vulnerability or incident is located or observed.",
		format:  FormatText,
		maxLen:  255,
		applies: bothClasses,
		ew:      RequirementOptional, n72: RequirementNotApplicable, fr: RequirementNotApplicable,
	},
	{
		id: FieldV17MitigationSoon, name: "Mitigating measure expected shortly",
		desc:   "Indicates whether an effective risk-mitigation measure, such as a security update or user guidance, is expected to become available or already is.",
		format: FormatEnum, enum: []string{"Yes", "No", "Already exists"},
		applies: bothClasses,
		ew:      RequirementOptional, n72: RequirementNotApplicable, fr: RequirementNotApplicable,
	},
	{
		id: FieldV17UserAction, name: "User Action able to reduce impact",
		desc:    "Action that product users can take to prevent, reduce, or contain the impact of the actively exploited vulnerability or severe incident.",
		format:  FormatMultiline,
		maxLen:  4000,
		applies: bothClasses,
		ew:      RequirementOptional, n72: RequirementNotApplicable, fr: RequirementNotApplicable,
	},
	{
		id: FieldV17Sensitivity, name: "Considered sensitivity of information",
		desc:    "Manufacturer's assessment of how sensitive the notified information is to inform secure handling and dissemination decisions.",
		format:  FormatText,
		maxLen:  255,
		applies: bothClasses,
		ew:      RequirementOptional, n72: RequirementOptional, fr: RequirementNotApplicable,
	},
	{
		id: FieldV17MeasuresTaken, name: "Corrective or mitigating measures taken",
		desc:    "Actions already implemented by the manufacturer or other responsible party to correct the issue or reduce its risk or impact.",
		format:  FormatMultiline,
		maxLen:  2000,
		applies: bothClasses,
		ew:      RequirementOptional, n72: RequirementOptional, fr: RequirementRequired,
	},
	{
		id: FieldV17MeasuresForUsers, name: "Corrective or mitigating measures that users can take",
		desc:    "Instructions or actions users can apply to reduce exposure or impact, including workarounds, configuration changes, patches, or isolation measures.",
		format:  FormatMultiline,
		maxLen:  4000,
		applies: bothClasses,
		ew:      RequirementOptional, n72: RequirementOptional, fr: RequirementRequired,
	},
	{
		id: FieldV17AttackVector, name: "Attack vector",
		desc:    "Description or structured classification of the path or means by which exploitation or compromise can occur.",
		format:  FormatText,
		maxLen:  255,
		applies: bothClasses,
		ew:      RequirementNotApplicable, n72: RequirementOptional, fr: RequirementNotApplicable,
	},
	{
		id: FieldV17CVEID, name: "CVE ID",
		desc:    "CVE Identifier (CVE ID) assigned to the publicly disclosed vulnerability under the Common Vulnerabilities and Exposures (CVE) Program.",
		format:  FormatIdentifier,
		maxLen:  255,
		applies: aevOnly,
		ew:      RequirementOptional, n72: RequirementNotApplicable, fr: RequirementNotApplicable,
	},
	{
		id: FieldV17EUVDID, name: "EUVD ID",
		desc:    "Identifier of the vulnerability record in the European Vulnerability Database (EUVD).",
		format:  FormatIdentifier,
		maxLen:  255,
		applies: aevOnly,
		ew:      RequirementOptional, n72: RequirementNotApplicable, fr: RequirementNotApplicable,
	},
	{
		id: FieldV17GeneralInfo, name: "General information",
		desc:    "High-level description of the vulnerability and, where known, how exploitation works, without requiring the full final technical analysis.",
		format:  FormatMultiline,
		maxLen:  4000,
		applies: aevOnly,
		ew:      RequirementOptional, n72: RequirementRequired, fr: RequirementNotApplicable,
	},
	{
		id: FieldV17MeasureDate, name: "Date when corrective or mitigating measure has been available",
		desc:    "Date and time when the mitigating measure has been available.",
		format:  FormatDateTime,
		applies: aevOnly,
		ew:      RequirementOptional, n72: RequirementOptional, fr: RequirementRequired,
	},
	{
		id: FieldV17UpdateDetails, name: "Details about the security update/corrective measure available",
		desc:    "Information on available corrective measures and security updates.",
		format:  FormatMultiline,
		maxLen:  2000,
		applies: aevOnly,
		ew:      RequirementOptional, n72: RequirementOptional, fr: RequirementRequired,
	},
	{
		id: FieldV17SeverityDesc, name: "Description of the severity of the vulnerability",
		desc:    "Complete description of the actively exploited vulnerability, including at least its severity.",
		format:  FormatMultiline,
		maxLen:  4000,
		applies: aevOnly,
		ew:      RequirementOptional, n72: RequirementOptional, fr: RequirementRequired,
	},
	{
		id: FieldV17ImpactDesc, name: "Description of the impact of the vulnerability",
		desc:    "Complete description of the actively exploited vulnerability, including at least its impact.",
		format:  FormatMultiline,
		maxLen:  4000,
		applies: aevOnly,
		ew:      RequirementOptional, n72: RequirementOptional, fr: RequirementRequired,
	},
	{
		id: FieldV17AEVAwareness, name: "Date and time when you become aware of the Actively Exploited Vulnerability (timezone derived from settings)",
		desc:    "Date and time when the manufacturer or another relevant party first detected the vulnerability.",
		format:  FormatDateTime,
		applies: aevOnly,
		ew:      RequirementRequired, n72: RequirementNotApplicable, fr: RequirementNotApplicable,
	},
	{
		id: FieldV17AEVOccurred, name: "Date and time when the Actively Exploited Vulnerability occurred (timezone derived from settings)",
		desc:    "Known or estimated date and time when the actively exploited vulnerability occured.",
		format:  FormatDateTime,
		applies: aevOnly,
		ew:      RequirementOptional, n72: RequirementInheritedOrUpdate, fr: RequirementNotApplicable,
	},
	{
		id: FieldV17Actor, name: "Malicious actor that has exploited/is exploiting the vulnerability",
		desc:    "Available information about the actor that exploited or is exploiting the vulnerability, without requiring attribution where information is unavailable.",
		format:  FormatText,
		maxLen:  100,
		applies: aevOnly,
		ew:      RequirementOptional, n72: RequirementOptional, fr: RequirementInheritedOrUpdate,
	},
	{
		id: FieldV17PEC, name: "Particularly Exceptional Circumstances (PEC)",
		desc:    "Selection indicating that one or more legally specified circumstances in the third subparagraph of Article 16 (2) of CRA justify withholding the full 72-hour AEV notification from simultaneous access by ENISA and/or delaying wider dissemination.",
		format:  FormatList,
		applies: aevOnly,
		ew:      RequirementNotApplicable, n72: RequirementOptional, fr: RequirementNotApplicable,
	},
	{
		id: FieldV17PECDelayReason, name: "PEC Delay Reason",
		desc: "Selection of at least one of the three legally specified circumstances in Article 16(2) CRA third subparagraph " +
			"justifying withholding the full 72-hour AEV notification from simultaneous ENISA access and/or delaying wider dissemination. " +
			"Format is FormatList (checkbox multi-select): the retained v1.7 HTML and live ENISA SRP glossary page both show " +
			"'Select applicable check box' with three checkbox rows; ENISA_SRP_GLOSSARY_v1.6.md states 'v29 is a checkbox select'. " +
			"v28 is the parallel PEC option selection and is FormatList.",
		format:  FormatList,
		applies: aevOnly,
		ew:      RequirementNotApplicable, n72: RequirementOptional, fr: RequirementNotApplicable,
	},
	{
		id: FieldV17FurtherInfo, name: "Please provide further information",
		desc:    "Description of anything that should be helpful for CSIRT Designated as Coordinator (CDaC) taking their decision.",
		format:  FormatText,
		maxLen:  800,
		applies: aevOnly,
		ew:      RequirementNotApplicable, n72: RequirementOptional, fr: RequirementNotApplicable,
	},
	{
		id: FieldV17IncidentSuspected, name: "Incident is suspected of unlawful or malicious acts",
		desc:    "Indication of whether available evidence suggests the incident resulted from unlawful or malicious activity.",
		format:  FormatText,
		maxLen:  255,
		applies: siOnly,
		ew:      RequirementRequired, n72: RequirementInheritedOrUpdate, fr: RequirementNotApplicable,
	},
	{
		id: FieldV17IncidentNature, name: "General information, about the nature of the incident",
		desc:    "High-level account of what happened, how the incident manifested, and the affected security properties or functions.",
		format:  FormatMultiline,
		maxLen:  4000,
		applies: siOnly,
		ew:      RequirementOptional, n72: RequirementRequired, fr: RequirementNotApplicable,
	},
	{
		id: FieldV17IncidentMeasures, name: "Applied and ongoing mitigation measures",
		desc:    "Actions that have been taken by the manufacturer or other responsible party and are still ongoing to correct the issue or reduce its risk or impact.",
		format:  FormatMultiline,
		maxLen:  4000,
		applies: siOnly,
		ew:      RequirementOptional, n72: RequirementOptional, fr: RequirementRequired,
	},
	{
		id: FieldV17IncidentSeverity, name: "Detailed description of the Severity of the incident",
		desc:    "Complete the detailed description of the severity of the incident.",
		format:  FormatMultiline,
		maxLen:  4000,
		applies: siOnly,
		ew:      RequirementOptional, n72: RequirementOptional, fr: RequirementRequired,
	},
	{
		id: FieldV17IncidentImpact, name: "Detailed description of the Impact of the incident",
		desc:    "Complete the detailed description of the impact of the incident.",
		format:  FormatMultiline,
		maxLen:  4000,
		applies: siOnly,
		ew:      RequirementOptional, n72: RequirementOptional, fr: RequirementRequired,
	},
	{
		id: FieldV17IncidentRootCause, name: "Type of Threat or root cause that is likely to have triggered incident",
		desc:    "Most likely threat category, initiating event, weakness, failure, or root cause that triggered the incident.",
		format:  FormatText,
		maxLen:  255,
		applies: siOnly,
		ew:      RequirementOptional, n72: RequirementOptional, fr: RequirementRequired,
	},
	{
		id: FieldV17IncidentAwareness, name: "Date and time when you become aware of the incident (timezone derived from settings)",
		desc:    "Date and time when the manufacturer or another relevant entity becomes aware of the incident.",
		format:  FormatDateTime,
		applies: siOnly,
		ew:      RequirementRequired, n72: RequirementNotApplicable, fr: RequirementNotApplicable,
	},
	{
		id: FieldV17IncidentOccurred, name: "Date and time when the incident occurred (timezone derived from settings)",
		desc:    "Known or estimated date and time when the incident began or took place.",
		format:  FormatDateTime,
		applies: siOnly,
		ew:      RequirementOptional, n72: RequirementOptional, fr: RequirementNotApplicable,
	},
	{
		id: FieldV17IncidentAssessment, name: "Initial assessment of the incident",
		desc:    "Preliminary analysis of the incident's severity, scope, likely impact, affected functions or data, and immediate implications.",
		format:  FormatMultiline,
		maxLen:  4000,
		applies: siOnly,
		ew:      RequirementOptional, n72: RequirementRequired, fr: RequirementNotApplicable,
	},
	{
		id: FieldV17ARNote, name: "AR Note",
		desc:    "Free-text note entered by the assigned representative to supplement the notification outside the structured report fields.",
		format:  FormatText,
		applies: bothClasses,
		ew:      RequirementOptional, n72: RequirementOptional, fr: RequirementOptional,
	},
	{
		id: FieldV17CSIRTNote, name: "CSIRT Note",
		desc:              "Free-text note entered by the designated CSIRT for review, coordination, or case-management purposes.",
		format:            FormatText,
		applies:           bothClasses,
		authorityAuthored: true,
		ew:                RequirementOptional, n72: RequirementOptional, fr: RequirementOptional,
	},
}

// BuildSRPGlossaryV17Schema returns the reporting schema transcribed from ENISA
// SRP Glossary v1.7.
//
// The v1.7 requiredness matrix is identical to v1.6 across all 43 published
// positions; the retained HTML shows editorial/format changes (for example,
// timezone wording on awareness fields and field 13 adding "Already exists").
// Those changes are transcribed here. Any ambiguity that cannot be resolved from
// the retained artifact is recorded explicitly in the field description and in
// tests, never guessed.
func BuildSRPGlossaryV17Schema(sourceKey string, publishedAt time.Time) (*ReportingSchema, error) {
	if sourceKey == "" {
		return nil, fmt.Errorf("regulatory: SRP glossary v1.7 schema requires the source key it was transcribed from")
	}
	s := &ReportingSchema{
		ID:          SchemaIDSRPGlossaryV17,
		Regime:      RegimeCRAArticle14,
		SourceKey:   sourceKey,
		PublishedAt: publishedAt,
		fields:      map[string]ReportingField{},
	}

	for _, row := range srp17Matrix {
		stages := make([]StageRequirement, 0, len(row.applies)*len(SchemaStages))
		for _, class := range row.applies {
			stages = append(stages,
				StageRequirement{Stage: StageEarlyWarning, EventClass: class, Requirement: row.ew},
				StageRequirement{Stage: StageNotification72h, EventClass: class, Requirement: row.n72},
				StageRequirement{Stage: StageFinalReport, EventClass: class, Requirement: row.fr},
			)
		}
		if err := s.AddField(ReportingField{
			ID:                 row.id,
			Name:               row.name,
			Description:        row.desc,
			Format:             row.format,
			EnumValues:         row.enum,
			MaxLength:          row.maxLen,
			ApplicableTo:       row.applies,
			AuthorityAuthored:  row.authorityAuthored,
			Stages:             stages,
			SourceKey:          sourceKey,
			IdentifierSourced:  true,
			IdentifierPosition: row.id,
		}); err != nil {
			return nil, fmt.Errorf("regulatory: SRP glossary v1.7 field %s: %w", row.id, err)
		}
	}
	return s, nil
}

// srpGlossaryV17Retained is the glossary page artifact this schema was
// transcribed from, embedded so the hash can be recomputed from bytes that ship
// with the binary.
//
//go:embed ENISA_SRP_GLOSSARY_v1.7_2026-11-27.html
var srpGlossaryV17Retained []byte

// SRPGlossaryV17Artifact returns the retained v1.7 glossary page as provenance
// evidence for the v1.7 transcription.
func SRPGlossaryV17Artifact() SourceArtifact {
	return NewSourceArtifact(
		DocSRPGlossary, srpGlossaryV17Version, srpGlossaryPageURL,
		srpGlossaryV17Retrieved, srpGlossaryV17Retained, "",
	)
}

// SRPGlossaryV17Source returns the v1.7 glossary as a registry source with its
// artifact attached, so SourceHash is computed from retained text instead of
// from the document label.
func SRPGlossaryV17Source() Source {
	s := Source{
		Authority:       AuthorityENISAOperationalGuidance,
		Document:        DocSRPGlossary,
		Version:         srpGlossaryV17Version,
		PublicationDate: srpGlossaryV17Published,
		EffectiveFrom:   srpGlossaryV17Published,
		Supersedes:      srpGlossaryV16Version,
	}
	s.AttachArtifact(SRPGlossaryV17Artifact())
	return s
}
