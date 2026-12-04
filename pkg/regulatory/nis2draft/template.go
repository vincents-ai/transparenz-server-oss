package nis2draft

import (
	"errors"
	"fmt"
	"time"
)

// Package nis2draft provides a NON-BINDING scaffold for the Commission draft
// implementing act on common NIS2 incident reporting templates (Have Your Say
// initiative 19595, feedback 2026-11-24 to 2026-12-22, planned Q4 2026).
//
// The draft annex/template fields were extracted from the published draft annex
// PDF on 2026-12-04 (Ares(2026)10961481, documentId 090166e537694454,
// sha256 3a387c43ed3836eda25d9ce34408a3d33183e90c4ad56cae337b1ecbe74dfac2).
// Extraction is for engineering planning only; the act is NOT adopted and fields
// MUST be re-verified against the Official Journal annex before any "supported"
// claim.
//
// Do not couple this package to CRA SRP schema/corpus code.

const (
	// TemplateVersionDraftV0 identifies this unverified scaffold.
	TemplateVersionDraftV0 = "nis2-incident-template-draft-2026-initiative-19595-v0"

	// Stages aligned to NIS2 Art. 23. Confirm final stage names against adopted act.
	StageEarlyWarning = "early_warning" // Art. 23(1)
	StageNotification = "notification"  // Art. 23(4)
	StageIntermediate = "intermediate"  // Art. 23(5)/(7) progress/intermediate - DRAFT-UNVERIFIED
	StageFinalReport  = "final_report"  // Art. 23(6)

	SourceIncidentID        = "incident.id"
	SourceOrgID             = "incident.org_id"
	SourceTitle             = "incident.title"
	SourceDescription       = "incident.description"
	SourceCategory          = "incident.category"
	SourceSeverity          = "incident.severity"
	SourceEntityClass       = "incident.entity_class"
	SourcePolicyVersion     = "incident.policy_version"
	SourceDetectedAt        = "incident.detected_at"
	SourceAwarenessAt       = "incident.awareness_at"
	SourceAwarenessSource   = "incident.awareness_source"
	SourceAwarenessEvidence = "incident.awareness_evidence"
	SourceNotifiedAt        = "incident.notified_at"
	SourceCsirtReference    = "incident.csirt_reference"
)

var (
	ErrMissingIncidentID = errors.New("nis2draft: incident id is required")
	ErrMissingAwareness  = errors.New("nis2draft: awareness_at is required for Art.23 clock-anchored reports")
	ErrMissingNotifiedAt = errors.New("nis2draft: notified_at is required for Art.23(6) final report")
	ErrUnknownStage      = errors.New("nis2draft: unknown reporting stage")
)

// IncidentInput is the minimal incident data needed to build a draft report.
// It mirrors confirmed fields from transparenz-server/internal/nis2.Incident
// without importing the proprietary package.
type IncidentInput struct {
	ID                string
	OrgID             string
	Title             string
	Description       string
	Category          string
	Severity          string
	EntityClass       string
	PolicyVersion     string
	DetectedAt        *time.Time
	AwarenessAt       *time.Time
	AwarenessSource   string
	AwarenessEvidence string
	NotifiedAt        *time.Time
	CsirtReference    string
}

// Field is a template field projection. Confirmed=false means the field name/shape
// is not verified against the adopted implementing act annex.
type Field struct {
	ID        string `json:"id"`
	Label     string `json:"label"`
	Value     string `json:"value,omitempty"`
	Source    string `json:"source,omitempty"`
	Confirmed bool   `json:"confirmed"`
	Notes     string `json:"notes,omitempty"`
}

// AnnexFieldSpec captures a draft-extracted annex field (Annex I/II).
// It is metadata only: not a binding schema and not a complete validation model.
type AnnexFieldSpec struct {
	Code                  string   `json:"code"`
	Label                 string   `json:"label"`
	Stages                []string `json:"stages"` // early_warning, notification, final_report
	MandatoryEarlyWarning bool     `json:"mandatory_early_warning"`
	MandatoryNotification bool     `json:"mandatory_notification"`
	MandatoryFinalReport  bool     `json:"mandatory_final_report"`
	Type                  string   `json:"type"`
	Notes                 string   `json:"notes,omitempty"`
}

// ReportDraft is a non-binding template export scaffold.
type ReportDraft struct {
	Version             string    `json:"version"`
	Stage               string    `json:"stage"`
	IncidentID          string    `json:"incident_id"`
	GeneratedAt         time.Time `json:"generated_at"`
	Fields              []Field   `json:"fields"`
	UnknownAnnexFields  []string  `json:"unknown_annex_fields"`
	Draft               bool      `json:"draft"`
	SourceInitiativeURL string    `json:"source_initiative_url"`
}

// DraftAnnexCatalogV0 returns the draft annex field catalog extracted from
// Ares(2026)10961481 annex PDF (documentId 090166e537694454, sha256
// 3a387c43ed3836eda25d9ce34408a3d33183e90c4ad56cae337b1ecbe74dfac2).
// DRAFT/NON-BINDING: re-verify against the adopted Official Journal annex.
func DraftAnnexCatalogV0() []AnnexFieldSpec {
	return []AnnexFieldSpec{
		{Code: "A.1", Label: "Notification type", Stages: []string{StageEarlyWarning, StageNotification, StageFinalReport}, MandatoryEarlyWarning: true, MandatoryNotification: true, MandatoryFinalReport: true, Type: "choice", Notes: "early warning / incident report / final report"},
		{Code: "A.2", Label: "Incident reference code provided by the competent authority", Stages: []string{StageEarlyWarning, StageNotification, StageFinalReport}, MandatoryEarlyWarning: false, MandatoryNotification: true, MandatoryFinalReport: true, Type: "alphanumeric", Notes: "notification: Yes, where available"},
		{Code: "A.3", Label: "Reporting date and time", Stages: []string{StageEarlyWarning, StageNotification, StageFinalReport}, MandatoryEarlyWarning: true, MandatoryNotification: true, MandatoryFinalReport: true, Type: "datetime", Notes: "YYYY-MM-DDThh:mmZ; auto-filled"},
		{Code: "A.4", Label: "Incident reference code assigned by the affected entity", Stages: []string{StageEarlyWarning, StageNotification, StageFinalReport}, Type: "alphanumeric"},
		{Code: "A.5", Label: "Name of the entity affected", Stages: []string{StageEarlyWarning, StageNotification, StageFinalReport}, MandatoryEarlyWarning: true, Type: "alphanumeric"},
		{Code: "A.6", Label: "Entity type", Stages: []string{StageEarlyWarning, StageNotification, StageFinalReport}, MandatoryEarlyWarning: true, Type: "choice", Notes: "essential / important"},
		{Code: "A.7", Label: "Primary contact person’s name and surname", Stages: []string{StageEarlyWarning, StageNotification, StageFinalReport}, MandatoryEarlyWarning: true, Type: "alphanumeric"},
		{Code: "A.8", Label: "Primary contact person’s email", Stages: []string{StageEarlyWarning, StageNotification, StageFinalReport}, MandatoryEarlyWarning: true, Type: "alphanumeric"},
		{Code: "A.9", Label: "Primary contact person’s telephone", Stages: []string{StageEarlyWarning, StageNotification, StageFinalReport}, MandatoryEarlyWarning: true, Type: "alphanumeric", Notes: "international prefix"},
		{Code: "A.10", Label: "Second contact person’s name and surname", Stages: []string{StageEarlyWarning, StageNotification, StageFinalReport}, Type: "alphanumeric"},
		{Code: "A.11", Label: "Second contact person’s email", Stages: []string{StageEarlyWarning, StageNotification, StageFinalReport}, Type: "alphanumeric"},
		{Code: "A.12", Label: "Second contact person’s telephone", Stages: []string{StageEarlyWarning, StageNotification, StageFinalReport}, Type: "alphanumeric"},
		{Code: "A.13", Label: "Date and time at which the incident was detected", Stages: []string{StageEarlyWarning, StageNotification, StageFinalReport}, MandatoryEarlyWarning: true, Type: "datetime", Notes: "Annex II description: became aware of the significant incident (awareness semantics)"},
		{Code: "A.14", Label: "Date and time at which the incident occurred", Stages: []string{StageEarlyWarning, StageNotification, StageFinalReport}, MandatoryFinalReport: true, Type: "datetime"},
		{Code: "A.15", Label: "Description of the incident", Stages: []string{StageEarlyWarning, StageNotification, StageFinalReport}, MandatoryEarlyWarning: true, MandatoryFinalReport: true, Type: "alphanumeric"},
		{Code: "A.16", Label: "Criteria that make the incident significant", Stages: []string{StageEarlyWarning, StageNotification, StageFinalReport}, MandatoryFinalReport: true, Type: "choice-multiple", Notes: "includes None/Other; significance criteria list in Annex II"},
		{Code: "A.17", Label: "Sectors impacted", Stages: []string{StageEarlyWarning, StageNotification, StageFinalReport}, MandatoryEarlyWarning: true, Type: "choice-multiple"},
		{Code: "A.18", Label: "Cross-border impact", Stages: []string{StageEarlyWarning, StageNotification, StageFinalReport}, MandatoryEarlyWarning: true, Type: "choice", Notes: "Yes >=2 MS / Yes 1 MS / No / Uncertain"},
		{Code: "A.19", Label: "Cross-border impact - countries", Stages: []string{StageEarlyWarning, StageNotification, StageFinalReport}, MandatoryEarlyWarning: true, MandatoryNotification: true, MandatoryFinalReport: true, Type: "choice-multiple", Notes: "conditional if A.18 is Yes"},
		{Code: "A.20", Label: "Incident caused by unlawful or malicious acts", Stages: []string{StageEarlyWarning, StageNotification, StageFinalReport}, MandatoryEarlyWarning: true, Type: "choice", Notes: "Yes / No / Uncertain"},
		{Code: "A.21", Label: "Support from national CSIRT required", Stages: []string{StageEarlyWarning, StageNotification, StageFinalReport}, Type: "choice", Notes: "Yes / No"},
		{Code: "A.22", Label: "Description of support required", Stages: []string{StageEarlyWarning, StageNotification, StageFinalReport}, Type: "alphanumeric", Notes: "conditional on A.21=Yes"},
		{Code: "A.23", Label: "Other national CSIRT or third country agency involvement", Stages: []string{StageEarlyWarning, StageNotification, StageFinalReport}, Type: "choice"},
		{Code: "A.24", Label: "Other national CSIRT or third country agency involvement - countries", Stages: []string{StageEarlyWarning, StageNotification, StageFinalReport}, MandatoryEarlyWarning: true, MandatoryNotification: true, MandatoryFinalReport: true, Type: "choice-multiple", Notes: "conditional on A.23"},
		{Code: "A.25", Label: "Significant incident reclassification", Stages: []string{StageEarlyWarning, StageNotification, StageFinalReport}, MandatoryNotification: true, Type: "choice", Notes: "notification: Yes if applicable"},
		{Code: "A.26", Label: "European Business Wallet details of the affected entity", Stages: []string{StageEarlyWarning, StageNotification, StageFinalReport}, Type: "choice", Notes: "Yes / Not applicable"},
		{Code: "B.1", Label: "Observed and expected severity and impact of the incident", Stages: []string{StageNotification, StageFinalReport}, MandatoryNotification: true, MandatoryFinalReport: true, Type: "alphanumeric"},
		{Code: "B.2", Label: "Indicators of Compromise for this incident are available", Stages: []string{StageNotification, StageFinalReport}, MandatoryNotification: true, Type: "choice", Notes: "Yes / No / Not applicable for this incident"},
		{Code: "C.1", Label: "Indication of the primary root cause category", Stages: []string{StageFinalReport}, MandatoryFinalReport: true, Type: "choice"},
		{Code: "C.2", Label: "Indication of the primary root cause sub-category", Stages: []string{StageFinalReport}, MandatoryFinalReport: true, Type: "choice", Notes: "taxonomy linked to C.1"},
		{Code: "C.3", Label: "Date and time at which the incident was resolved", Stages: []string{StageFinalReport}, MandatoryFinalReport: true, Type: "datetime", Notes: "Annex II shows YYYY-MM-DD Thh:mm:ss"},
		{Code: "C.4", Label: "Description of any mitigation measures taken or planned to be taken to recover from the incident and prevent its re-occurrence", Stages: []string{StageFinalReport}, MandatoryFinalReport: true, Type: "alphanumeric"},
		{Code: "C.5", Label: "Exploited vulnerability, where applicable", Stages: []string{StageFinalReport}, Type: "alphanumeric", Notes: "EUVD/CVE ID or description; N/A if not cyber-related"},
	}
}

// CatalogFieldsForStage returns draft annex fields applicable to a stage.
func CatalogFieldsForStage(stage string) []AnnexFieldSpec {
	all := DraftAnnexCatalogV0()
	out := make([]AnnexFieldSpec, 0, len(all))
	for _, f := range all {
		for _, s := range f.Stages {
			if s == stage {
				out = append(out, f)
				break
			}
		}
	}
	return out
}

// UnknownAnnexFieldsV0 lists template areas not yet modeled/mapped in this
// codebase. The draft annex field names are now extracted (see
// DraftAnnexCatalogV0); this list tracks remaining modeling/mapping gaps.
func UnknownAnnexFieldsV0(stage string) []string {
	common := []string{
		"DRAFT-EXTRACTED: A.1-A.12,A.16-A.26 entity/contact/classification/routing fields not yet modeled in IncidentInput (verify adopted annex)",
		"DRAFT-EXTRACTED: cross-border/impact fields (A.18,A.19,B.1) require structured model, not free-text only",
		"DRAFT-EXTRACTED: unlawful/malicious classification (A.20) not yet modeled",
	}
	switch stage {
	case StageEarlyWarning:
		return append(common,
			"DRAFT-EXTRACTED: early warning mandatory set (A.1,A.3,A.5-A.9,A.13,A.15,A.17,A.18,A.20 + conditional A.19/A.24) not fully mapped",
			"DRAFT-EXTRACTED: A.13 uses awareness semantics in Annex II description; keep AwarenessAt as clock anchor and map explicitly",
		)
	case StageNotification:
		return append(common,
			"DRAFT-EXTRACTED: notification mandatory/conditional set (A.1,A.2 where available,A.3,A.19,A.24,A.25 if applicable,B.1,B.2) not fully mapped",
			"DRAFT-EXTRACTED: IoC availability (B.2) and impact assessment (B.1) require structured capture",
			"DRAFT-EXTRACTED: no separate intermediate/progress template found in draft annex; Art.23(5)/(7) handling remains a gap",
		)
	case StageIntermediate:
		return append(common,
			"DRAFT-EXTRACTED: no intermediate/progress report template present in draft annex (only early warning/notification/final report); confirm on adoption",
			"DRAFT-EXTRACTED: CSIRT-requested progress update content not modeled",
		)
	case StageFinalReport:
		return append(common,
			"DRAFT-EXTRACTED: final report mandatory set (A.1-A.3,A.14-A.16,A.19,A.24,B.1,C.1-C.4) not fully mapped",
			"DRAFT-EXTRACTED: root cause taxonomy (C.1/C.2), resolution time (C.3), mitigation (C.4), exploited vulnerability (C.5) not modeled",
			"DRAFT-EXTRACTED: B.2 mandatory flag differs by stage in Annex II (notification=yes, final=no) - verify on adoption",
		)
	default:
		return common
	}
}

// BuildDraft builds a non-binding draft report for the given stage.
// It only populates confirmed internal fields and always reports unknown annex fields.
func BuildDraft(stage string, in IncidentInput, generatedAt time.Time) (*ReportDraft, error) {
	if in.ID == "" {
		return nil, ErrMissingIncidentID
	}
	switch stage {
	case StageEarlyWarning, StageNotification, StageIntermediate, StageFinalReport:
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnknownStage, stage)
	}
	if in.AwarenessAt == nil || in.AwarenessAt.IsZero() {
		return nil, ErrMissingAwareness
	}
	if stage == StageFinalReport && (in.NotifiedAt == nil || in.NotifiedAt.IsZero()) {
		return nil, ErrMissingNotifiedAt
	}

	fields := []Field{
		{ID: "incident_id", Label: "Incident identifier (internal)", Value: in.ID, Source: SourceIncidentID, Confirmed: true, Notes: "Internal UUID; annex may require authority case reference."},
		{ID: "org_id", Label: "Organisation identifier (internal)", Value: in.OrgID, Source: SourceOrgID, Confirmed: true, Notes: "Tenant scope; annex will require legal entity details."},
		{ID: "title", Label: "Incident title/summary", Value: in.Title, Source: SourceTitle, Confirmed: true, Notes: "Map to annex summary field after verification."},
		{ID: "description", Label: "Incident description", Value: in.Description, Source: SourceDescription, Confirmed: true, Notes: "Free text; annex may require structured description."},
		{ID: "category", Label: "Incident category (internal taxonomy)", Value: in.Category, Source: SourceCategory, Confirmed: true, Notes: "Internal taxonomy; map to annex taxonomy when known."},
		{ID: "severity", Label: "Severity (internal)", Value: in.Severity, Source: SourceSeverity, Confirmed: true, Notes: "Not a legal NIS2 significance determination."},
		{ID: "entity_class", Label: "Entity class (internal)", Value: in.EntityClass, Source: SourceEntityClass, Confirmed: true, Notes: "Used for Art.23(3) policy selection where applicable."},
		{ID: "policy_version", Label: "Policy version", Value: in.PolicyVersion, Source: SourcePolicyVersion, Confirmed: true, Notes: "Auditability of applied reporting windows."},
		{ID: "awareness_at", Label: "Awareness timestamp (Art.23 clock anchor)", Value: in.AwarenessAt.UTC().Format(time.RFC3339), Source: SourceAwarenessAt, Confirmed: true, Notes: "Do not substitute detected_at."},
		{ID: "awareness_source", Label: "Awareness source", Value: in.AwarenessSource, Source: SourceAwarenessSource, Confirmed: true},
		{ID: "awareness_evidence", Label: "Awareness evidence reference", Value: in.AwarenessEvidence, Source: SourceAwarenessEvidence, Confirmed: true},
		{ID: "csirt_reference", Label: "CSIRT/authority case reference", Value: in.CsirtReference, Source: SourceCsirtReference, Confirmed: true, Notes: "May be per-stage in adopted template."},
	}
	if in.DetectedAt != nil && !in.DetectedAt.IsZero() {
		fields = append(fields, Field{ID: "detected_at", Label: "Detected/recorded timestamp (internal)", Value: in.DetectedAt.UTC().Format(time.RFC3339), Source: SourceDetectedAt, Confirmed: true, Notes: "Internal record time; not Art.23 clock anchor."})
	}
	if in.NotifiedAt != nil && !in.NotifiedAt.IsZero() {
		fields = append(fields, Field{ID: "notified_at", Label: "Notification submission timestamp", Value: in.NotifiedAt.UTC().Format(time.RFC3339), Source: SourceNotifiedAt, Confirmed: true, Notes: "Anchors Art.23(6) final report."})
	}

	return &ReportDraft{
		Version:             TemplateVersionDraftV0,
		Stage:               stage,
		IncidentID:          in.ID,
		GeneratedAt:         generatedAt.UTC(),
		Fields:              fields,
		UnknownAnnexFields:  UnknownAnnexFieldsV0(stage),
		Draft:               true,
		SourceInitiativeURL: "https://ec.europa.eu/info/law/better-regulation/have-your-say/initiatives/19595-Cybersecurity-common-incident-reporting-templates-under-the-NIS2-Directive_en",
	}, nil
}
