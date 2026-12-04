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
// The draft annex/template fields were not available for machine extraction in
// the environment that produced this scaffold (SPA-only access on 2026-12-04).
// Therefore this package exposes confirmed Art. 23 concepts and explicit
// UnknownAnnexFields placeholders. It MUST NOT be treated as a complete or
// adopted template.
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

// UnknownAnnexFieldsV0 lists template areas that must be verified against the
// draft/adopted annex. This list is intentionally explicit and non-exhaustive.
func UnknownAnnexFieldsV0(stage string) []string {
	common := []string{
		"DRAFT-UNVERIFIED: affected entity legal identity/contact/sector/NIS2 entity type fields",
		"DRAFT-UNVERIFIED: Member State/competent authority/CSIRT routing fields",
		"DRAFT-UNVERIFIED: cross-border impact structured fields",
		"DRAFT-UNVERIFIED: suspected unlawful/malicious act classification fields",
	}
	switch stage {
	case StageEarlyWarning:
		return append(common,
			"DRAFT-UNVERIFIED: early warning summary fields required by annex",
			"DRAFT-UNVERIFIED: initial service impact indicators required by annex",
		)
	case StageNotification:
		return append(common,
			"DRAFT-UNVERIFIED: severity/impact assessment structure (users/recipients/services/duration)",
			"DRAFT-UNVERIFIED: indicators of compromise format/list fields",
			"DRAFT-UNVERIFIED: update-to-early-warning linkage fields",
		)
	case StageIntermediate:
		return append(common,
			"DRAFT-UNVERIFIED: intermediate/progress report status fields",
			"DRAFT-UNVERIFIED: CSIRT request reference fields",
		)
	case StageFinalReport:
		return append(common,
			"DRAFT-UNVERIFIED: detailed incident description structure",
			"DRAFT-UNVERIFIED: threat type/root cause taxonomy fields",
			"DRAFT-UNVERIFIED: mitigation measures (ongoing/applied) fields",
			"DRAFT-UNVERIFIED: cross-border impact final assessment fields",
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
