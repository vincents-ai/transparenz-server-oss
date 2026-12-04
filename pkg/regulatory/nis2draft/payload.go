package nis2draft

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	// PayloadVersionDraftAres202610961481V0 identifies the draft payload schema
	// extracted from Ares(2026)10961481 annex (initiative 19595). DRAFT /
	// NON-BINDING: not an adopted Official Journal template.
	PayloadVersionDraftAres202610961481V0 = "draft_ares_2026_10961481_v0"

	// DraftStatusExtracted marks payloads/exports as draft-extracted, non-binding.
	DraftStatusExtracted = "draft_extracted_non_binding"
)

// DraftTemplatePayload is an operator-supplied draft template payload.
// It is intentionally limited to extracted draft annex field codes (A/B/C).
type DraftTemplatePayload struct {
	Version string            `json:"version"`
	Stage   string            `json:"stage"`
	Fields  map[string]string `json:"fields"`
}

// DraftTemplatePayloadDocument is the stored/returned draft payload envelope.
// It carries explicit non-binding metadata so exports cannot be mistaken for an
// adopted/final template or an authority submission.
type DraftTemplatePayloadDocument struct {
	Version             string            `json:"version"`
	Stage               string            `json:"stage"`
	ReportID            string            `json:"report_id"`
	Fields              map[string]string `json:"fields"`
	Draft               bool              `json:"draft"`
	DraftStatus         string            `json:"draft_status"`
	NonBinding          bool              `json:"non_binding"`
	Binding             bool              `json:"binding"`
	SourceInitiative    string            `json:"source_initiative"`
	SourceDocument      string            `json:"source_document"`
	SourceInitiativeURL string            `json:"source_initiative_url"`
	GeneratedAt         time.Time         `json:"generated_at"`
	UnknownFieldPolicy  string            `json:"unknown_field_policy"`
}

// ValidateDraftTemplatePayload validates a draft payload against the extracted
// annex catalog. It fails closed on unknown versions, unknown stages, unknown
// field codes, fields not applicable to the stage, and missing stage-required
// fields that are confidently extractable from the draft annex.
//
// It does NOT guess ambiguous semantics. Conditional/where-available/if-applicable
// required fields are not auto-required.
func ValidateDraftTemplatePayload(p DraftTemplatePayload) (map[string]string, error) {
	if p.Version != PayloadVersionDraftAres202610961481V0 {
		return nil, fmt.Errorf("nis2draft: unknown draft template payload version %q", p.Version)
	}
	stage, err := normalizeDraftStage(p.Stage)
	if err != nil {
		return nil, err
	}
	if p.Fields == nil {
		return nil, fmt.Errorf("nis2draft: fields are required")
	}

	catalog := DraftAnnexCatalogV0()
	known := make(map[string]AnnexFieldSpec, len(catalog))
	for _, f := range catalog {
		known[f.Code] = f
	}
	allowed := map[string]AnnexFieldSpec{}
	for _, f := range CatalogFieldsForStage(stage) {
		allowed[f.Code] = f
	}
	if len(allowed) == 0 {
		return nil, fmt.Errorf("nis2draft: no draft annex template is defined for stage %q", stage)
	}

	normalized := make(map[string]string, len(p.Fields))
	for rawCode, rawValue := range p.Fields {
		code := strings.TrimSpace(rawCode)
		value := strings.TrimSpace(rawValue)
		if code == "" {
			return nil, fmt.Errorf("nis2draft: field code must not be empty")
		}
		spec, ok := known[code]
		if !ok {
			return nil, fmt.Errorf("nis2draft: unknown draft field code %q", code)
		}
		if _, ok := allowed[code]; !ok {
			return nil, fmt.Errorf("nis2draft: field %s (%s) is not applicable to stage %s", code, spec.Label, stage)
		}
		if value == "" {
			return nil, fmt.Errorf("nis2draft: field %s (%s) must not be empty", code, spec.Label)
		}
		normalized[code] = value
	}

	if err := validateA1NotificationType(stage, normalized); err != nil {
		return nil, err
	}

	missing := missingRequiredDraftFields(stage, allowed, normalized)
	if len(missing) > 0 {
		sort.Strings(missing)
		return nil, fmt.Errorf("nis2draft: missing required draft fields for stage %s: %s", stage, strings.Join(missing, ", "))
	}

	return normalized, nil
}

func normalizeDraftStage(stage string) (string, error) {
	s := strings.TrimSpace(stage)
	switch s {
	case StageEarlyWarning, StageNotification, StageFinalReport:
		return s, nil
	case StageIntermediate:
		return "", fmt.Errorf("nis2draft: stage %q has no draft annex template (draft annex defines early_warning/notification/final_report only); fail closed", stage)
	default:
		return "", fmt.Errorf("%w: %s", ErrUnknownStage, stage)
	}
}

func validateA1NotificationType(stage string, fields map[string]string) error {
	v, ok := fields["A.1"]
	if !ok {
		return nil // required check handles absence where mandatory
	}
	want, ok := expectedA1ForStage(stage)
	if !ok {
		return fmt.Errorf("nis2draft: no A.1 mapping for stage %s", stage)
	}
	if v != want {
		return fmt.Errorf("nis2draft: A.1 Notification type must be %q for stage %s (got %q)", want, stage, v)
	}
	return nil
}

func expectedA1ForStage(stage string) (string, bool) {
	switch stage {
	case StageEarlyWarning:
		return "early warning", true
	case StageNotification:
		return "incident report", true
	case StageFinalReport:
		return "final report", true
	default:
		return "", false
	}
}

func missingRequiredDraftFields(stage string, allowed map[string]AnnexFieldSpec, fields map[string]string) []string {
	var missing []string
	for code, spec := range allowed {
		if !isConfidentlyRequired(stage, spec) {
			continue
		}
		if _, ok := fields[code]; !ok {
			missing = append(missing, code)
		}
	}
	return missing
}

// isConfidentlyRequired returns true only when the draft annex marks the field
// mandatory for the stage and the extracted note does not indicate conditional /
// ambiguous applicability. This avoids guessing semantics.
func isConfidentlyRequired(stage string, spec AnnexFieldSpec) bool {
	var mandatory bool
	switch stage {
	case StageEarlyWarning:
		mandatory = spec.MandatoryEarlyWarning
	case StageNotification:
		mandatory = spec.MandatoryNotification
	case StageFinalReport:
		mandatory = spec.MandatoryFinalReport
	default:
		return false
	}
	if !mandatory {
		return false
	}
	note := strings.ToLower(spec.Notes)
	for _, marker := range []string{"conditional", "where available", "if applicable", "if visible"} {
		if strings.Contains(note, marker) {
			return false
		}
	}
	// A.19/A.24 are mandatory in catalog rows but conditional by semantics (country list when cross-border applies).
	// They have no "conditional" marker in Notes in our extracted catalog except "conditional ..." for A.24/A.19.
	// Keep this explicit guard for safety.
	switch spec.Code {
	case "A.19", "A.24":
		return false
	}
	return true
}

// BuildDraftTemplatePayloadDocument wraps a validated payload with explicit
// draft/non-binding metadata.
func BuildDraftTemplatePayloadDocument(reportID string, p DraftTemplatePayload, generatedAt time.Time) (*DraftTemplatePayloadDocument, error) {
	if strings.TrimSpace(reportID) == "" {
		return nil, fmt.Errorf("nis2draft: report id is required")
	}
	normalized, err := ValidateDraftTemplatePayload(p)
	if err != nil {
		return nil, err
	}
	stage, _ := normalizeDraftStage(p.Stage)
	return &DraftTemplatePayloadDocument{
		Version:             p.Version,
		Stage:               stage,
		ReportID:            reportID,
		Fields:              normalized,
		Draft:               true,
		DraftStatus:         DraftStatusExtracted,
		NonBinding:          true,
		Binding:             false,
		SourceInitiative:    "EU Have Your Say initiative 19595 (Ares(2026)10961481 draft annex)",
		SourceDocument:      "Ares(2026)10961481 PART-2026-1063609V3.pdf (draft annex, extracted 2026-12-04)",
		SourceInitiativeURL: "https://ec.europa.eu/info/law/better-regulation/have-your-say/initiatives/19595-Cybersecurity-common-incident-reporting-templates-under-the-NIS2-Directive_en",
		GeneratedAt:         generatedAt.UTC(),
		UnknownFieldPolicy:  "fail_closed_unknown_version_or_field",
	}, nil
}
