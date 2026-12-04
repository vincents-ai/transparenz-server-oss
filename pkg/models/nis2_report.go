// SPDX-FileCopyrightText: 2026 Vincent Palmer
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of Transparenz, an open-source CRA compliance server.
// It is licensed under the GNU Affero General Public License v3.0; see LICENSE.

package models

import (
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// NIS2Report is the persisted form of a NIS2 Article 23 reporting cycle.
//
// It is a regulatory record: the clock anchor and its provenance, the retained
// submissions, and the decision log exist to answer "what did we report, when,
// on what basis, and who decided" later.
//
// Domain rules live in pkg/regulatory/nis2. The database repeats load-bearing
// invariants as CHECK constraints (migration 000055) so they hold even for a
// process that bypasses this layer.
type NIS2Report struct {
	ID    uuid.UUID `gorm:"type:uuid;primaryKey;default:gen_random_uuid()" json:"id"`
	OrgID uuid.UUID `gorm:"type:uuid;not null;index:idx_nis2_reports_org_state" json:"org_id"`

	// ProviderID is the essential/important entity the obligation is owed by.
	ProviderID string `gorm:"not null;default:'';index:idx_nis2_reports_org_provider" json:"provider_id,omitempty"`

	State string `gorm:"not null;default:'DETECTED';index:idx_nis2_reports_org_state" json:"state"`

	// PolicyVersion selects the reporting windows. Stored so historical
	// deadlines remain interpretable.
	PolicyVersion string `gorm:"not null;default:'art23-default'" json:"policy_version"`

	// Art. 23 clock anchor and provenance. Nullable on purpose: a detected
	// incident is not yet an awareness event. Never backfilled from detection
	// or ingestion time.
	AwarenessAt         *time.Time `gorm:"index" json:"awareness_at,omitempty"`
	AwarenessSource     string     `gorm:"type:text" json:"awareness_source,omitempty"`
	AwarenessEvidence   string     `gorm:"not null;default:''" json:"awareness_evidence,omitempty"`
	AwarenessReasoning  string     `gorm:"not null;default:''" json:"awareness_reasoning,omitempty"`
	AwarenessRecordedAt *time.Time `json:"awareness_recorded_at,omitempty"`
	AwarenessRecordedBy string     `gorm:"not null;default:''" json:"awareness_recorded_by,omitempty"`

	// DetectedAt is when the incident was recorded/detected by the system.
	// It is NOT the Art. 23 clock anchor.
	DetectedAt *time.Time `json:"detected_at,omitempty"`

	Title       string `gorm:"not null;default:''" json:"title"`
	Description string `gorm:"not null;default:''" json:"description,omitempty"`

	// NationalCSIRT is routing metadata, not a submission fact.
	NationalCSIRT string `gorm:"not null;default:''" json:"national_csirt,omitempty"`

	// IncidentCategory is operator-supplied. Draft annex taxonomy is not assumed.
	IncidentCategory string `gorm:"not null;default:''" json:"incident_category,omitempty"`

	// SignificantIncident is the operator's significance determination.
	// nil means not determined yet.
	SignificantIncident *bool `json:"significant_incident,omitempty"`

	// A non-reportable exit must say why.
	DispositionReason string     `gorm:"not null;default:''" json:"disposition_reason,omitempty"`
	DuplicateOf       *uuid.UUID `json:"duplicate_of,omitempty"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`

	Events      []NIS2ReportEvent `gorm:"foreignKey:ReportID" json:"events,omitempty"`
	Submissions []NIS2Submission  `gorm:"foreignKey:ReportID" json:"submissions,omitempty"`
}

func (NIS2Report) TableName() string { return "compliance.nis2_reports" }

// NIS2ReportEvent is one entry in the retained decision log.
//
// Append-only, enforced by a trigger in the database.
type NIS2ReportEvent struct {
	ID       uuid.UUID `gorm:"type:uuid;primaryKey;default:gen_random_uuid()" json:"id"`
	OrgID    uuid.UUID `gorm:"type:uuid;not null" json:"org_id"`
	ReportID uuid.UUID `gorm:"type:uuid;not null;index:idx_nis2_report_events_report" json:"report_id"`

	FromState  string         `gorm:"column:from_state;not null;default:''" json:"from_state,omitempty"`
	ToState    string         `gorm:"column:to_state;not null" json:"to_state"`
	Actor      string         `gorm:"not null" json:"actor"`
	Reason     string         `gorm:"not null;default:''" json:"reason,omitempty"`
	Evidence   pq.StringArray `gorm:"type:text[]" json:"evidence,omitempty"`
	OccurredAt time.Time      `gorm:"column:occurred_at;not null" json:"occurred_at"`
}

func (NIS2ReportEvent) TableName() string { return "compliance.nis2_report_events" }

// NIS2Submission records what was actually sent for one NIS2 stage.
//
// SubmittedAt is the submission fact. It anchors the final-report deadline and
// is proof a deadline was met, so a re-submission updates reference metadata
// and never the original instant.
//
// Authority acknowledgement and internal triage are distinct operational events
// with immutable timestamps once set.
type NIS2Submission struct {
	ID       uuid.UUID `gorm:"type:uuid;primaryKey;default:gen_random_uuid()" json:"id"`
	OrgID    uuid.UUID `gorm:"type:uuid;not null;index:idx_nis2_submissions_org" json:"org_id"`
	ReportID uuid.UUID `gorm:"type:uuid;not null;uniqueIndex:uq_nis2_submissions_report_stage" json:"report_id"`

	Stage         string    `gorm:"type:text;not null;uniqueIndex:uq_nis2_submissions_report_stage" json:"stage"`
	SubmittedAt   time.Time `gorm:"not null" json:"submitted_at"`
	CaseReference string    `gorm:"not null;default:''" json:"case_reference,omitempty"`
	PackageDigest string    `gorm:"not null;default:''" json:"package_digest,omitempty"`
	SubmittedBy   string    `gorm:"not null;default:''" json:"submitted_by,omitempty"`
	Via           string    `gorm:"not null;default:''" json:"via,omitempty"`

	// AcknowledgedAt is the authority/CSIRT receipt acknowledgement instant.
	// Distinct from SubmittedAt. Immutable once recorded.
	AcknowledgedAt *time.Time `json:"acknowledged_at,omitempty"`
	AcknowledgedBy string     `gorm:"not null;default:''" json:"acknowledged_by,omitempty"`

	// TriagedAt is the internal triage/hand-off instant. Distinct from
	// submission and authority receipt. Immutable once recorded.
	TriagedAt *time.Time `json:"triaged_at,omitempty"`
	TriagedBy string     `gorm:"not null;default:''" json:"triaged_by,omitempty"`

	CreatedAt time.Time `json:"created_at"`
}

func (NIS2Submission) TableName() string { return "compliance.nis2_submissions" }

// NIS2DraftTemplatePayload stores a draft (non-binding) NIS2 incident reporting
// template payload per report+stage.
//
// DRAFT / NON-BINDING: extracted from the Commission draft implementing act
// annex (Ares(2026)10961481, initiative 19595). Not an adopted Official Journal
// template and not an authority submission.
type NIS2DraftTemplatePayload struct {
	ID          uuid.UUID `gorm:"type:uuid;primaryKey;default:gen_random_uuid()" json:"id"`
	OrgID       uuid.UUID `gorm:"type:uuid;not null;index:idx_nis2_report_draft_payloads_org_report" json:"org_id"`
	ReportID    uuid.UUID `gorm:"type:uuid;not null;uniqueIndex:uq_nis2_report_draft_payloads_report_stage" json:"report_id"`
	Stage       string    `gorm:"type:text;not null;uniqueIndex:uq_nis2_report_draft_payloads_report_stage" json:"stage"`
	Version     string    `gorm:"type:text;not null" json:"version"`
	Payload     JSONMap   `gorm:"type:jsonb;serializer:json;not null;default:'{}'" json:"payload"`
	Draft       bool      `gorm:"not null;default:true" json:"draft"`
	DraftStatus string    `gorm:"type:text;not null;default:'draft_extracted_non_binding'" json:"draft_status"`
	CreatedBy   string    `gorm:"not null;default:''" json:"created_by,omitempty"`
	UpdatedBy   string    `gorm:"not null;default:''" json:"updated_by,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

func (NIS2DraftTemplatePayload) TableName() string {
	return "compliance.nis2_report_draft_payloads"
}
