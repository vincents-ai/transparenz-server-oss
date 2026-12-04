// SPDX-FileCopyrightText: 2026 Vincent Palmer
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of Transparenz, an open-source CRA compliance server.
// It is licensed under the GNU Affero General Public License v3.0; see LICENSE.

package services

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/vincents-ai/transparenz-server-oss/pkg/models"
	"github.com/vincents-ai/transparenz-server-oss/pkg/regulatory/nis2"
	"github.com/vincents-ai/transparenz-server-oss/pkg/regulatory/nis2draft"
	"github.com/vincents-ai/transparenz-server-oss/pkg/repository"
)

var (
	// ErrNIS2ReportNotFound is returned when a NIS2 report cannot be found.
	ErrNIS2ReportNotFound = errors.New("nis2 report not found")
)

// NIS2Service wraps the NIS2 domain and repository for Art. 23 report lifecycle
// operations. It intentionally covers lifecycle state/submission facts only and
// does not model final reporting-template/annex fields.
type NIS2Service struct {
	repo *repository.NIS2Repository
}

// NewNIS2Service creates a NIS2 lifecycle service.
func NewNIS2Service(repo *repository.NIS2Repository) *NIS2Service {
	return &NIS2Service{repo: repo}
}

// CreateNIS2ReportInput contains the fields accepted when opening a NIS2 report.
// Only lifecycle/identification fields already present in the domain/model are
// included; no final annex/template fields are accepted.
type CreateNIS2ReportInput struct {
	ProviderID       string
	PolicyVersion    string
	DetectedAt       *time.Time
	Title            string
	Description      string
	NationalCSIRT    string
	IncidentCategory string
	// Awareness is optional at creation. When provided it must be a complete,
	// valid Art. 23 clock anchor (awareness_at + source + evidence).
	Awareness *NIS2AwarenessInput
}

// NIS2AwarenessInput is the operator-supplied Art. 23 clock anchor.
type NIS2AwarenessInput struct {
	AwarenessAt time.Time
	Source      string
	Evidence    string
	Reasoning   string
	RecordedBy  string
}

// NIS2SubmissionInput records an actual stage submission fact.
type NIS2SubmissionInput struct {
	Stage         string
	SubmittedAt   time.Time
	CaseReference string
	PackageDigest string
	SubmittedBy   string
	Via           string
}

// CreateReport opens a new NIS2 report in DETECTED state.
func (s *NIS2Service) CreateReport(ctx context.Context, orgID uuid.UUID, actor string, in CreateNIS2ReportInput) (*models.NIS2Report, error) {
	if orgID == uuid.Nil {
		return nil, fmt.Errorf("org_id is required")
	}
	if actor == "" {
		actor = "system"
	}
	now := time.Now().UTC()
	pv := nis2.PolicyVersion(in.PolicyVersion)
	if pv == "" {
		pv = nis2.PolicyDefault
	}
	if _, err := nis2.PolicyProfileFor(pv); err != nil {
		return nil, err
	}

	report := nis2.Report{
		ID:               uuid.New(),
		OrgID:            orgID,
		ProviderID:       in.ProviderID,
		State:            nis2.StateDetected,
		PolicyVersion:    pv,
		DetectedAt:       in.DetectedAt,
		Title:            in.Title,
		Description:      in.Description,
		NationalCSIRT:    in.NationalCSIRT,
		IncidentCategory: in.IncidentCategory,
		CreatedAt:        now,
		UpdatedAt:        now,
		Decisions: []nis2.Decision{{
			At:     now,
			From:   "",
			To:     nis2.StateDetected,
			Actor:  actor,
			Reason: "report opened",
		}},
	}

	if in.Awareness != nil {
		a := nis2.Awareness{
			AwarenessAt: in.Awareness.AwarenessAt,
			Source:      nis2.AwarenessSource(in.Awareness.Source),
			Evidence:    in.Awareness.Evidence,
			Reasoning:   in.Awareness.Reasoning,
			RecordedBy:  in.Awareness.RecordedBy,
			RecordedAt:  now,
		}
		if a.RecordedBy == "" {
			a.RecordedBy = actor
		}
		if err := a.Validate(); err != nil {
			return nil, err
		}
		report.Awareness = a
	}

	if err := s.repo.Create(ctx, report); err != nil {
		return nil, err
	}
	return s.repo.GetByID(ctx, orgID, report.ID)
}

// GetReport returns a NIS2 report by ID.
func (s *NIS2Service) GetReport(ctx context.Context, orgID, reportID uuid.UUID) (*models.NIS2Report, error) {
	row, err := s.repo.GetByID(ctx, orgID, reportID)
	if err != nil {
		if errors.Is(err, repository.ErrNIS2ReportNotFound) {
			return nil, ErrNIS2ReportNotFound
		}
		return nil, err
	}
	return row, nil
}

// ListReports lists NIS2 reports for an organisation.
func (s *NIS2Service) ListReports(ctx context.Context, orgID uuid.UUID, limit, offset int) ([]models.NIS2Report, error) {
	return s.repo.List(ctx, orgID, limit, offset)
}

// TransitionReport applies a validated lifecycle state transition.
func (s *NIS2Service) TransitionReport(ctx context.Context, orgID, reportID uuid.UUID, toState, actor, reason string, now time.Time) (*models.NIS2Report, error) {
	if actor == "" {
		return nil, fmt.Errorf("actor is required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	report, err := s.loadDomain(ctx, orgID, reportID)
	if err != nil {
		return nil, err
	}
	if _, err := s.repo.Transition(ctx, report, nis2.State(toState), actor, reason, now); err != nil {
		return nil, err
	}
	return s.repo.GetByID(ctx, orgID, reportID)
}

// SetAwareness records the Art. 23 awareness clock anchor and its provenance.
func (s *NIS2Service) SetAwareness(ctx context.Context, orgID, reportID uuid.UUID, actor string, in NIS2AwarenessInput, now time.Time) (*models.NIS2Report, error) {
	if actor == "" {
		actor = "system"
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	report, err := s.loadDomain(ctx, orgID, reportID)
	if err != nil {
		return nil, err
	}
	report.Awareness = nis2.Awareness{
		AwarenessAt: in.AwarenessAt,
		Source:      nis2.AwarenessSource(in.Source),
		Evidence:    in.Evidence,
		Reasoning:   in.Reasoning,
		RecordedBy:  in.RecordedBy,
	}
	if report.Awareness.RecordedBy == "" {
		report.Awareness.RecordedBy = actor
	}
	if _, err := s.repo.SetAwareness(ctx, report, actor, now); err != nil {
		return nil, err
	}
	return s.repo.GetByID(ctx, orgID, reportID)
}

// RecordSubmission records an actual stage submission and advances workflow.
func (s *NIS2Service) RecordSubmission(ctx context.Context, orgID, reportID uuid.UUID, actor string, in NIS2SubmissionInput, now time.Time) (*models.NIS2Report, error) {
	if actor == "" {
		actor = "system"
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	report, err := s.loadDomain(ctx, orgID, reportID)
	if err != nil {
		return nil, err
	}
	sub := nis2.Submission{
		Stage:         nis2.Stage(in.Stage),
		SubmittedAt:   in.SubmittedAt,
		CaseReference: in.CaseReference,
		PackageDigest: in.PackageDigest,
		SubmittedBy:   in.SubmittedBy,
		Via:           in.Via,
	}
	if sub.SubmittedBy == "" {
		sub.SubmittedBy = actor
	}
	if _, err := s.repo.RecordSubmission(ctx, report, sub, actor, now); err != nil {
		return nil, err
	}
	return s.repo.GetByID(ctx, orgID, reportID)
}

// RecordSubmissionAcknowledgement records authority/CSIRT receipt acknowledgement.
// The acknowledgement timestamp is immutable once recorded.
func (s *NIS2Service) RecordSubmissionAcknowledgement(ctx context.Context, orgID, reportID uuid.UUID, stage string, at time.Time, actor string) (*models.NIS2Report, error) {
	if actor == "" {
		return nil, fmt.Errorf("actor is required")
	}
	if err := s.repo.RecordSubmissionAcknowledgement(ctx, orgID, reportID, nis2.Stage(stage), at, actor); err != nil {
		return nil, err
	}
	return s.repo.GetByID(ctx, orgID, reportID)
}

// RecordSubmissionTriage records internal triage/hand-off for a submission.
// The triage timestamp is immutable once recorded.
func (s *NIS2Service) RecordSubmissionTriage(ctx context.Context, orgID, reportID uuid.UUID, stage string, at time.Time, actor string) (*models.NIS2Report, error) {
	if actor == "" {
		return nil, fmt.Errorf("actor is required")
	}
	if err := s.repo.RecordSubmissionTriage(ctx, orgID, reportID, nis2.Stage(stage), at, actor); err != nil {
		return nil, err
	}
	return s.repo.GetByID(ctx, orgID, reportID)
}

func (s *NIS2Service) loadDomain(ctx context.Context, orgID, reportID uuid.UUID) (nis2.Report, error) {
	row, err := s.repo.GetByID(ctx, orgID, reportID)
	if err != nil {
		if errors.Is(err, repository.ErrNIS2ReportNotFound) {
			return nis2.Report{}, ErrNIS2ReportNotFound
		}
		return nis2.Report{}, err
	}
	report, err := s.repo.ToDomain(row)
	if err != nil {
		return nis2.Report{}, err
	}
	return report, nil
}

// NIS2DraftPayloadInput is the operator-supplied draft template payload.
// DRAFT / NON-BINDING: extracted from Ares(2026)10961481 annex.
type NIS2DraftPayloadInput struct {
	Version string            `json:"version"`
	Stage   string            `json:"stage"`
	Fields  map[string]string `json:"fields"`
	Actor   string            `json:"actor,omitempty"`
}

// UpsertDraftPayload validates and stores a draft (non-binding) template payload
// for a report+stage. It fails closed on unknown version/stage/fields and on
// missing confidently-required fields.
func (s *NIS2Service) UpsertDraftPayload(ctx context.Context, orgID, reportID uuid.UUID, in NIS2DraftPayloadInput, now time.Time) (*models.NIS2DraftTemplatePayload, *nis2draft.DraftTemplatePayloadDocument, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	actor := strings.TrimSpace(in.Actor)
	if actor == "" {
		actor = "api"
	}
	// Ensure report exists / org scoped.
	if _, err := s.repo.GetByID(ctx, orgID, reportID); err != nil {
		if errors.Is(err, repository.ErrNIS2ReportNotFound) {
			return nil, nil, ErrNIS2ReportNotFound
		}
		return nil, nil, err
	}
	doc, err := nis2draft.BuildDraftTemplatePayloadDocument(reportID.String(), nis2draft.DraftTemplatePayload{
		Version: in.Version,
		Stage:   in.Stage,
		Fields:  in.Fields,
	}, now)
	if err != nil {
		return nil, nil, err
	}
	payload := map[string]any{
		"version":               doc.Version,
		"stage":                 doc.Stage,
		"fields":                doc.Fields,
		"draft":                 doc.Draft,
		"draft_status":          doc.DraftStatus,
		"non_binding":           doc.NonBinding,
		"binding":               doc.Binding,
		"source_initiative":     doc.SourceInitiative,
		"source_document":       doc.SourceDocument,
		"source_initiative_url": doc.SourceInitiativeURL,
		"unknown_field_policy":  doc.UnknownFieldPolicy,
	}
	row, err := s.repo.UpsertDraftPayload(ctx, orgID, reportID, doc.Stage, doc.Version, payload, actor, now)
	if err != nil {
		return nil, nil, err
	}
	return row, doc, nil
}

// GetDraftPayload returns a stored draft (non-binding) template payload.
func (s *NIS2Service) GetDraftPayload(ctx context.Context, orgID, reportID uuid.UUID, stage string) (*models.NIS2DraftTemplatePayload, error) {
	stage = strings.TrimSpace(stage)
	switch stage {
	case nis2draft.StageEarlyWarning, nis2draft.StageNotification, nis2draft.StageFinalReport:
		// ok
	case nis2draft.StageIntermediate:
		return nil, fmt.Errorf("nis2draft: stage %q has no draft annex template (draft annex defines early_warning/notification/final_report only); fail closed", stage)
	default:
		return nil, fmt.Errorf("nis2draft: unknown reporting stage: %s", stage)
	}
	// Ensure report exists / org scoped.
	if _, err := s.repo.GetByID(ctx, orgID, reportID); err != nil {
		if errors.Is(err, repository.ErrNIS2ReportNotFound) {
			return nil, ErrNIS2ReportNotFound
		}
		return nil, err
	}
	row, err := s.repo.GetDraftPayload(ctx, orgID, reportID, stage)
	if err != nil {
		return nil, err
	}
	return row, nil
}

// ExportDraftPayload renders a stored draft payload as a non-binding document.
// It never submits anything and never claims the template is adopted/final.
func (s *NIS2Service) ExportDraftPayload(ctx context.Context, orgID, reportID uuid.UUID, stage string, now time.Time) (*nis2draft.DraftTemplatePayloadDocument, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	row, err := s.GetDraftPayload(ctx, orgID, reportID, stage)
	if err != nil {
		return nil, err
	}
	// Revalidate stored payload before export (fail closed if corrupted/legacy).
	fields := map[string]string{}
	if raw, ok := row.Payload["fields"].(map[string]any); ok {
		for k, v := range raw {
			if sv, ok := v.(string); ok {
				fields[k] = sv
			} else {
				return nil, fmt.Errorf("nis2draft: stored field %s has non-string value", k)
			}
		}
	} else if raw2, ok := row.Payload["fields"].(map[string]string); ok {
		fields = raw2
	} else {
		// allow payload that is itself the fields map? no - be strict
		return nil, fmt.Errorf("nis2draft: stored draft payload is missing fields map")
	}
	doc, err := nis2draft.BuildDraftTemplatePayloadDocument(reportID.String(), nis2draft.DraftTemplatePayload{
		Version: row.Version,
		Stage:   row.Stage,
		Fields:  fields,
	}, now)
	if err != nil {
		return nil, err
	}
	return doc, nil
}
