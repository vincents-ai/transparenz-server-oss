// SPDX-FileCopyrightText: 2026 Vincent Palmer
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of Transparenz, an open-source CRA compliance server.
// It is licensed under the GNU Affero General Public License v3.0; see LICENSE.

package repository

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/vincents-ai/transparenz-server-oss/pkg/models"
	"github.com/vincents-ai/transparenz-server-oss/pkg/regulatory/nis2"
)

// ErrNIS2ReportNotFound is returned when a NIS2 report does not exist.
var ErrNIS2ReportNotFound = errors.New("nis2 report not found")

// NIS2Repository persists NIS2 Article 23 reporting cycles.
//
// Writes that change regulatory state go through pkg/regulatory/nis2 domain
// types so the state machine, awareness anchor rules, and submission
// immutability are enforced before storage.
type NIS2Repository struct {
	db *gorm.DB
}

// NewNIS2Repository constructs a NIS2Repository.
func NewNIS2Repository(db *gorm.DB) *NIS2Repository { return &NIS2Repository{db: db} }

// Create inserts a new report in its DETECTED state together with its initial
// decision log entries.
func (r *NIS2Repository) Create(ctx context.Context, report nis2.Report) error {
	if report.ID == uuid.Nil {
		return fmt.Errorf("nis2: report has no id")
	}
	if report.OrgID == uuid.Nil {
		return fmt.Errorf("nis2: report has no org_id")
	}
	if report.State != nis2.StateDetected {
		return fmt.Errorf("nis2: a new report must start at DETECTED, got %s", report.State)
	}

	row, err := nis2ReportToRow(report)
	if err != nil {
		return err
	}
	return r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(row).Error; err != nil {
			return err
		}
		return r.appendEvents(tx, report.OrgID, report.ID, report.Decisions)
	})
}

// GetByID returns a report with its events and submissions.
func (r *NIS2Repository) GetByID(ctx context.Context, orgID, reportID uuid.UUID) (*models.NIS2Report, error) {
	var row models.NIS2Report
	err := r.db.WithContext(ctx).
		Preload("Events", func(db *gorm.DB) *gorm.DB { return db.Order("occurred_at ASC") }).
		Preload("Submissions").
		Where("id = ? AND org_id = ?", reportID, orgID).
		First(&row).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrNIS2ReportNotFound
		}
		return nil, err
	}
	return &row, nil
}

// List returns reports for an organisation ordered by most recently updated.
func (r *NIS2Repository) List(ctx context.Context, orgID uuid.UUID, limit, offset int) ([]models.NIS2Report, error) {
	if limit <= 0 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	var rows []models.NIS2Report
	err := r.db.WithContext(ctx).
		Preload("Submissions").
		Where("org_id = ?", orgID).
		Order("updated_at DESC").
		Limit(limit).Offset(offset).
		Find(&rows).Error
	return rows, err
}

// ListByState returns reports for an organisation in the given state.
func (r *NIS2Repository) ListByState(ctx context.Context, orgID uuid.UUID, state nis2.State, limit int) ([]models.NIS2Report, error) {
	if limit <= 0 {
		limit = 100
	}
	var rows []models.NIS2Report
	err := r.db.WithContext(ctx).
		Preload("Submissions").
		Where("org_id = ? AND state = ?", orgID, string(state)).
		Order("updated_at DESC").
		Limit(limit).
		Find(&rows).Error
	return rows, err
}

// Update applies mutable descriptive/routing metadata. It does not change
// state, awareness anchor, or submissions; those have dedicated methods.
func (r *NIS2Repository) Update(ctx context.Context, orgID, reportID uuid.UUID, fields map[string]any) error {
	if len(fields) == 0 {
		return nil
	}
	// Guard against state/submission/awareness mutation through the generic update.
	forbidden := map[string]struct{}{
		"id": {}, "org_id": {}, "state": {},
		"awareness_at": {}, "awareness_source": {}, "awareness_evidence": {},
		"awareness_reasoning": {}, "awareness_recorded_at": {}, "awareness_recorded_by": {},
		"created_at": {},
	}
	for k := range fields {
		if _, bad := forbidden[k]; bad {
			return fmt.Errorf("nis2: field %q cannot be updated via Update; use the dedicated method", k)
		}
	}
	fields["updated_at"] = time.Now().UTC()
	res := r.db.WithContext(ctx).Model(&models.NIS2Report{}).
		Where("id = ? AND org_id = ?", reportID, orgID).
		Updates(fields)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrNIS2ReportNotFound
	}
	return nil
}

// Transition applies a validated state change and appends the decision.
//
// The report argument carries the expected current state; the transition is
// validated against the domain state machine and re-checked against the
// persisted state inside a transaction.
func (r *NIS2Repository) Transition(ctx context.Context, report nis2.Report, to nis2.State, actor, reason string, now time.Time) (nis2.Report, error) {
	updated, err := report.TransitionTo(to, actor, reason, now)
	if err != nil {
		return report, err
	}
	err = r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var current models.NIS2Report
		if err := tx.Select("id", "state").Where("id = ? AND org_id = ?", report.ID, report.OrgID).First(&current).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrNIS2ReportNotFound
			}
			return err
		}
		if current.State != string(report.State) {
			return fmt.Errorf("nis2: report %s is in state %s, not %s; transition computed against stale read", report.ID, current.State, report.State)
		}
		res := tx.Model(&models.NIS2Report{}).
			Where("id = ? AND org_id = ? AND state = ?", report.ID, report.OrgID, report.State).
			Updates(map[string]any{
				"state":              string(updated.State),
				"disposition_reason": updated.DispositionReason,
				"updated_at":         now,
			})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return fmt.Errorf("nis2: concurrent transition detected on report %s", report.ID)
		}
		if len(updated.Decisions) > len(report.Decisions) {
			return r.appendEvents(tx, report.OrgID, report.ID, updated.Decisions[len(report.Decisions):])
		}
		return nil
	})
	if err != nil {
		return report, err
	}
	return updated, nil
}

// SetAwareness records the Art. 23 clock anchor and its provenance.
func (r *NIS2Repository) SetAwareness(ctx context.Context, report nis2.Report, actor string, now time.Time) (nis2.Report, error) {
	a := report.Awareness
	if err := a.Validate(); err != nil {
		return report, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	recordedAt := a.RecordedAt
	if recordedAt.IsZero() {
		recordedAt = now
	}
	updated := report
	updated.Awareness.RecordedAt = recordedAt
	if updated.Awareness.RecordedBy == "" {
		updated.Awareness.RecordedBy = actor
	}
	updated.UpdatedAt = now
	updated.Decisions = append(updated.Decisions, nis2.Decision{
		At:     now,
		From:   report.State,
		To:     report.State,
		Actor:  actor,
		Reason: "awareness recorded: " + a.Reasoning,
	})

	row, err := nis2ReportToRow(updated)
	if err != nil {
		return report, err
	}
	err = r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		res := tx.Model(&models.NIS2Report{}).
			Where("id = ? AND org_id = ?", report.ID, report.OrgID).
			Updates(map[string]any{
				"awareness_at":          row.AwarenessAt,
				"awareness_source":      row.AwarenessSource,
				"awareness_evidence":    row.AwarenessEvidence,
				"awareness_reasoning":   row.AwarenessReasoning,
				"awareness_recorded_at": row.AwarenessRecordedAt,
				"awareness_recorded_by": row.AwarenessRecordedBy,
				"updated_at":            now,
			})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return ErrNIS2ReportNotFound
		}
		return r.appendEvents(tx, report.OrgID, report.ID, updated.Decisions[len(report.Decisions)-1:])
	})
	if err != nil {
		return report, err
	}
	return updated, nil
}

// RecordSubmission records a stage submission and advances the workflow.
//
// The unique (report_id, stage) constraint makes re-submission safe: the
// submitted_at instant is never overwritten, only reference metadata.
func (r *NIS2Repository) RecordSubmission(ctx context.Context, report nis2.Report, s nis2.Submission, actor string, now time.Time) (nis2.Report, error) {
	updated, err := report.RecordSubmission(s, actor, now)
	if err != nil {
		return report, err
	}
	err = r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		// Persist submission row. ON CONFLICT updates reference metadata only;
		// submitted_at is deliberately excluded from the update list. Ack/triage
		// timestamps are also immutable once recorded.
		if err := tx.Exec(`
			INSERT INTO compliance.nis2_submissions
				(org_id, report_id, stage, submitted_at, case_reference,
				 package_digest, submitted_by, via,
				 acknowledged_at, acknowledged_by, triaged_at, triaged_by,
				 created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (report_id, stage) DO UPDATE SET
				case_reference = CASE WHEN compliance.nis2_submissions.case_reference = '' THEN EXCLUDED.case_reference ELSE compliance.nis2_submissions.case_reference END,
				package_digest = CASE WHEN compliance.nis2_submissions.package_digest = '' THEN EXCLUDED.package_digest ELSE compliance.nis2_submissions.package_digest END,
				via            = CASE WHEN compliance.nis2_submissions.via = '' THEN EXCLUDED.via ELSE compliance.nis2_submissions.via END,
				acknowledged_at = COALESCE(compliance.nis2_submissions.acknowledged_at, EXCLUDED.acknowledged_at),
				acknowledged_by = CASE WHEN compliance.nis2_submissions.acknowledged_at IS NULL AND EXCLUDED.acknowledged_at IS NOT NULL THEN EXCLUDED.acknowledged_by ELSE compliance.nis2_submissions.acknowledged_by END,
				triaged_at = COALESCE(compliance.nis2_submissions.triaged_at, EXCLUDED.triaged_at),
				triaged_by = CASE WHEN compliance.nis2_submissions.triaged_at IS NULL AND EXCLUDED.triaged_at IS NOT NULL THEN EXCLUDED.triaged_by ELSE compliance.nis2_submissions.triaged_by END`,
			report.OrgID, report.ID, string(s.Stage), s.SubmittedAt,
			s.CaseReference, s.PackageDigest, firstNonEmpty(s.SubmittedBy, actor),
			s.Via,
			s.AcknowledgedAt, s.AcknowledgedBy, s.TriagedAt, s.TriagedBy,
			now,
		).Error; err != nil {
			return err
		}
		// Append only the new decisions produced by the domain operation.
		if len(updated.Decisions) > len(report.Decisions) {
			if err := r.appendEvents(tx, report.OrgID, report.ID, updated.Decisions[len(report.Decisions):]); err != nil {
				return err
			}
		}
		return tx.Model(&models.NIS2Report{}).
			Where("id = ? AND org_id = ?", report.ID, report.OrgID).
			Updates(map[string]any{"state": string(updated.State), "updated_at": now}).Error
	})
	if err != nil {
		return report, err
	}
	return updated, nil
}

// RecordSubmissionAcknowledgement records authority/CSIRT receipt acknowledgement
// for a stage submission. The timestamp is immutable once recorded.
func (r *NIS2Repository) RecordSubmissionAcknowledgement(ctx context.Context, orgID, reportID uuid.UUID, stage nis2.Stage, at time.Time, actor string) error {
	if !stage.Valid() {
		return fmt.Errorf("nis2: unknown stage %q", stage)
	}
	if at.IsZero() {
		return fmt.Errorf("nis2: acknowledgement for %s requires a timestamp", stage)
	}
	if actor == "" {
		return errors.New("nis2: acknowledgement must be attributable to an actor")
	}
	return r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var existing models.NIS2Submission
		if err := tx.Where("org_id = ? AND report_id = ? AND stage = ?", orgID, reportID, string(stage)).
			First(&existing).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return fmt.Errorf("nis2: cannot acknowledge %s: no submission recorded", stage)
			}
			return err
		}
		if existing.AcknowledgedAt != nil {
			return fmt.Errorf("nis2: acknowledgement for %s is immutable once recorded", stage)
		}
		res := tx.Model(&models.NIS2Submission{}).
			Where("org_id = ? AND report_id = ? AND stage = ? AND acknowledged_at IS NULL", orgID, reportID, string(stage)).
			Updates(map[string]any{"acknowledged_at": at, "acknowledged_by": actor})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return fmt.Errorf("nis2: acknowledgement for %s is immutable once recorded", stage)
		}
		// Record the decision log entry for the ack (mirrors domain semantics).
		// We need the report state; read it.
		var rep models.NIS2Report
		if err := tx.Select("id", "state").Where("id = ? AND org_id = ?", reportID, orgID).First(&rep).Error; err != nil {
			return err
		}
		return r.appendEvents(tx, orgID, reportID, []nis2.Decision{{
			At:     at,
			From:   nis2.State(rep.State),
			To:     nis2.State(rep.State),
			Actor:  actor,
			Reason: fmt.Sprintf("%s acknowledged by authority", stage),
		}})
	})
}

// RecordSubmissionTriage records internal triage/hand-off for a stage
// submission. The timestamp is immutable once recorded.
func (r *NIS2Repository) RecordSubmissionTriage(ctx context.Context, orgID, reportID uuid.UUID, stage nis2.Stage, at time.Time, actor string) error {
	if !stage.Valid() {
		return fmt.Errorf("nis2: unknown stage %q", stage)
	}
	if at.IsZero() {
		return fmt.Errorf("nis2: triage for %s requires a timestamp", stage)
	}
	if actor == "" {
		return errors.New("nis2: triage must be attributable to an actor")
	}
	return r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var existing models.NIS2Submission
		if err := tx.Where("org_id = ? AND report_id = ? AND stage = ?", orgID, reportID, string(stage)).
			First(&existing).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return fmt.Errorf("nis2: cannot triage %s: no submission recorded", stage)
			}
			return err
		}
		if existing.TriagedAt != nil {
			return fmt.Errorf("nis2: triage for %s is immutable once recorded", stage)
		}
		res := tx.Model(&models.NIS2Submission{}).
			Where("org_id = ? AND report_id = ? AND stage = ? AND triaged_at IS NULL", orgID, reportID, string(stage)).
			Updates(map[string]any{"triaged_at": at, "triaged_by": actor})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return fmt.Errorf("nis2: triage for %s is immutable once recorded", stage)
		}
		var rep models.NIS2Report
		if err := tx.Select("id", "state").Where("id = ? AND org_id = ?", reportID, orgID).First(&rep).Error; err != nil {
			return err
		}
		return r.appendEvents(tx, orgID, reportID, []nis2.Decision{{
			At:     at,
			From:   nis2.State(rep.State),
			To:     nis2.State(rep.State),
			Actor:  actor,
			Reason: fmt.Sprintf("%s triaged internally", stage),
		}})
	})
}

func (r *NIS2Repository) appendEvents(tx *gorm.DB, orgID, reportID uuid.UUID, decisions []nis2.Decision) error {
	if len(decisions) == 0 {
		return nil
	}
	rows := make([]models.NIS2ReportEvent, 0, len(decisions))
	for _, d := range decisions {
		if d.Actor == "" {
			return fmt.Errorf("nis2: decision to %s has no actor", d.To)
		}
		rows = append(rows, models.NIS2ReportEvent{
			OrgID:      orgID,
			ReportID:   reportID,
			FromState:  string(d.From),
			ToState:    string(d.To),
			Actor:      d.Actor,
			Reason:     d.Reason,
			Evidence:   nonNilArray(d.Evidence),
			OccurredAt: d.At,
		})
	}
	return tx.Create(&rows).Error
}

func nis2ReportToRow(r nis2.Report) (*models.NIS2Report, error) {
	row := &models.NIS2Report{
		ID:                  r.ID,
		OrgID:               r.OrgID,
		ProviderID:          r.ProviderID,
		State:               string(r.State),
		PolicyVersion:       string(r.PolicyVersion),
		Title:               r.Title,
		Description:         r.Description,
		NationalCSIRT:       r.NationalCSIRT,
		IncidentCategory:    r.IncidentCategory,
		SignificantIncident: r.SignificantIncident,
		DispositionReason:   r.DispositionReason,
		DuplicateOf:         r.DuplicateOf,
		DetectedAt:          r.DetectedAt,
		CreatedAt:           r.CreatedAt,
		UpdatedAt:           r.UpdatedAt,
	}
	if row.PolicyVersion == "" {
		row.PolicyVersion = string(nis2.PolicyDefault)
	}
	if !r.Awareness.AwarenessAt.IsZero() {
		at := r.Awareness.AwarenessAt
		row.AwarenessAt = &at
		row.AwarenessSource = string(r.Awareness.Source)
		row.AwarenessEvidence = r.Awareness.Evidence
		row.AwarenessReasoning = r.Awareness.Reasoning
		if !r.Awareness.RecordedAt.IsZero() {
			rec := r.Awareness.RecordedAt
			row.AwarenessRecordedAt = &rec
		}
		row.AwarenessRecordedBy = r.Awareness.RecordedBy
	}
	return row, nil
}

func nis2RowToReport(row *models.NIS2Report) (nis2.Report, error) {
	if row == nil {
		return nis2.Report{}, fmt.Errorf("nis2: nil row")
	}
	r := nis2.Report{
		ID:                  row.ID,
		OrgID:               row.OrgID,
		ProviderID:          row.ProviderID,
		State:               nis2.State(row.State),
		PolicyVersion:       nis2.PolicyVersion(row.PolicyVersion),
		Title:               row.Title,
		Description:         row.Description,
		NationalCSIRT:       row.NationalCSIRT,
		IncidentCategory:    row.IncidentCategory,
		SignificantIncident: row.SignificantIncident,
		DispositionReason:   row.DispositionReason,
		DuplicateOf:         row.DuplicateOf,
		DetectedAt:          row.DetectedAt,
		CreatedAt:           row.CreatedAt,
		UpdatedAt:           row.UpdatedAt,
	}
	if row.AwarenessAt != nil && !row.AwarenessAt.IsZero() {
		r.Awareness = nis2.Awareness{
			AwarenessAt: *row.AwarenessAt,
			Source:      nis2.AwarenessSource(row.AwarenessSource),
			Evidence:    row.AwarenessEvidence,
			Reasoning:   row.AwarenessReasoning,
			RecordedBy:  row.AwarenessRecordedBy,
		}
		if row.AwarenessRecordedAt != nil {
			r.Awareness.RecordedAt = *row.AwarenessRecordedAt
		}
	}
	for _, s := range row.Submissions {
		r.Submissions = append(r.Submissions, nis2.Submission{
			Stage:          nis2.Stage(s.Stage),
			SubmittedAt:    s.SubmittedAt,
			CaseReference:  s.CaseReference,
			PackageDigest:  s.PackageDigest,
			SubmittedBy:    s.SubmittedBy,
			Via:            s.Via,
			AcknowledgedAt: s.AcknowledgedAt,
			AcknowledgedBy: s.AcknowledgedBy,
			TriagedAt:      s.TriagedAt,
			TriagedBy:      s.TriagedBy,
		})
	}
	for _, e := range row.Events {
		r.Decisions = append(r.Decisions, nis2.Decision{
			At:       e.OccurredAt,
			From:     nis2.State(e.FromState),
			To:       nis2.State(e.ToState),
			Actor:    e.Actor,
			Reason:   e.Reason,
			Evidence: []string(e.Evidence),
		})
	}
	return r, nil
}

// ToDomain converts a persisted model row into the domain report.
func (r *NIS2Repository) ToDomain(row *models.NIS2Report) (nis2.Report, error) {
	return nis2RowToReport(row)
}

// UpsertDraftPayload stores or updates a draft (non-binding) template payload
// for a report+stage. The payload must already be validated by the caller.
// Updates overwrite the working draft but preserve created_at/created_by and
// record an audit event; the row is never deleted.
func (r *NIS2Repository) UpsertDraftPayload(ctx context.Context, orgID, reportID uuid.UUID, stage, version string, payload map[string]any, actor string, now time.Time) (*models.NIS2DraftTemplatePayload, error) {
	if orgID == uuid.Nil || reportID == uuid.Nil {
		return nil, fmt.Errorf("nis2: org_id and report_id are required")
	}
	if stage == "" || version == "" {
		return nil, fmt.Errorf("nis2: draft payload stage and version are required")
	}
	if actor == "" {
		return nil, fmt.Errorf("nis2: draft payload actor is required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if payload == nil {
		payload = map[string]any{}
	}

	var out models.NIS2DraftTemplatePayload
	err := r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		// Ensure report exists in org.
		var rep models.NIS2Report
		if err := tx.Select("id", "state").Where("id = ? AND org_id = ?", reportID, orgID).First(&rep).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrNIS2ReportNotFound
			}
			return err
		}

		var existing models.NIS2DraftTemplatePayload
		err := tx.Where("org_id = ? AND report_id = ? AND stage = ?", orgID, reportID, stage).First(&existing).Error
		switch {
		case errors.Is(err, gorm.ErrRecordNotFound):
			row := models.NIS2DraftTemplatePayload{
				ID:          uuid.New(),
				OrgID:       orgID,
				ReportID:    reportID,
				Stage:       stage,
				Version:     version,
				Payload:     models.JSONMap(payload),
				Draft:       true,
				DraftStatus: "draft_extracted_non_binding",
				CreatedBy:   actor,
				UpdatedBy:   actor,
				CreatedAt:   now,
				UpdatedAt:   now,
			}
			if err := tx.Create(&row).Error; err != nil {
				return err
			}
			out = row
			return r.appendEvents(tx, orgID, reportID, []nis2.Decision{{
				At:     now,
				From:   nis2.State(rep.State),
				To:     nis2.State(rep.State),
				Actor:  actor,
				Reason: fmt.Sprintf("draft template payload stored (%s, %s)", stage, version),
			}})
		case err != nil:
			return err
		default:
			res := tx.Model(&models.NIS2DraftTemplatePayload{}).
				Where("id = ? AND org_id = ?", existing.ID, orgID).
				Updates(map[string]any{
					"version":      version,
					"payload":      models.JSONMap(payload),
					"draft":        true,
					"draft_status": "draft_extracted_non_binding",
					"updated_by":   actor,
					"updated_at":   now,
				})
			if res.Error != nil {
				return res.Error
			}
			if err := tx.Where("id = ? AND org_id = ?", existing.ID, orgID).First(&out).Error; err != nil {
				return err
			}
			return r.appendEvents(tx, orgID, reportID, []nis2.Decision{{
				At:     now,
				From:   nis2.State(rep.State),
				To:     nis2.State(rep.State),
				Actor:  actor,
				Reason: fmt.Sprintf("draft template payload updated (%s, %s)", stage, version),
			}})
		}
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// GetDraftPayload returns the draft (non-binding) template payload for a report+stage.
func (r *NIS2Repository) GetDraftPayload(ctx context.Context, orgID, reportID uuid.UUID, stage string) (*models.NIS2DraftTemplatePayload, error) {
	var row models.NIS2DraftTemplatePayload
	err := r.db.WithContext(ctx).
		Where("org_id = ? AND report_id = ? AND stage = ?", orgID, reportID, stage).
		First(&row).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, fmt.Errorf("nis2: draft payload not found for stage %s", stage)
		}
		return nil, err
	}
	return &row, nil
}
