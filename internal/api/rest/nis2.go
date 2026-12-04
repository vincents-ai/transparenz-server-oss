// SPDX-FileCopyrightText: 2026 Vincent Palmer
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of Transparenz, an open-source CRA compliance server.
// It is licensed under the GNU Affero General Public License v3.0; see LICENSE.

package rest

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/vincents-ai/transparenz-server-oss/internal/api"
	"github.com/vincents-ai/transparenz-server-oss/pkg/middleware"
	"github.com/vincents-ai/transparenz-server-oss/pkg/repository"
	"github.com/vincents-ai/transparenz-server-oss/pkg/services"
	"go.uber.org/zap"
)

// NIS2Handler exposes minimal NIS2 Art. 23 report lifecycle operations.
//
// It intentionally covers lifecycle state/submission facts only. It does NOT
// accept or emit final reporting-template / national-annex fields.
type NIS2Handler struct {
	svc    *services.NIS2Service
	logger *zap.Logger
}

// NewNIS2Handler creates a NIS2 lifecycle handler.
func NewNIS2Handler(svc *services.NIS2Service, logger *zap.Logger) *NIS2Handler {
	return &NIS2Handler{svc: svc, logger: logger}
}

type createNIS2ReportRequest struct {
	ProviderID       string                `json:"provider_id" binding:"omitempty,max=256"`
	PolicyVersion    string                `json:"policy_version" binding:"omitempty,max=64"`
	DetectedAt       *time.Time            `json:"detected_at"`
	Title            string                `json:"title" binding:"omitempty,max=512"`
	Description      string                `json:"description" binding:"omitempty,max=8192"`
	NationalCSIRT    string                `json:"national_csirt" binding:"omitempty,max=256"`
	IncidentCategory string                `json:"incident_category" binding:"omitempty,max=256"`
	Awareness        *nis2AwarenessRequest `json:"awareness"`
	Actor            string                `json:"actor" binding:"omitempty,max=256"`
}

type nis2AwarenessRequest struct {
	AwarenessAt time.Time `json:"awareness_at" binding:"required"`
	Source      string    `json:"source" binding:"required,max=64"`
	Evidence    string    `json:"evidence" binding:"required,max=2048"`
	Reasoning   string    `json:"reasoning" binding:"omitempty,max=4096"`
	RecordedBy  string    `json:"recorded_by" binding:"omitempty,max=256"`
}

type nis2TransitionRequest struct {
	ToState string     `json:"to_state" binding:"required,max=64"`
	Actor   string     `json:"actor" binding:"required,max=256"`
	Reason  string     `json:"reason" binding:"omitempty,max=4096"`
	At      *time.Time `json:"at"`
}

type nis2SubmissionRequest struct {
	Stage         string    `json:"stage" binding:"required,max=64"`
	SubmittedAt   time.Time `json:"submitted_at" binding:"required"`
	CaseReference string    `json:"case_reference" binding:"omitempty,max=512"`
	PackageDigest string    `json:"package_digest" binding:"omitempty,max=256"`
	SubmittedBy   string    `json:"submitted_by" binding:"omitempty,max=256"`
	Via           string    `json:"via" binding:"omitempty,max=256"`
	Actor         string    `json:"actor" binding:"omitempty,max=256"`
}

type nis2AckTriageRequest struct {
	At    time.Time `json:"at" binding:"required"`
	Actor string    `json:"actor" binding:"required,max=256"`
}

func (h *NIS2Handler) CreateReport(c *gin.Context) {
	orgUUID, ok := middleware.RequireOrgUUID(c)
	if !ok {
		return
	}
	var req createNIS2ReportRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		api.BadRequest(c, "invalid request body")
		return
	}
	in := services.CreateNIS2ReportInput{
		ProviderID:       req.ProviderID,
		PolicyVersion:    req.PolicyVersion,
		DetectedAt:       req.DetectedAt,
		Title:            req.Title,
		Description:      req.Description,
		NationalCSIRT:    req.NationalCSIRT,
		IncidentCategory: req.IncidentCategory,
	}
	if req.Awareness != nil {
		in.Awareness = &services.NIS2AwarenessInput{
			AwarenessAt: req.Awareness.AwarenessAt,
			Source:      req.Awareness.Source,
			Evidence:    req.Awareness.Evidence,
			Reasoning:   req.Awareness.Reasoning,
			RecordedBy:  req.Awareness.RecordedBy,
		}
	}
	actor := req.Actor
	if actor == "" {
		actor = "api"
	}
	report, err := h.svc.CreateReport(middleware.ContextWithOrgID(c.Request.Context(), orgUUID), orgUUID, actor, in)
	if err != nil {
		h.writeNIS2Error(c, err)
		return
	}
	c.JSON(http.StatusCreated, report)
}

func (h *NIS2Handler) GetReport(c *gin.Context) {
	orgUUID, ok := middleware.RequireOrgUUID(c)
	if !ok {
		return
	}
	reportID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		api.BadRequest(c, "invalid report id")
		return
	}
	report, err := h.svc.GetReport(middleware.ContextWithOrgID(c.Request.Context(), orgUUID), orgUUID, reportID)
	if err != nil {
		h.writeNIS2Error(c, err)
		return
	}
	c.JSON(http.StatusOK, report)
}

func (h *NIS2Handler) ListReports(c *gin.Context) {
	orgUUID, ok := middleware.RequireOrgUUID(c)
	if !ok {
		return
	}
	limit, offset := parseLimitOffset(c)
	reports, err := h.svc.ListReports(middleware.ContextWithOrgID(c.Request.Context(), orgUUID), orgUUID, limit, offset)
	if err != nil {
		h.logger.Error("failed to list NIS2 reports", zap.Error(err))
		api.InternalError(c, "failed to list NIS2 reports")
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"data":   reports,
		"limit":  limit,
		"offset": offset,
		"count":  len(reports),
	})
}

func (h *NIS2Handler) TransitionReport(c *gin.Context) {
	orgUUID, ok := middleware.RequireOrgUUID(c)
	if !ok {
		return
	}
	reportID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		api.BadRequest(c, "invalid report id")
		return
	}
	var req nis2TransitionRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		api.BadRequest(c, "invalid request body: to_state and actor are required")
		return
	}
	var at time.Time
	if req.At != nil {
		at = *req.At
	}
	report, err := h.svc.TransitionReport(middleware.ContextWithOrgID(c.Request.Context(), orgUUID), orgUUID, reportID, req.ToState, req.Actor, req.Reason, at)
	if err != nil {
		h.writeNIS2Error(c, err)
		return
	}
	c.JSON(http.StatusOK, report)
}

func (h *NIS2Handler) SetAwareness(c *gin.Context) {
	orgUUID, ok := middleware.RequireOrgUUID(c)
	if !ok {
		return
	}
	reportID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		api.BadRequest(c, "invalid report id")
		return
	}
	var req struct {
		Actor     string               `json:"actor" binding:"omitempty,max=256"`
		Awareness nis2AwarenessRequest `json:"awareness" binding:"required"`
		At        *time.Time           `json:"at"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		api.BadRequest(c, "invalid request body: awareness is required")
		return
	}
	actor := req.Actor
	if actor == "" {
		actor = "api"
	}
	var at time.Time
	if req.At != nil {
		at = *req.At
	}
	report, err := h.svc.SetAwareness(middleware.ContextWithOrgID(c.Request.Context(), orgUUID), orgUUID, reportID, actor, services.NIS2AwarenessInput{
		AwarenessAt: req.Awareness.AwarenessAt,
		Source:      req.Awareness.Source,
		Evidence:    req.Awareness.Evidence,
		Reasoning:   req.Awareness.Reasoning,
		RecordedBy:  req.Awareness.RecordedBy,
	}, at)
	if err != nil {
		h.writeNIS2Error(c, err)
		return
	}
	c.JSON(http.StatusOK, report)
}

func (h *NIS2Handler) RecordSubmission(c *gin.Context) {
	orgUUID, ok := middleware.RequireOrgUUID(c)
	if !ok {
		return
	}
	reportID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		api.BadRequest(c, "invalid report id")
		return
	}
	var req nis2SubmissionRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		api.BadRequest(c, "invalid request body: stage and submitted_at are required")
		return
	}
	actor := req.Actor
	if actor == "" {
		actor = "api"
	}
	report, err := h.svc.RecordSubmission(middleware.ContextWithOrgID(c.Request.Context(), orgUUID), orgUUID, reportID, actor, services.NIS2SubmissionInput{
		Stage:         req.Stage,
		SubmittedAt:   req.SubmittedAt,
		CaseReference: req.CaseReference,
		PackageDigest: req.PackageDigest,
		SubmittedBy:   req.SubmittedBy,
		Via:           req.Via,
	}, time.Time{})
	if err != nil {
		h.writeNIS2Error(c, err)
		return
	}
	c.JSON(http.StatusOK, report)
}

func (h *NIS2Handler) AcknowledgeSubmission(c *gin.Context) {
	orgUUID, ok := middleware.RequireOrgUUID(c)
	if !ok {
		return
	}
	reportID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		api.BadRequest(c, "invalid report id")
		return
	}
	stage := c.Param("stage")
	var req nis2AckTriageRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		api.BadRequest(c, "invalid request body: at and actor are required")
		return
	}
	report, err := h.svc.RecordSubmissionAcknowledgement(middleware.ContextWithOrgID(c.Request.Context(), orgUUID), orgUUID, reportID, stage, req.At, req.Actor)
	if err != nil {
		h.writeNIS2Error(c, err)
		return
	}
	c.JSON(http.StatusOK, report)
}

func (h *NIS2Handler) TriageSubmission(c *gin.Context) {
	orgUUID, ok := middleware.RequireOrgUUID(c)
	if !ok {
		return
	}
	reportID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		api.BadRequest(c, "invalid report id")
		return
	}
	stage := c.Param("stage")
	var req nis2AckTriageRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		api.BadRequest(c, "invalid request body: at and actor are required")
		return
	}
	report, err := h.svc.RecordSubmissionTriage(middleware.ContextWithOrgID(c.Request.Context(), orgUUID), orgUUID, reportID, stage, req.At, req.Actor)
	if err != nil {
		h.writeNIS2Error(c, err)
		return
	}
	c.JSON(http.StatusOK, report)
}

type nis2DraftPayloadRequest struct {
	Version string            `json:"version" binding:"required,max=128"`
	Fields  map[string]string `json:"fields" binding:"required"`
	Actor   string            `json:"actor" binding:"omitempty,max=256"`
}

// UpsertDraftPayload stores a DRAFT (non-binding) template payload for a report stage.
// It fails closed on unknown version/stage/fields. No submission is performed.
func (h *NIS2Handler) UpsertDraftPayload(c *gin.Context) {
	orgUUID, ok := middleware.RequireOrgUUID(c)
	if !ok {
		return
	}
	reportID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		api.BadRequest(c, "invalid report id")
		return
	}
	stage := c.Param("stage")
	var req nis2DraftPayloadRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		api.BadRequest(c, "invalid request body: version and fields are required")
		return
	}
	actor := req.Actor
	if actor == "" {
		actor = "api"
	}
	row, doc, err := h.svc.UpsertDraftPayload(middleware.ContextWithOrgID(c.Request.Context(), orgUUID), orgUUID, reportID, services.NIS2DraftPayloadInput{
		Version: req.Version,
		Stage:   stage,
		Fields:  req.Fields,
		Actor:   actor,
	}, time.Time{})
	if err != nil {
		h.writeNIS2Error(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"draft":                   true,
		"draft_status":            "draft_extracted_non_binding",
		"non_binding":             true,
		"binding":                 false,
		"no_submission_performed": true,
		"payload":                 row,
		"preview":                 doc,
	})
}

// GetDraftPayload returns a stored DRAFT (non-binding) template payload for a report stage.
func (h *NIS2Handler) GetDraftPayload(c *gin.Context) {
	orgUUID, ok := middleware.RequireOrgUUID(c)
	if !ok {
		return
	}
	reportID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		api.BadRequest(c, "invalid report id")
		return
	}
	stage := c.Param("stage")
	row, err := h.svc.GetDraftPayload(middleware.ContextWithOrgID(c.Request.Context(), orgUUID), orgUUID, reportID, stage)
	if err != nil {
		h.writeNIS2Error(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"draft":        true,
		"draft_status": "draft_extracted_non_binding",
		"non_binding":  true,
		"binding":      false,
		"payload":      row,
	})
}

// ExportDraftPayload renders a DRAFT (non-binding) template payload preview/export.
// No submission is performed; output is not an adopted/final template.
func (h *NIS2Handler) ExportDraftPayload(c *gin.Context) {
	orgUUID, ok := middleware.RequireOrgUUID(c)
	if !ok {
		return
	}
	reportID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		api.BadRequest(c, "invalid report id")
		return
	}
	stage := c.Param("stage")
	doc, err := h.svc.ExportDraftPayload(middleware.ContextWithOrgID(c.Request.Context(), orgUUID), orgUUID, reportID, stage, time.Time{})
	if err != nil {
		h.writeNIS2Error(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"draft":                   true,
		"draft_status":            "draft_extracted_non_binding",
		"non_binding":             true,
		"binding":                 false,
		"no_submission_performed": true,
		"export":                  doc,
	})
}

func (h *NIS2Handler) writeNIS2Error(c *gin.Context, err error) {
	switch {
	case errors.Is(err, services.ErrNIS2ReportNotFound), errors.Is(err, repository.ErrNIS2ReportNotFound):
		api.NotFound(c, "nis2 report not found")
	case err != nil && strings.Contains(err.Error(), "draft payload not found"):
		api.NotFound(c, err.Error())
	default:
		// Domain/repo validation errors are client errors; keep message but do not leak internals beyond it.
		// Use 400 for validation/state errors.
		h.logger.Warn("nis2 request rejected", zap.Error(err))
		api.BadRequest(c, err.Error())
	}
}
