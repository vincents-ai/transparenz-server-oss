# NIS2 Incident Reporting Template Mapping (Draft Implementing Act)

**Status:** Non-binding engineering mapping / adapter plan (DRAFT)
**Date:** 2026-12-04
**Task:** `ca77aa30-e910-4108-893e-1bfc213fa200` (WP3, parent `6d06a983-7c26-4c8a-89b6-55093988aa0d`)
**Audience:** Transparenz engineers implementing NIS2 Art. 23 reporting and template export

## Caveats (read first)

- This document is **not legal guidance** and **not a conformity assessment**.
- The Commission draft implementing act referenced below is a **draft**. Its annex/template fields are **not final** until adopted and published in the Official Journal. Do not treat this mapping as a complete or authoritative field list.
- The Have Your Say page is a JavaScript SPA; automated fetch from the implementation environment on 2026-12-04 returned only the SPA shell (no annex/template JSON/PDF content extracted). The draft annex/template PDFs linked on the page were **not** parsed in this pass. Every field marked `DRAFT-UNVERIFIED` must be confirmed against the annex PDFs before implementation.
- This mapping **must not** be used to modify CRA SRP schema/corpus files (`pkg/regulatory/*SRP*`, `*CRA*` corpus/schema). NIS2 incident templates and CRA Art. 14 SRP are different reporting regimes.
- NIS2 reporting is filed through the relevant CSIRT/competent authority / national single entry point channel as required by Member State implementation. Do not describe submission as going "to ENISA".

## Source

| Item | Value |
|---|---|
| Commission initiative | Cybersecurity - common incident reporting templates under the NIS2 Directive |
| Have Your Say initiative ID | 19595 |
| URL | https://ec.europa.eu/info/law/better-regulation/have-your-say/initiatives/19595-Cybersecurity-common-incident-reporting-templates-under-the-NIS2-Directive_en |
| Feedback window (task-provided) | 2026-11-24 to 2026-12-22 |
| Planned adoption (task-provided) | Q4 2026 |
| Legal basis | Directive (EU) 2022/2555 (NIS2), Art. 23 (reporting obligations) and implementing-act empowerment for common reporting templates (confirm exact empowerment/article reference against the draft text) |
| Access note | SPA shell only retrieved 2026-12-04; annex PDFs not parsed. |

## Confirmed baseline: NIS2 Art. 23 (Directive)

The existing Transparenz NIS2 engine (`transparenz-server/internal/nis2/`) already models the Art. 23 timeline and awareness anchor. The draft templates will likely structure the information required by Art. 23 into common fields. The mapping below separates **confirmed directive obligations** from **draft-template unknowns**.

| Stage | Directive anchor (confirm exact text) | Existing Transparenz model | Deadline source |
|---|---|---|---|
| Early warning | Art. 23(1): within 24h of becoming aware; indicate suspected unlawful/malicious acts and cross-border impact (confirm exact wording). | `IncidentDeadline.Stage=early_warning`, `Incident.AwarenessAt` anchor, `PolicyProfile.EarlyWarningWindow=24h`. | `internal/nis2/policy.go`, `calculator.go` |
| Early warning update / CSIRT request | Art. 23(2): CSIRT may request initial assessment (impact, technical characteristics). | No explicit "update requested" field; `Incident.CsirtReference` stores case id. | Gap (adapter field). |
| Incident notification | Art. 23(4): within 72h of awareness; update early warning info, initial severity/impact assessment, indicators of compromise where available (confirm exact subparagraphs). | `IncidentDeadline.Stage=notification`, `PolicyProfile.NotificationWindow=72h` (24h for trust service provider Art. 23(3)). | `internal/nis2/policy.go` |
| Intermediate report | Art. 23(5)/(7): relevant status updates/progress reports on CSIRT request or when ongoing at final report time (confirm). | No explicit intermediate-report stage. | Gap (adapter stage). |
| Final report | Art. 23(6): within 1 month of notification submission (calendar month); detailed description, type of threat/root cause, ongoing/applied mitigation, cross-border impact (confirm exact subparagraphs). | `IncidentDeadline.Stage=final_report`, anchored to `Incident.NotifiedAt`, `FinalReportMonths=1` calendar month. | `internal/nis2/calculator.go` |

## Existing field mapping (confirmed model -> reporting concepts)

| Reporting concept (Art. 23 / expected template concept) | Existing field | Status | Notes |
|---|---|---|---|
| Incident identifier | `Incident.ID` (UUID) | Present | Internal; template may require authority/case reference too. |
| Affected entity / organisation | `Incident.OrgID` | Present | Tenant scope; template will likely need legal entity name, contact, sector, NIS2 entity type - not in NIS2 model. |
| Incident title/summary | `Incident.Title` | Present | May map to short description/summary field. |
| Incident description | `Incident.Description` | Present | Free text; template may require structured description. |
| Incident category | `Incident.Category` (`breach/outage/supply_chain/other`) | Present (internal taxonomy) | Draft template taxonomy is unknown; adapter must map explicitly. |
| Severity | `Incident.Severity` | Present (internal) | NIS2 "significant incident"/severity criteria are legal; do not infer from CVSS. |
| Entity class / NIS2 role | `Incident.EntityClass` | Present (partial) | Used for policy selection (`trust_service_provider`); template may require essential/important/entity subtype. |
| Policy version | `Incident.PolicyVersion` | Present | Good for auditability; include in export metadata. |
| Awareness timestamp (clock anchor) | `Incident.AwarenessAt` | Present | Required for deadline correctness; maps to awareness/detection concept depending on template definition. |
| Awareness source | `Incident.AwarenessSource` | Present | Useful evidence field. |
| Awareness evidence | `Incident.AwarenessEvidence` | Present | Durable artefact reference. |
| Awareness recorded metadata | `AwarenessRecordedAt/By/Reasoning` | Present | Audit trail; not necessarily template fields. |
| Detection/record creation time | `Incident.DetectedAt` | Present | Must not be used as Art. 23 clock anchor (already enforced). |
| Notification submission time | `Incident.NotifiedAt` | Present | Anchors final report. |
| CSIRT/authority case reference | `Incident.CsirtReference` | Present | Template may require per-stage references. |
| Stage deadlines/status | `IncidentDeadline.*` | Present | Internal tracking; export should include deadline evidence but template may have own status fields. |
| Delivery bookkeeping | `IncidentDeadline.DeliveryStatus/Attempts/*` | Present | Internal; not regulatory template fields. |
| Suspected unlawful/malicious acts | — | Missing / DRAFT-UNVERIFIED | Art. 23(1) concept; template field name/shape unknown. |
| Cross-border impact | — | Missing / DRAFT-UNVERIFIED | Art. 23 concept; template field name/shape unknown. |
| Affected services/users/recipients impact | — | Missing / DRAFT-UNVERIFIED | Art. 23(4) concept; structured counts/categories unknown. |
| Indicators of compromise | — | Missing / DRAFT-UNVERIFIED | Art. 23(4) concept; format unknown (STIX? free text? list?). |
| Type of threat / root cause | — | Missing / DRAFT-UNVERIFIED | Art. 23(6) concept. |
| Mitigation measures (ongoing/applied) | — | Missing / DRAFT-UNVERIFIED | Art. 23(6) concept. |
| Intermediate/progress report content | — | Missing / DRAFT-UNVERIFIED | Stage exists in law; no model stage. |

## Draft template adapter plan

### Design goals

1. **No guessing.** Unknown annex fields are represented as explicit placeholders with `draft_unverified=true` metadata, not invented field names.
2. **Versioned adapter.** Each draft/adopted template version gets a stable adapter ID (e.g. `nis2-incident-template-draft-2026-initiative-19595-v0`).
3. **Fail closed.** Export/validation fails when required confirmed fields are missing; unknown draft fields are surfaced as TODOs, not silently dropped.
4. **Regime separation.** NIS2 template adapters live separately from CRA SRP schema/corpus code. No edits to `pkg/regulatory/*SRP*` or CRA corpus.
5. **Evidence reuse.** Reuse `pkg/regulatory/evidence` observations/bundles for underlying facts; template export is a projection.

### Proposed package/scaffold

Add a small non-binding scaffold in:

```
transparenz-server-oss/pkg/regulatory/nis2draft/
  template.go        # draft adapter interfaces/types + confirmed stage constants
  template_test.go   # fixture-based tests (no network, no annex guessing)
  testdata/
    early_warning.minimal.json   # minimal fixture using confirmed fields only
```

The scaffold should:

- define `TemplateVersion` and `TemplateStage` constants aligned with Art. 23 stages;
- define a `Field` struct with `ID`, `Label`, `Value`, `Source`, `Confirmed` (bool), `Notes`;
- define `ReportDraft` containing `Version`, `Stage`, `IncidentID`, `GeneratedAt`, `Fields []Field`, `UnknownAnnexFields []string`;
- provide `BuildEarlyWarningDraft(incident)` / `BuildNotificationDraft(...)` / `BuildFinalReportDraft(...)` that populate only confirmed/known internal fields and record all draft annex fields as `UnknownAnnexFields`;
- include tests asserting that unknown annex fields are reported, confirmed fields are present, and no CRA SRP types are referenced.

### Adapter workflow (when annex is available)

1. **Obtain annex PDFs** from Have Your Say initiative 19595 and store immutable copies under a versioned source-artifact path (with SHA-256) if licensing allows; otherwise record URL + retrieval date + hash of retrieved bytes.
2. **Extract template table** into a machine-readable field catalog (JSON/YAML) with: field id, label, stage(s), required/optional, type, allowed values, directive reference, annex reference.
3. **Add a new adapter version** (do not mutate `v0` draft scaffold) and map each annex field to:
   - existing model field,
   - derived value,
   - new model field (requires schema/migration), or
   - operator-supplied input.
4. **Add fixture tests** per stage using anonymized sample payloads.
5. **Add validation** that rejects missing required annex fields and unknown enum values.
6. **Wire export endpoint** only after adapter version is marked confirmed against adopted act.

### Test scaffold plan

| Test | Purpose |
|---|---|
| `TestBuildEarlyWarningDraft_ContainsConfirmedFields` | Ensures awareness anchor, incident id, stage, version are emitted. |
| `TestBuildDraft_ReportsUnknownAnnexFields` | Ensures scaffold is honest about unverified annex fields. |
| `TestBuildFinalReportDraft_RequiresNotificationAnchor` | Ensures Art. 23(6) anchor rule is preserved (no notified_at => error). |
| `TestDraftJSONFixture_RoundTrip` | Ensures fixture shape is stable and machine-readable. |
| `TestNoCRASRPCoupling` (static/doc test optional) | Guards against accidental reuse of CRA SRP schema in NIS2 template package. |

## Implementation notes / risks

- **Clock anchor correctness is already good.** Keep `AwarenessAt` as Art. 23 anchor; never substitute `DetectedAt`.
- **Trust service provider profile exists.** Adapter must carry policy version/entity class because reporting windows differ (Art. 23(3)).
- **Cross-regime confusion risk.** CRA Art. 14 and NIS2 Art. 23 share evidence concepts but different obligations, deadlines, and recipients. Keep types/packages separate.
- **No ENISA submission claim.** Reporting channels are CSIRT/competent authority/national entry points; ENISA SRP is CRA-specific in this codebase.
- **Annex verification gate.** Before any "supported template" claim, record annex artifact hash and map every field.

## Next concrete step

Fetch and hash the two draft annex/template PDFs from initiative 19595, then replace `UnknownAnnexFields` placeholders with a verified field catalog under a new adapter version.
