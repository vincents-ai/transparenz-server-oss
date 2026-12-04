# NIS2 Incident Reporting Template Mapping (Draft Implementing Act)

**Status:** Non-binding engineering mapping / adapter plan (DRAFT — extracted from draft annex, not adopted)
**Date:** 2026-12-04 (follow-up extraction)
**Task:** `ca77aa30-e910-4108-893e-1bfc213fa200` (WP3, parent `6d06a983-7c26-4c8a-89b6-55093988aa0d`)
**Audience:** Transparenz engineers implementing NIS2 Art. 23 reporting and template export

## Caveats (read first)

- This document is **not legal guidance** and **not a conformity assessment**.
- The Commission draft implementing act referenced below is a **draft**. The annex/template fields were **extracted from the draft annex PDF** on 2026-12-04 for engineering planning, but they are **not final** until adopted and published in the Official Journal. Do not treat this mapping as a complete or authoritative field list.
- The Have Your Say page is a JavaScript SPA, but the BRP API endpoint (`brpapi/groupInitiatives/19595?language=EN`) returned attachment metadata and the annex PDF was downloaded via the public download endpoint. Extraction was performed with `pdftotext` (poppler-utils) on the downloaded PDF; field catalog below reflects that text extraction and should be re-verified against the adopted/published annex.
- NIS2 reporting is filed through the relevant CSIRT/competent authority / national single entry point channel as required by Member State implementation. Do not describe submission as going "to ENISA".
- This mapping **must not** be used to modify CRA SRP schema/corpus files (`pkg/regulatory/*SRP*`, `*CRA*` corpus/schema). NIS2 incident templates and CRA Art. 14 SRP are different reporting regimes.

## Source (verified download evidence)

| Item | Value |
|---|---|
| Commission initiative | Cybersecurity - common incident reporting templates under the NIS2 Directive |
| Have Your Say initiative ID | 19595 |
| URL | https://ec.europa.eu/info/law/better-regulation/have-your-say/initiatives/19595-Cybersecurity-common-incident-reporting-templates-under-the-NIS2-Directive_en |
| BRP API metadata | https://ec.europa.eu/info/law/better-regulation/brpapi/groupInitiatives/19595?language=EN |
| Feedback window (task-provided / API) | 2026-11-24 to 2026-12-22 (endDate 2026/12/22 23:59:59 in API) |
| Planned adoption (task-provided) | Q4 2026 |
| Legal basis (draft text) | Commission Implementing Regulation laying down rules for the application of Directive (EU) 2022/2555 (NIS2) further specifying the type of information, the format and the procedure of a notification submitted pursuant to Article 23(1) of that Directive |
| Draft act attachment | documentId `090166e537694453`, Ares(2026)10961481, `PART-2026-1063608V3.pdf`, 5 pages, 392816 bytes, sha256 `bb347148da928c97901bbfa3c51e5a6ee8c9447d9a5765a2dd8d01310fcd0a60` |
| Draft annex attachment | documentId `090166e537694454`, Ares(2026)10961481, `PART-2026-1063609V3.pdf`, 11 pages, 692934 bytes, sha256 `3a387c43ed3836eda25d9ce34408a3d33183e90c4ad56cae337b1ecbe74dfac2` |
| Download endpoint used | `https://ec.europa.eu/info/law/better-regulation/api/download/{documentId}` (public) |
| Extraction method | `pdftotext -layout` (poppler-utils) on 2026-12-04; text saved to `/tmp/opencode/nis2/annex.txt` during extraction |

## Confirmed baseline: NIS2 Art. 23 (Directive)

The existing Transparenz NIS2 engine (`transparenz-server/internal/nis2/`) already models the Art. 23 timeline and awareness anchor. The draft templates structure the information required by Art. 23 into common fields.

| Stage | Directive anchor (confirm exact adopted text) | Existing Transparenz model | Deadline source |
|---|---|---|---|
| Early warning | Art. 23(1): within 24h of becoming aware; indicate suspected unlawful/malicious acts and cross-border impact (confirm exact wording). | `IncidentDeadline.Stage=early_warning`, `Incident.AwarenessAt` anchor, `PolicyProfile.EarlyWarningWindow=24h`. | `internal/nis2/policy.go`, `calculator.go` |
| Early warning update / CSIRT request | Art. 23(2): CSIRT may request initial assessment (impact, technical characteristics). | No explicit "update requested" field; `Incident.CsirtReference` stores case id. | Gap (adapter field). |
| Incident notification | Art. 23(4): within 72h of awareness; update early warning info, initial severity/impact assessment, indicators of compromise where available (confirm exact subparagraphs). | `IncidentDeadline.Stage=notification`, `PolicyProfile.NotificationWindow=72h` (24h for trust service provider Art. 23(3)). | `internal/nis2/policy.go` |
| Intermediate/progress report | Art. 23(5)/(7): relevant status updates/progress reports on CSIRT request or when ongoing at final report time (confirm). | No explicit intermediate-report stage. | Gap. **No separate intermediate template in draft annex (only 3 parts).** |
| Final report | Art. 23(6): within 1 month of notification submission (calendar month); detailed description, type of threat/root cause, ongoing/applied mitigation, cross-border impact (confirm exact subparagraphs). | `IncidentDeadline.Stage=final_report`, anchored to `Incident.NotifiedAt`, `FinalReportMonths=1` calendar month. | `internal/nis2/calculator.go` |

## Draft annex structure (extracted)

Annex I defines **three** templates (no separate intermediate/progress template):

| Annex I part | Template | Fields (extracted) |
|---|---|---|
| Part 1 | Significant incident early warning template | A.1-A.26 |
| Part 2 | Significant incident notification template | A.1-A.26, B.1-B.2 |
| Part 3 | Significant incident final report template | A.1-A.26, B.1-B.2, C.1-C.5 |

Annex II provides the data glossary/instructions with mandatory-per-stage, field type, and allowed values. Key observations:
- `A.1 Notification type` choices: `early warning`, `incident report`, `final report` (no `intermediate`).
- `A.13` is labeled "Date and time at which the incident was detected" but described as "Date and time at which the entity became aware of the significant incident" — this matches Art.23 awareness anchor semantics (confirm in adopted text). Our model must keep `AwarenessAt` as the clock anchor; do not confuse with internal detection/logging time.
- `A.16` includes "None" and "Other (specify)" plus significance criteria (users affected, duration, geographic spread, financial loss, etc.).
- `A.18` includes `Uncertain`; `A.20` includes `Uncertain`.
- `B.2` is mandatory for notification but "No" for final report in Annex II table (extracted); verify in adopted text.
- `C.1/C.2` provide a root-cause taxonomy (cyber attacks / system failures / human error / third-party / physical-environmental, with subcategories).
- `C.5` asks for exploited vulnerability ID (EUVD ID or CVE ID) or description; `N/A` if not cyber-related.
- `A.26` European Business Wallet details is present in draft (future-facing); not modeled.

## Extracted field catalog (draft, non-binding)

Legend: **EW**=Early warning, **N**=Incident notification, **F**=Final report. Mandatory flags are from Annex II extraction (`Yes`/`No`/`Yes, where available`/`Yes, if visible/applicable`).

| Code | Field name (draft) | EW | N | F | Type / notes (extracted) |
|---|---|---:|---:|---:|---|
| A.1 | Notification type | Yes | Yes | Yes | Choice: early warning / incident report / final report |
| A.2 | Incident reference code provided by the competent authority | No | Yes, where available | Yes | Alphanumeric |
| A.3 | Reporting date and time | Yes | Yes | Yes | YYYY-MM-DDThh:mmZ (auto-filled) |
| A.4 | Incident reference code assigned by the affected entity | No | No | No | Alphanumeric |
| A.5 | Name of the entity affected | Yes | No | No | Alphanumeric |
| A.6 | Entity type | Yes | No | No | Choice: essential / important |
| A.7 | Primary contact person’s name and surname | Yes | No | No | Alphanumeric |
| A.8 | Primary contact person’s email | Yes | No | No | Alphanumeric |
| A.9 | Primary contact person’s telephone | Yes | No | No | Alphanumeric (international prefix) |
| A.10 | Second contact person’s name and surname | No | No | No | Alphanumeric |
| A.11 | Second contact person’s email | No | No | No | Alphanumeric |
| A.12 | Second contact person’s telephone | No | No | No | Alphanumeric |
| A.13 | Date and time at which the incident was detected | Yes | No | No | YYYY-MM-DDThh:mmZ; description = "became aware of the significant incident" (awareness semantics) |
| A.14 | Date and time at which the incident occurred | No | No | Yes | YYYY-MM-DDThh:mmZ |
| A.15 | Description of the incident | Yes | No | Yes | Alphanumeric; Annex II asks for causes/impacts/systems/third-party impacts; evolves over reports |
| A.16 | Criteria that make the incident significant | No | No | Yes | Choice (multiple): users affected, % users, duration, geographical spread, direct financial loss, material/non-material/reputational damage, trade secrets exfiltration, death/health risk, unauthorised access, None, Other |
| A.17 | Sectors impacted | Yes | No | No | Choice (multiple): NIS2 sectors + Other (specify) |
| A.18 | Cross-border impact | Yes | No | No | Choice: Yes affects >=2 MS / Yes affects 1 MS / No / Uncertain |
| A.19 | Cross-border impact - countries | Yes if visible | Yes if visible | Yes if visible | Choice (multiple): Member State/EFTA country names (conditionally visible) |
| A.20 | Incident caused by unlawful or malicious acts | Yes | No | No | Choice: Yes / No / Uncertain |
| A.21 | Support from national CSIRT required | No | No | No | Choice: Yes / No |
| A.22 | Description of support required | No | No | No | Alphanumeric, conditional on A.21=Yes |
| A.23 | Other national CSIRT or third country agency involvement | No | No | No | Choice: No / Yes notified / Yes notified and actively providing assistance |
| A.24 | Other national CSIRT or third country agency involvement - countries | Yes if visible | Yes if visible | Yes if visible | Choice (multiple) country names, conditional on A.23 |
| A.25 | Significant incident reclassification | No | Yes if applicable | No | Choice: Yes / Not applicable for this incident |
| A.26 | European Business Wallet details of the affected entity | No | No | No | Choice: Yes / Not applicable (draft includes EBW reference) |
| B.1 | Observed and expected severity and impact of the incident | No | Yes | Yes | Alphanumeric; assess impact on services, sector/nationally, upstream/downstream suppliers, same group |
| B.2 | Indicators of Compromise for this incident are available | No | Yes | No | Choice: Yes / No / Not applicable for this incident; IoC categories listed in Annex II |
| C.1 | Indication of the primary root cause category | No | No | Yes | Choice: cyber attacks / system failures and software bugs / human error and operational mistakes / third-party, service provider, supply chain and utility issues / physical and environmental issues |
| C.2 | Indication of the primary root cause sub-category | No | No | Yes | Choice (single) detailed taxonomy linked to C.1 (see Annex II) |
| C.3 | Date and time at which the incident was resolved | No | No | Yes | YYYY-MM-DDThh:mm:ss (note seconds in Annex II text) |
| C.4 | Description of any mitigation measures taken or planned to be taken to recover from the incident and prevent its re-occurrence | No | No | Yes | Alphanumeric |
| C.5 | Exploited vulnerability, where applicable | No | No | No | Alphanumeric; EUVD/CVE ID or description; `N/A` if not cyber-related |

## Existing field mapping (confirmed model -> draft template fields)

| Draft field | Existing Transparenz field | Status | Notes |
|---|---|---|---|
| A.1 Notification type | (stage argument) | Derived | Map stage -> early warning/incident report/final report. |
| A.2 Competent authority incident reference | `Incident.CsirtReference` | Partial | We store one CSIRT reference; template distinguishes authority-assigned ref (A.2) from entity ref (A.4). Split/model explicitly. |
| A.3 Reporting date and time | — | Missing | Set at export/submission time; not stored as per-stage report timestamp. |
| A.4 Entity incident reference | — | Missing | Could use internal UUID but annex expects entity-assigned ref; add explicit field. |
| A.5 Name of entity affected | — | Missing | Org legal name/contact not in NIS2 incident model. |
| A.6 Entity type (essential/important) | `Incident.EntityClass` | Partial | Internal values (`essential`, `trust_service_provider`) do not map 1:1 to essential/important; needs explicit mapping. |
| A.7-A.12 Contact persons | — | Missing | No contact model. |
| A.13 Date/time incident detected (awareness semantics) | `Incident.AwarenessAt` | Present (semantic care) | Annex II description says "became aware of the significant incident" — aligns with awareness anchor. Keep `DetectedAt` separate/internal. |
| A.14 Date/time incident occurred | — | Missing | Add occurred_at; distinct from awareness/detected. |
| A.15 Description | `Incident.Description` | Present (partial) | Free text exists; Annex II expects evolving structured content. |
| A.16 Significance criteria | — | Missing | Must not infer from CVSS; capture explicit criteria. |
| A.17 Sectors impacted | — | Missing | Multi-select NIS2 sector taxonomy. |
| A.18/A.19 Cross-border impact | — | Missing | Structured boolean/enum + country list. |
| A.20 Unlawful/malicious acts | — | Missing | Yes/No/Uncertain. |
| A.21/A.22 CSIRT support requested | — | Missing | Add support request + description. |
| A.23/A.24 Other CSIRT/third country involvement | — | Missing | Structured involvement + countries. |
| A.25 Reclassification | — | Missing | Significant -> non-significant flag. |
| A.26 European Business Wallet | — | Missing | Future-facing; low priority but present in draft. |
| B.1 Observed/expected severity and impact | — | Missing | Structured impact narrative (services/sector/suppliers/group). |
| B.2 Indicators of compromise available | — | Missing | Yes/No/Not applicable; IoC material handled separately. |
| C.1/C.2 Root cause category/subcategory | — | Missing | Taxonomy from Annex II. |
| C.3 Incident resolved time | — | Missing | Distinct from closed_at. |
| C.4 Mitigation measures | — | Missing | Free text / structured actions. |
| C.5 Exploited vulnerability | — | Missing | EUVD/CVE ID or description; can link to existing vuln records but must be explicit. |
| Policy/audit metadata | `Incident.PolicyVersion`, awareness audit fields, deadlines | Present (internal) | Keep in export metadata; not draft template fields. |

## Adapter plan (updated)

1. **Keep regime separation.** NIS2 template adapters live in `pkg/regulatory/nis2draft` (or a future non-CRA package); no edits to `pkg/regulatory/*SRP*` or CRA corpus.
2. **Versioned adapter.** Keep `v0` as extracted-draft scaffold. When act is adopted, add `v1` with adopted field catalog and legal references; do not silently mutate semantics.
3. **Fail closed.** Export/validation fails when required confirmed fields are missing. Draft-extracted fields not yet modeled must be reported explicitly (not silently omitted).
4. **Model gaps explicitly.** Add new incident fields only via migration with clear semantics (occurred_at, authority_ref, entity_ref, significance criteria, cross-border, unlawful/malicious, root cause, mitigation, resolved_at, IoC availability, etc.).
5. **No ENISA submission claim.** Reporting channels are CSIRT/competent authority/national entry points.
6. **Re-verify on adoption.** Before any "supported template" claim, diff extracted draft catalog against adopted Official Journal annex and record new hash.

## Test scaffold plan (implemented/updated)

| Test | Purpose |
|---|---|
| `TestBuildEarlyWarningDraft_ContainsConfirmedFields` | Ensures awareness anchor, incident id, stage, version are emitted. |
| `TestBuildDraft_ReportsUnknownAnnexFields` | Ensures scaffold is honest about unmodeled draft fields. |
| `TestBuildFinalReportDraft_RequiresNotificationAnchor` | Ensures Art. 23(6) anchor rule is preserved (no notified_at => error). |
| `TestDraftJSONFixture_RoundTrip` | Ensures fixture shape is stable and machine-readable. |
| `TestDraftAnnexCatalog_ContainsExtractedFields` | Ensures extracted A/B/C field catalog is present with expected stage coverage. |

## Next concrete step

When the implementing act is adopted/published, fetch the Official Journal annex, hash it, diff against this extracted draft catalog, and add a `v1` adapter with verified field IDs/types/enums and per-stage fixtures.
