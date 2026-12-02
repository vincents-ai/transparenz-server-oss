# Gap Analysis: NIS2 Case Study Artifacts vs Transparenz Evidence Model

**Status:** Non-binding engineering evaluation  
**Date:** 2026-12-02  
**Tasks:** `ff132c60-24db-4179-806b-6aa1b6cee0da` (P1), context for `e18b5e13-6070-48fa-8d71-7dd5af30bda2` (P2)  
**Primary source:** Ricardo Galvão, Miguel Coelho, João R. Campos, *Complying with Cybersecurity Legislation: NIS2 Challenges and Industry Case Study*, arXiv:2611.30732 [cs.CR], 23 Nov 2026, CC BY 4.0, <https://arxiv.org/abs/2611.30732>.

## Caveats

- The paper is a **preprint**, based on a **single-enterprise case study** (Celbi/Altri). It is not authoritative regulatory guidance, not ENISA guidance, and not a conformity assessment.
- This document compares the paper's 13 reusable artifacts against Transparenz's current evidence/compliance model as observed in this repository. It does **not** conclude legal compliance or non-compliance with NIS2.
- Transparenz is primarily a CRA/NIS2 compliance reporting and evidence platform; it is not a full ISMS/GRC suite. Gaps below distinguish "outside current product scope" from "missing evidence linkage".

## Paper summary

The paper applies a 5-stage methodology (Directive Study, Company Scope, NIS2 Provisions Mapping, Focus Areas, Artifacts Development) to operationalize NIS2 in one large EU manufacturing enterprise. It produces 13 artifacts:

| ID | Artifact | Category |
|---|---|---|
| 1 | NIS2 Definitions | Considerations |
| 2 | Zero Trust Principle and Security Model | Measures |
| 3 | Device Configuration | Measures |
| 4.1 | Security in Software Development Life Cycle | Measures |
| 4.2 | Secure SDLC and the Organization | Measures |
| 4.3 | Resources – OWASP Mapping | Measures |
| 4.4 | Resources – NIST Secure Software Development Framework (SSDF) | Measures |
| 4.5 | Resources – Additional Secure Development Materials/Sources | Measures |
| 5 | Awareness and Training | Measures |
| 6.1 | NIS2 considerations regarding Supply Chain and Third Parties | Supply Chain / Third Parties |
| 6.2 | ICT/OT supply chain's suppliers and providers Type | Supply Chain / Third Parties |
| 6.3 | Supply Chain Cybersecurity Good Practices | Supply Chain / Third Parties |
| 7 | Reporting Obligations, Vulnerability Disclosure and Information Sharing | Reporting |

The brief specifically asks to compare secure-SDLC, supplier-risk, and reporting artifacts with Transparenz's existing evidence model.

## Transparenz evidence/compliance model (observed)

### Regulatory provenance and schema model (`pkg/regulatory`)

- `pkg/regulatory/registry.go` — versioned `Source` registry with authority classes (`LAW`, `DELEGATED_ACT`, `IMPLEMENTING_ACT`, `COMMISSION_GUIDANCE`, `ENISA_OPERATIONAL_GUIDANCE`, `STANDARD`, `NATIONAL_GUIDANCE`, `TRANSPARENZ_INTERPRETATION`), immutable source hashes, supersession chains, and obligation-to-source mapping. Binding vs non-binding authority is enforced.
- `pkg/regulatory/source_artifact.go`, `corpus_sources_retained.go` — retained source artifacts with content hashes; distinguishes retained bytes from label-derived hashes.
- `pkg/regulatory/schema.go` — machine-readable reporting schema/field validation (ENISA SRP glossary fields, stage/event-class requirements, format/length checks).
- `pkg/regulatory/srp/*` — SRP facts/build/receiver/digest support for submission packages.

### Shared technical evidence layer (`pkg/regulatory/evidence`)

- `Observation` is regime-neutral: `Kind` (`active_exploitation`, `severe_incident`, `vulnerability`, `compromise`, `control_failure`), `Origin`, `Certainty`, `ObservedAt`, `RecordedAt`, `Artefact` (required), `Subjects` (product/entity, required), `Related` references.
- `Amendment` retains before/after corrections with reason/actor/time.
- `ObligationLink` maps one observation to a regime obligation (`CRA`/`NIS2`) with optional awareness anchor, authority, and rationale.
- `Bundle` groups observation + amendments + links; supports cross-regime evidence.
- Deliberately excludes deadlines, workflow state, and reportability determinations — those belong to regime engines.

### CRA reporting engine (`pkg/regulatory/cra`)

- `Report` models an Article 14 reporting cycle with awareness provenance, exploitation evidence, submissions, PEC, coordinator, filing facts, decision log, and state transitions.
- `deadline.go` computes awareness/mitigation/notification-anchored deadlines; no CVSS/feed/scan-time substitution.
- `exposure.go`, `coordinator.go`, `pec.go`, `filing_facts.go` cover exposure assessment, coordinator selection, PEC claims, and filing facts.

### Operational compliance records (`pkg/models`, repos/services)

- `VulnerabilityDisclosure` — coordinated disclosure record (status, reporter/coordinator, fix commit/version, disclosure dates, CVE assignment). Table: `compliance.vulnerability_disclosures`.
- `VexStatement` / `VexPublication` — VEX lifecycle records (`justification`, `impact_statement`, `confidence`, `valid_until`, `status`).
- `EnisaSubmission` / CSAF models/services — CSAF generation and submission tracking.
- Audit trail — Ed25519-signed hash chain, `GET /api/audit/verify` (see `transparenz-server-oss/README.md` for guarantees/limits).
- Scan freshness — `GET /api/sboms/freshness`.

### Adjacent ecosystem signals

- `transparenz-server/docs/sdlc/` contains secure-development, vulnerability-handling, incident-response, release-process, configuration-management docs (commercial/server repo docs; useful as process artifacts but not runtime evidence objects in OSS regulatory package).
- `enrichment-engine` provides GRC control mapping across many providers (including NIS2, EU CRA, ISO27001, NIST CSF/OSCAL, CMMC, etc.). It maps CVEs/CWEs/CPEs to controls; it is not a document/evidence management system for organizational procedures.

## Artifact-by-artifact gap analysis

| Paper artifact | Transparenz current capability | Gap / assessment | Priority |
|---|---|---|---|
| **1. NIS2 Definitions** | Regulatory registry has authority/source/obligation schema; SRP glossary and CRA corpus are versioned. No general NIS2 term-definition catalog as first-class evidence. | **Gap (low, non-blocking).** A term-definition catalog could be useful for operator UX/docs, but not required by evidence model. Prefer linking to authoritative retained sources rather than maintaining a parallel glossary. | Low |
| **2. Zero Trust Principle and Security Model** | No Zero Trust control model, policy objects, or IAM/ZTNA evidence schema. Enrichment-engine has IAM-related providers but not a ZT implementation evidence trail in Transparenz OSS. | **Out of scope / external evidence gap.** Transparenz can consume/link evidence artefacts (policies, assessments, configs) as `Observation`/`Related` references, but has no native ZT domain model. If needed, represent as evidence artefacts with obligation links, not bespoke ZT workflow. | Medium |
| **3. Device Configuration** | No device benchmark/configuration compliance model. Scan freshness/SBOM/vulnerability scanning exist for software components, not CIS-benchmark-style device posture. | **Out of scope.** Could be ingested as external assessment artefacts; native support would require new domain model and connectors. | Low |
| **4.1-4.5 Secure SDLC / OWASP / NIST SSDF** | Process docs exist in `transparenz-server/docs/sdlc/*` (secure development, vulnerability handling, release process). Enrichment-engine maps GRC controls; NIST CSF/OSCAL providers exist, but no explicit SSDF/OWASP SDLC artifact ingestion model in OSS regulatory evidence. No first-class "secure SDLC attestation" object linking practices to products/releases. | **Partial gap.** Strong process-documentation baseline exists, but evidence linkage is mostly documentary/manual. Missing: structured SDLC evidence records (e.g., secure coding training, threat model, SAST/DAST/SCA results, release approval, dependency review) linkable to product/SBOM/release and to NIS2/CRA obligations. | High |
| **5. Awareness and Training** | No training/awareness records, role-based training evidence, or competency tracking. | **Out of scope for current evidence core; gap for NIS2 organisational measures.** Can be represented as external artefact observations linked to NIS2 obligations; native schema would be a separate compliance module. | Medium |
| **6.1-6.3 Supply Chain and Third Parties** | SBOM ingestion/scanning, dependency/vulnerability tracking, VEX, CSAF, coordinated disclosure, CRA exposure mapping, and enrichment-engine GRC mappings provide strong technical supply-chain visibility. Missing supplier/third-party risk management artifacts: supplier register, criticality classification, contractual/security requirements, due diligence assessments, ICT/OT supplier type taxonomy, monitoring cadence. | **Material gap.** Transparenz covers *software component* supply chain well; it does not model *supplier/third-party governance* artifacts described by paper 6.1-6.3. Need evidence objects or external-artifact linkage for supplier assessments, contracts, SLAs, third-party access reviews, and critical supplier dependencies. | High |
| **7. Reporting Obligations, Vulnerability Disclosure and Information Sharing** | Strong coverage: CRA Art. 14 report workflow, awareness anchors, deadlines, PEC, coordinator, SRP schema validation, submission records, vulnerability disclosure model, CSAF/VEX, audit hash chain. NIS2 Art. 23 is represented conceptually in shared evidence layer (`RegimeNIS2`, obligation links) but full NIS2 incident-reporting workflow parity is less explicit than CRA Art. 14. | **Partial gap.** CRA reporting/disclosure is mature; NIS2-specific reporting workflow (early warning/notification/final report semantics, significant incident criteria, CSIRT/competent authority routing, voluntary information sharing) needs explicit parity assessment and evidence mappings. Disclosure records exist but should be linkable to cross-regime `ObligationLink` bundles. | High |

## Cross-cutting gaps

1. **Organizational measure evidence is under-modeled.** The shared evidence layer can store observations/artefacts, but there are no first-class schemas for training, ZT posture, device hardening, supplier assessments, or SDLC attestations. This is acceptable if treated as external evidence, but requires clear conventions.
2. **NIS2 parity is conceptual, not complete.** `evidence.RegimeNIS2` exists, but CRA has a rich workflow engine; NIS2 does not have equivalent first-class report lifecycle objects in `pkg/regulatory`.
3. **Supplier governance vs software composition gap.** SBOM/VEX/CSAF/disclosure cover product/component risk. Paper artifacts 6.1-6.3 emphasize supplier/service-provider governance, contracts, and criticality — currently outside core data model.
4. **Secure SDLC evidence linkage gap.** SDLC docs exist, but evidence is not systematically attached to releases/products/SBOMs as verifiable artifacts.
5. **External dependency tracking is needed for conformity assessment planning.** CRA conformity-assessment availability (notified bodies/DAkkS/NANDO) is an external dependency distinct from reporting workflows; P2 adds a lightweight tracker in `pkg/regulatory/external_dependency.go`.

## Recommendations (non-binding)

| Recommendation | Rationale | Suggested Transparenz location |
|---|---|---|
| Add a lightweight "organizational evidence artefact" convention/profile on top of `pkg/regulatory/evidence.Observation` | Reuse existing regime-neutral evidence layer for SDLC/supplier/training artefacts without building full GRC modules immediately. | `pkg/regulatory/evidence` conventions + docs |
| Define NIS2 incident-reporting workflow parity map against CRA engine | Avoid implying NIS2 parity where only CRA Art. 14 is fully modeled. | `pkg/regulatory/nis2` (future) or design doc in `docs/` |
| Add supplier/third-party risk evidence schema or external-artifact mapping guide | Close paper 6.1-6.3 gap; connect supplier assessments to affected products/services. | `pkg/regulatory` design note; possible `pkg/models` extension later |
| Link disclosure/VEX/CSAF records to evidence `Bundle`/`ObligationLink` | Make cross-regime reporting/audit trails queryable as shared evidence. | `pkg/regulatory/evidence` integration layer |
| Keep external conformity-assessment dependency snapshots versioned and verification-marked | NANDO/DAkkS availability changes; stale snapshots are dangerous. | `pkg/regulatory/external_dependency.go` + periodic review task |

## Evidence examined

- `transparenz-server-oss/README.md`
- `transparenz-server-oss/pkg/regulatory/registry.go`
- `transparenz-server-oss/pkg/regulatory/schema.go`
- `transparenz-server-oss/pkg/regulatory/source_artifact.go`
- `transparenz-server-oss/pkg/regulatory/corpus_sources_retained.go`
- `transparenz-server-oss/pkg/regulatory/evidence/evidence.go`
- `transparenz-server-oss/pkg/regulatory/cra/report.go`
- `transparenz-server-oss/pkg/regulatory/cra/deadline.go`
- `transparenz-server-oss/pkg/models/vulnerability_disclosure.go`
- `transparenz-server-oss/pkg/models/vex_statement.go`
- `transparenz-server/docs/sdlc/secure-development.md`
- `transparenz-server/docs/sdlc/vulnerability-handling.md`
- `enrichment-engine/README.md` and provider layout
- arXiv:2611.30732 abstract/HTML metadata and artifact table (preprint)
