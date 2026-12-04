// SPDX-FileCopyrightText: 2026 Vincent Palmer
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of Transparenz, an open-source CRA compliance server.
// It is licensed under the GNU Affero General Public License v3.0; see LICENSE.

package regulatory

import (
	_ "embed"
	"time"
)

// The remaining regulatory sources, retained.
//
// Every source the Article 14 obligation cites is now either retained text that
// ships with the binary or an explicitly labelled label-derived hash. The
// distinction mattered: a label hash identifies a title and a version and
// nothing more, so an assertion resting on it cannot be checked by anyone.
//
// Two of the three headings below were also WRONG about the documents they named,
// which only became visible when the documents were fetched:
//
//   - The Commission source called itself "Commission Guidance on CRA Article 14
//     reporting", dated 2026-07-01. There is no such document. C(2026) 5252 final
//     of 27 July 2026 is a Communication to the Commission approving draft
//     Commission guidance on the application of the CRA as a whole; Article 14
//     reporting is subsection 5.3 of its annex. A product that misnames its own
//     guidance invites a customer to cite a document that does not exist.
//   - The SRP FAQ was dated 2026-09-17. The published page says "Updated: 15
//     October 2026".

// Commission guidance, retained as published.
//
//go:embed COMMISSION_GUIDANCE_C2026_5252_ANNEX.pdf
var commissionGuidanceRetained []byte

// OJ publication provenance for the same CRA guidance line.
//
// C(2026) 5252 final annex is the retained guidance artifact. The Commission
// guidance was also published in the Official Journal as C/2026/6013 (C series,
// 2026-11-17). This retained note links that publication provenance only; it
// carries no guidance text and creates no obligation or reporting meaning.
//
//go:embed COMMISSION_GUIDANCE_C2026_5252_OJ_C_2026_6013_PROVENANCE.txt
var commissionGuidanceOJC20266013Provenance []byte

// ENISA SRP FAQ, retained as served.
//
// Platform-vs-glossary distinction: ENISA publishes the Single Reporting
// Platform (SRP) as software/documentation with its own release cadence, while
// the SRP Glossary is a separate schema/data-field document with its own
// version numbers (v1.3, v1.4, v1.6, v1.7...). Do not conflate "SRP platform
// v1.x" with "SRP Glossary v1.x". Platform release notes/status may change
// routing or interface behavior without changing the glossary schema, and vice
// versa.
//
// The FAQ is retained as historical evidence. Old artifacts are never
// overwritten; when ENISA updates the page, a new dated artifact is added and
// registered alongside the old one.
//
//go:embed ENISA_SRP_FAQ_2026-10-15.html
var srpFAQ20261015Retained []byte

//go:embed ENISA_SRP_FAQ_2026-11-17.html
var srpFAQ20261117Retained []byte

// ENISA SRP Assigned Representative User Manual, retained as published.
//
// The ENISA SRP page links this manual as current AR guidance. The brief that
// prompted this retention noted the manual was "still identified as v1.3"; the
// PDF fetched on 2026-12-02 contains "Version: 1.1" in its document history.
// We retain the bytes and hash as evidence and record the ambiguity rather than
// guessing which label is authoritative.
//
//go:embed ENISA_SRP_AR_USER_MANUAL_2026-09.pdf
var srpARManualRetained []byte

// ENISA SRP Assigned Representative User Manual v1.4 (November 2026), retained
// as published.
//
// ENISA's SRP page linked the AR User Manual as v1.4 (Nov 2026). The retained
// PDF cover/title pages state "AR User Manual V1.4" / "Version: 1.4" and
// "NOVEMBER 2026", but internal page headers show "Version: 1.3". We retain the
// bytes and hash as evidence and record the observed ambiguity rather than
// guessing which label is authoritative. Old artifacts are never overwritten.
//
//go:embed ENISA_SRP_AR_USER_MANUAL_2026-11-v1.4.pdf
var srpARManualV14Retained []byte

// ENISA SRP Glossary v1.7 web page, retained as served.
//
// This is the glossary page artifact, not a schema transcription. Schema
// transcription requires field-by-field verification; retaining the raw page
// preserves evidence without asserting a mapping.
//
//go:embed ENISA_SRP_GLOSSARY_v1.7_2026-11-27.html
var srpGlossaryV17PageRetained []byte

// ENISA SRP platform v1.5 upgrade notice (2026-12-01), retained as a
// provenance/observation note.
//
// This is evidence of an observed platform-page/manual-page status change, not a
// schema transcription and not a manual PDF. The AR manual page stated "v1.5"
// while linking to the already-retained v1.4 PDF URL; we record the ambiguity
// rather than claiming a new manual version was published as a new PDF.
//
//go:embed ENISA_SRP_PLATFORM_V1_5_2026-12-01_PROVENANCE.txt
var srpPlatformV15Provenance []byte

const (
	// commissionGuidanceDocument is the title the Commission publishes. It is a
	// guidance document on the CRA as a whole; the Article 14 reporting material
	// this product implements is subsection 5.3 of the annex.
	commissionGuidanceDocument = "Commission guidance on the application of Regulation (EU) 2024/2847 (CRA)"

	// commissionGuidanceVersion is the act number, with the annex named because
	// the guidance IS the annex. The covering Communication C(2026) 5252 final is
	// the Commission's internal approval of it and carries almost no text of its
	// own, which is why retaining the annex rather than the Communication is the
	// right artifact.
	commissionGuidanceVersion = "C(2026) 5252 final, Annex"

	// commissionGuidanceURL is the download the Commission's own library page
	// offers for the annex.
	commissionGuidanceURL = "https://ec.europa.eu/newsroom/dae/redirection/document/131456"

	// commissionGuidanceOJPublicationDocument identifies the Official Journal
	// publication of the same Commission CRA guidance line. This is provenance
	// metadata only; the retained guidance text remains the C(2026) 5252 annex.
	commissionGuidanceOJPublicationDocument = "Commission guidance on the application of the Cyber Resilience Act (OJ publication)"
	commissionGuidanceOJPublicationVersion  = "C/2026/6013"
	commissionGuidanceOJPublicationURL      = "https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=OJ:C_2026006013"

	// srpFAQDocument and version identify the ENISA FAQ page. Its own "Updated:"
	// line is the version, because ENISA does not version the page.
	srpFAQDocument = "ENISA SRP FAQ"
	srpFAQURL      = "https://www.enisa.europa.eu/topics/product-security/vulnerability-services/eu-incident-response-and-cyber-crisis-management/single-reporting-platform-srp/frequently-asked-questions"

	srpARManualDocument = "ENISA SRP AR User Manual"
	srpARManualVersion  = "2026-09-17-pdf-v1.1-observed"
	srpARManualURL      = "https://www.enisa.europa.eu/sites/default/files/2026-09/CRA%20SRP%20--%20AR%20User%20Manual.pdf"

	srpARManualV14Version = "2026-11-17-pdf-v1.4-observed"
	srpARManualV14URL     = "https://www.enisa.europa.eu/sites/default/files/2026-11/SRP%20-%20User%20Manual%20-%20ARs%20v1.4.pdf"

	srpGlossaryPageDocument = "ENISA SRP Glossary web page"
	srpGlossaryV17Version   = "1.7"
	srpGlossaryPageURL      = "https://www.enisa.europa.eu/topics/product-security/single-reporting-platform-srp/cra-srp-glossary2"

	srpPlatformDocument   = "ENISA CRA Single Reporting Platform (SRP) platform"
	srpPlatformV15Version = "v1.5-2026-12-01-upgrade-notice"
	srpPlatformPageURL    = "https://www.enisa.europa.eu/topics/product-security/vulnerability-services/eu-incident-response-and-cyber-crisis-management/single-reporting-platform-srp"
)

var (
	// commissionGuidancePublished is the document's own date, from its first page.
	commissionGuidancePublished = time.Date(2026, 7, 27, 0, 0, 0, 0, time.UTC)
	// commissionGuidanceRetrieved is when these bytes were fetched.
	commissionGuidanceRetrieved = time.Date(2026, 10, 26, 0, 0, 0, 0, time.UTC)

	// commissionGuidanceOJPublished is the OJ C series publication date for the
	// same CRA guidance line (C/2026/6013).
	commissionGuidanceOJPublished = time.Date(2026, 11, 17, 0, 0, 0, 0, time.UTC)
	// commissionGuidanceOJProvenanceRecorded is when this provenance link was
	// recorded. The retained bytes are a provenance note (not the OJ document):
	// EUR-Lex serves OJ content behind a WAF challenge in automated contexts, so
	// we retain a verifiable link record rather than claiming to have retained the
	// OJ page/PDF.
	commissionGuidanceOJProvenanceRecorded = time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)

	// srpFAQ20261015Updated is the page's own "Updated:" date for the 2026-10-15
	// retained snapshot.
	srpFAQ20261015Updated = time.Date(2026, 10, 15, 0, 0, 0, 0, time.UTC)
	// srpFAQ20261015Retrieved is when these bytes were fetched.
	srpFAQ20261015Retrieved = time.Date(2026, 10, 26, 0, 0, 0, 0, time.UTC)

	// srpFAQ20261117Updated is the page's own "Updated:" date for the 2026-11-17
	// retained snapshot.
	srpFAQ20261117Updated = time.Date(2026, 11, 17, 0, 0, 0, 0, time.UTC)
	// srpFAQ20261117Retrieved is when these bytes were fetched.
	srpFAQ20261117Retrieved = time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)

	// srpARManualPublished is the file's last-modified date as served by ENISA.
	srpARManualPublished = time.Date(2026, 9, 17, 0, 0, 0, 0, time.UTC)
	// srpARManualRetrieved is when these bytes were fetched.
	srpARManualRetrieved = time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)

	// srpARManualV14Published is the PDF metadata CreationDate/ModDate (2026-11-17)
	// and matches the November 2026 cover label.
	srpARManualV14Published = time.Date(2026, 11, 17, 0, 0, 0, 0, time.UTC)
	// srpARManualV14Retrieved is when these bytes were fetched.
	srpARManualV14Retrieved = time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)

	// srpGlossaryV17Published is the page's own "Last update" date.
	srpGlossaryV17Published = time.Date(2026, 11, 27, 0, 0, 0, 0, time.UTC)
	// srpGlossaryV17Retrieved is when these bytes were fetched.
	srpGlossaryV17Retrieved = time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)

	// srpPlatformV15Published is the platform upgrade date stated on the ENISA
	// SRP page ("On 01 December 2026, the CRA SRP was upgraded to version 1.5").
	srpPlatformV15Published = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	// srpPlatformV15Observed is when this provenance/observation note was recorded.
	srpPlatformV15Observed = time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
)

// CommissionGuidanceArtifact returns the retained guidance as evidence.
func CommissionGuidanceArtifact() SourceArtifact {
	return NewSourceArtifact(
		commissionGuidanceDocument, commissionGuidanceVersion, commissionGuidanceURL,
		commissionGuidanceRetrieved, commissionGuidanceRetained, "",
	)
}

// CommissionGuidanceOJPublicationProvenanceArtifact returns the retained
// provenance note linking the C(2026) 5252 guidance line to its OJ publication
// (C/2026/6013). The retained bytes are a provenance link record, not OJ
// guidance text, and carry no legal meaning.
func CommissionGuidanceOJPublicationProvenanceArtifact() SourceArtifact {
	return NewSourceArtifact(
		commissionGuidanceOJPublicationDocument, commissionGuidanceOJPublicationVersion, commissionGuidanceOJPublicationURL,
		commissionGuidanceOJProvenanceRecorded, commissionGuidanceOJC20266013Provenance, "",
	)
}

// SRPFAQ20261015Artifact returns the retained FAQ page snapshot as evidence.
func SRPFAQ20261015Artifact() SourceArtifact {
	return NewSourceArtifact(
		srpFAQDocument, srpFAQ20261015Updated.Format("2006-01-02"), srpFAQURL,
		srpFAQ20261015Retrieved, srpFAQ20261015Retained, "",
	)
}

// SRPFAQ20261117Artifact returns the retained FAQ page snapshot as evidence.
func SRPFAQ20261117Artifact() SourceArtifact {
	return NewSourceArtifact(
		srpFAQDocument, srpFAQ20261117Updated.Format("2006-01-02"), srpFAQURL,
		srpFAQ20261117Retrieved, srpFAQ20261117Retained, "",
	)
}

// SRPFAQArtifact returns the latest retained FAQ page snapshot as evidence.
func SRPFAQArtifact() SourceArtifact { return SRPFAQ20261117Artifact() }

// SRPARUserManualArtifact returns the retained AR User Manual (2026-09, v1.1
// observed) as evidence. Kept for backward-compatible callers; the v1.4 manual
// is available as SRPARUserManualV14Artifact.
func SRPARUserManualArtifact() SourceArtifact {
	return NewSourceArtifact(
		srpARManualDocument, srpARManualVersion, srpARManualURL,
		srpARManualRetrieved, srpARManualRetained, "",
	)
}

// SRPARUserManualV14Artifact returns the retained AR User Manual v1.4 (November
// 2026 cover) as evidence. The cover states v1.4 but internal page headers show
// v1.3; the artifact retains bytes and records the observed ambiguity.
func SRPARUserManualV14Artifact() SourceArtifact {
	return NewSourceArtifact(
		srpARManualDocument, srpARManualV14Version, srpARManualV14URL,
		srpARManualV14Retrieved, srpARManualV14Retained, "",
	)
}

// SRPGlossaryV17PageArtifact returns the retained SRP Glossary v1.7 web page as
// evidence. It is a page artifact, not a schema transcription.
func SRPGlossaryV17PageArtifact() SourceArtifact {
	return NewSourceArtifact(
		srpGlossaryPageDocument, srpGlossaryV17Version, srpGlossaryPageURL,
		srpGlossaryV17Retrieved, srpGlossaryV17PageRetained, "",
	)
}

// SRPPlatformV15ProvenanceArtifact returns the retained provenance/observation
// note for the ENISA SRP platform v1.5 upgrade notice (2026-12-01). The retained
// bytes are a provenance note, not a schema/manual transcription, and carry no
// reporting-field meaning.
func SRPPlatformV15ProvenanceArtifact() SourceArtifact {
	return NewSourceArtifact(
		srpPlatformDocument, srpPlatformV15Version, srpPlatformPageURL,
		srpPlatformV15Observed, srpPlatformV15Provenance, "",
	)
}

// CRAGuidanceText and SRPFAQ*Text expose retained bytes so tests can check
// what the product says about them.
func CRAGuidanceText() []byte { return commissionGuidanceRetained }
func CommissionGuidanceOJC20266013ProvenanceText() []byte {
	return commissionGuidanceOJC20266013Provenance
}
func SRPFAQ20261015Text() []byte           { return srpFAQ20261015Retained }
func SRPFAQ20261117Text() []byte           { return srpFAQ20261117Retained }
func SRPFAQText() []byte                   { return srpFAQ20261117Retained }
func SRPARUserManualText() []byte          { return srpARManualRetained }
func SRPARUserManualV14Text() []byte       { return srpARManualV14Retained }
func SRPGlossaryV17PageText() []byte       { return srpGlossaryV17PageRetained }
func SRPPlatformV15ProvenanceText() []byte { return srpPlatformV15Provenance }
