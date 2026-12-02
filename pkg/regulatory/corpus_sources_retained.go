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

// ENISA SRP Glossary v1.7 web page, retained as served.
//
// This is the glossary page artifact, not a schema transcription. Schema
// transcription requires field-by-field verification; retaining the raw page
// preserves evidence without asserting a mapping.
//
//go:embed ENISA_SRP_GLOSSARY_v1.7_2026-11-27.html
var srpGlossaryV17PageRetained []byte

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

	// srpFAQDocument and version identify the ENISA FAQ page. Its own "Updated:"
	// line is the version, because ENISA does not version the page.
	srpFAQDocument = "ENISA SRP FAQ"
	srpFAQURL      = "https://www.enisa.europa.eu/topics/product-security/vulnerability-services/eu-incident-response-and-cyber-crisis-management/single-reporting-platform-srp/frequently-asked-questions"

	srpARManualDocument = "ENISA SRP AR User Manual"
	srpARManualVersion  = "2026-09-17-pdf-v1.1-observed"
	srpARManualURL      = "https://www.enisa.europa.eu/sites/default/files/2026-09/CRA%20SRP%20--%20AR%20User%20Manual.pdf"

	srpGlossaryPageDocument = "ENISA SRP Glossary web page"
	srpGlossaryV17Version   = "1.7"
	srpGlossaryPageURL      = "https://www.enisa.europa.eu/topics/product-security/single-reporting-platform-srp/cra-srp-glossary2"
)

var (
	// commissionGuidancePublished is the document's own date, from its first page.
	commissionGuidancePublished = time.Date(2026, 7, 27, 0, 0, 0, 0, time.UTC)
	// commissionGuidanceRetrieved is when these bytes were fetched.
	commissionGuidanceRetrieved = time.Date(2026, 10, 26, 0, 0, 0, 0, time.UTC)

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

	// srpGlossaryV17Published is the page's own "Last update" date.
	srpGlossaryV17Published = time.Date(2026, 11, 27, 0, 0, 0, 0, time.UTC)
	// srpGlossaryV17Retrieved is when these bytes were fetched.
	srpGlossaryV17Retrieved = time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
)

// CommissionGuidanceArtifact returns the retained guidance as evidence.
func CommissionGuidanceArtifact() SourceArtifact {
	return NewSourceArtifact(
		commissionGuidanceDocument, commissionGuidanceVersion, commissionGuidanceURL,
		commissionGuidanceRetrieved, commissionGuidanceRetained, "",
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

// SRPARUserManualArtifact returns the retained AR User Manual as evidence.
func SRPARUserManualArtifact() SourceArtifact {
	return NewSourceArtifact(
		srpARManualDocument, srpARManualVersion, srpARManualURL,
		srpARManualRetrieved, srpARManualRetained, "",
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

// CRAGuidanceText and SRPFAQ*Text expose retained bytes so tests can check
// what the product says about them.
func CRAGuidanceText() []byte        { return commissionGuidanceRetained }
func SRPFAQ20261015Text() []byte     { return srpFAQ20261015Retained }
func SRPFAQ20261117Text() []byte     { return srpFAQ20261117Retained }
func SRPFAQText() []byte             { return srpFAQ20261117Retained }
func SRPARUserManualText() []byte    { return srpARManualRetained }
func SRPGlossaryV17PageText() []byte { return srpGlossaryV17PageRetained }
