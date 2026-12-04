// SPDX-FileCopyrightText: 2026 Vincent Palmer
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of Transparenz, an open-source CRA compliance server.
// It is licensed under the GNU Affero General Public License v3.0; see LICENSE.

package regulatory

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every source the Article 14 obligation cites is retained and reproducible.
//
// This is the end state of R02: a source either ships as text whose hash a reader
// can recompute, or says plainly that its hash identifies a title and nothing
// more. What is no longer acceptable is a source whose provenance cannot be
// stated either way.
func TestEveryObligationSourceIsRetainedOrSaysItIsNot(t *testing.T) {
	reg, _, err := BuildDefaultRegistry(time.Date(2026, 10, 26, 0, 0, 0, 0, time.UTC))
	require.NoError(t, err)

	o, ok := reg.Obligation(ObligationCRAArticle14Report)
	require.True(t, ok)

	cited := append([]string{o.SourceKey}, o.Guidance...)
	require.NotEmpty(t, cited)

	for _, key := range cited {
		src, ok := reg.SourceByKey(key)
		require.True(t, ok, "obligation cites unregistered source %s", key)
		switch src.ArtifactDerived {
		case ArtifactRetained:
			assert.True(t, src.IsVerifiable(),
				"%s claims retained provenance but its hash is not a content hash", key)
		case ArtifactLabelDerived:
			assert.False(t, src.IsVerifiable(),
				"%s is label-derived and must not claim otherwise", key)
		default:
			t.Errorf("%s has ArtifactDerived=%q", key, src.ArtifactDerived)
		}
	}

	// The one source that is still label-derived must be the historical glossary
	// version, kept so reports filed against the old schemas stay explainable.
	// Anything else slipping back to a label hash is a regression.
	for _, key := range cited {
		src, _ := reg.SourceByKey(key)
		if src.ArtifactDerived != ArtifactLabelDerived {
			continue
		}
		assert.Equal(t, "1.3", src.Version,
			"%s is label-derived; only the superseded glossary 1.3 may be, and only "+
				"because it cannot be re-fetched in a form it originally had", key)
	}
}

// The guidance the registry cites must be the document that exists.
//
// The previous entry named "Commission Guidance on CRA Article 14 reporting",
// dated 2026-07-01. C(2026) 5252 final is dated 27 July 2026, is a Communication
// to the Commission approving draft guidance on the CRA as a whole, and covers
// Article 14 reporting in subsection 5.3 of its annex. A product that misnames
// the document it rests on invites a customer to cite something that does not
// exist.
func TestCommissionGuidanceIsNamedAndDatedAsPublished(t *testing.T) {
	reg, _, err := BuildDefaultRegistry(time.Date(2026, 10, 26, 0, 0, 0, 0, time.UTC))
	require.NoError(t, err)

	src, ok := reg.Source(AuthorityCommissionGuidance, commissionGuidanceDocument, commissionGuidanceVersion)
	require.True(t, ok, "the guidance must be registered under the title the Commission publishes")

	assert.Equal(t, "2026-07-27T00:00:00Z", src.PublicationDate.Format(time.RFC3339),
		"the document's own date is on its first page")
	assert.False(t, src.Authority.Binding(),
		"guidance informs the implementation; the Regulation creates the duty")
	require.True(t, src.VerifyHash(CRAGuidanceText()))

	// The retained bytes are a PDF, and the guidance text is in it. Asserting the
	// file signature rather than parsing it keeps the dependency surface at zero;
	// what a reader checks is the hash, not this test.
	assert.True(t, strings.HasPrefix(string(CRAGuidanceText()), "%PDF"),
		"the retained guidance must be the published PDF")
	assert.NotContains(t, src.Document, "Article 14 reporting",
		"the guidance is not Article 14 specific, and naming it so was wrong")
}

// The FAQ's version is the date the page itself states.
func TestSRPFAQIsDatedFromThePageItself(t *testing.T) {
	reg, _, err := BuildDefaultRegistry(time.Date(2026, 10, 26, 0, 0, 0, 0, time.UTC))
	require.NoError(t, err)

	src, ok := reg.Source(AuthorityENISAOperationalGuidance, srpFAQDocument, "2026-10-15")
	require.True(t, ok, "the FAQ must be registered under the date the page states")

	page := string(SRPFAQ20261015Text())
	assert.Contains(t, page, "Updated: 15 October 2026",
		"the registered version must be the page's own updated date, not a guess")
	require.True(t, src.VerifyHash(SRPFAQ20261015Text()))

	// The obligation's start date is corroborated by the same page rather than
	// resting only on the Regulation's entry into force: the FAQ states the Article
	// 14 reporting obligations apply from 11 September 2026.
	assert.Contains(t, page, "11 September 2026",
		"the retained FAQ states the date the Article 14 obligations start, which is "+
			"what Obligation.AppliesFrom carries")
}

func TestSRPFAQ20261117IsRetainedAndRegistered(t *testing.T) {
	reg, _, err := BuildDefaultRegistry(time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC))
	require.NoError(t, err)

	src, ok := reg.Source(AuthorityENISAOperationalGuidance, srpFAQDocument, "2026-11-17")
	require.True(t, ok, "the 2026-11-17 FAQ snapshot must be registered as retained evidence")

	page := string(SRPFAQ20261117Text())
	assert.Contains(t, page, "Updated: 17 November 2026")
	require.True(t, src.VerifyHash(SRPFAQ20261117Text()))
	assert.True(t, src.IsVerifiable())
}

func TestSRPARUserManualIsRetainedAndRegistered(t *testing.T) {
	reg, _, err := BuildDefaultRegistry(time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC))
	require.NoError(t, err)

	src, ok := reg.Source(AuthorityENISAOperationalGuidance, srpARManualDocument, srpARManualVersion)
	require.True(t, ok, "the AR User Manual must be registered as retained evidence")

	artifact := SRPARUserManualArtifact()
	require.True(t, artifact.Verify())
	require.True(t, src.VerifyHash(SRPARUserManualText()))
	assert.Equal(t, "sha256:e2afc96031eceff4bebd9790256183e4ce6b835d9a1c44f9864e4f3995998f86", src.SourceHash)
	assert.Equal(t, srpARManualURL, src.SourceURL)
	// The brief noted "identified as v1.3"; the retained PDF's document history
	// shows Version 1.1 / v1.0 first version. We record the observed ambiguity,
	// not a guessed authoritative version.
	assert.Contains(t, src.Version, "v1.1-observed")
}

func TestSRPARUserManualV14IsRetainedAndRegistered(t *testing.T) {
	reg, _, err := BuildDefaultRegistry(time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC))
	require.NoError(t, err)

	src, ok := reg.Source(AuthorityENISAOperationalGuidance, srpARManualDocument, srpARManualV14Version)
	require.True(t, ok, "the AR User Manual v1.4 must be registered as retained evidence")

	artifact := SRPARUserManualV14Artifact()
	require.True(t, artifact.Verify())
	require.True(t, src.VerifyHash(SRPARUserManualV14Text()))
	assert.Equal(t, "sha256:dcea4379167245b8dadf250e4e8ffdd9b41b4c5822538ddc0f0325d97fc3c5d6", src.SourceHash)
	assert.Equal(t, srpARManualV14URL, src.SourceURL)
	assert.True(t, src.IsVerifiable())
	assert.Equal(t, srpARManualVersion, src.Supersedes)

	// The ENISA SRP page links this as v1.4 (Nov 2026). The retained PDF cover
	// states V1.4 / Version: 1.4, but internal page headers show Version: 1.3.
	// Record the observed ambiguity; do not guess which label is authoritative.
	// (The ambiguity is observable via pdftotext; raw PDF bytes are compressed.)
	assert.Contains(t, src.Version, "v1.4-observed")
	assert.NotEqual(t, srpARManualVersion, srpARManualV14Version)
	assert.NotEmpty(t, SRPARUserManualV14Text())

	// Old evidence remains registered (never overwritten).
	old, ok := reg.Source(AuthorityENISAOperationalGuidance, srpARManualDocument, srpARManualVersion)
	require.True(t, ok, "old 2026-09 AR manual must remain registered")
	require.True(t, old.VerifyHash(SRPARUserManualText()))
}

func TestSRPGlossaryV17PageIsRetainedAndRegistered(t *testing.T) {
	reg, _, err := BuildDefaultRegistry(time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC))
	require.NoError(t, err)

	src, ok := reg.Source(AuthorityENISAOperationalGuidance, srpGlossaryPageDocument, "1.7")
	require.True(t, ok, "the glossary v1.7 web page must be registered as retained evidence")

	page := string(SRPGlossaryV17PageText())
	assert.Contains(t, page, "Version 1.7")
	assert.Contains(t, page, "27 November 2026")
	require.True(t, src.VerifyHash(SRPGlossaryV17PageText()))
}

func TestSRPPlatformVersionIsDistinctFromGlossaryVersion(t *testing.T) {
	// ENISA SRP platform releases (software/UI) have their own versioning, distinct
	// from SRP Glossary schema/data-field versions. Do not conflate them.
	reg, _, err := BuildDefaultRegistry(time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC))
	require.NoError(t, err)

	glossaryPage, ok := reg.Source(AuthorityENISAOperationalGuidance, srpGlossaryPageDocument, "1.7")
	require.True(t, ok)
	glossarySchema, ok := reg.Source(AuthorityENISAOperationalGuidance, DocSRPGlossary, "1.6")
	require.True(t, ok)

	assert.NotEqual(t, glossaryPage.Document, glossarySchema.Document,
		"glossary web page artifact and glossary schema transcription are different source kinds")
	assert.Contains(t, string(SRPGlossaryV17PageText()), "Glossary",
		"glossary page artifact should be glossary content, not platform release notes")
}

func TestCommissionGuidanceOJPublicationProvenanceIsLinkedNotDuplicated(t *testing.T) {
	reg, _, err := BuildDefaultRegistry(time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC))
	require.NoError(t, err)

	oj, ok := reg.Source(AuthorityCommissionGuidance, commissionGuidanceOJPublicationDocument, commissionGuidanceOJPublicationVersion)
	require.True(t, ok, "OJ C/2026/6013 provenance record must be registered")
	assert.Equal(t, "2026-11-17T00:00:00Z", oj.PublicationDate.Format(time.RFC3339))
	assert.Equal(t, commissionGuidanceOJPublicationURL, oj.SourceURL)
	assert.True(t, oj.IsVerifiable(), "provenance record must be retained/verifiable")
	require.True(t, oj.VerifyHash(CommissionGuidanceOJC20266013ProvenanceText()))

	note := string(CommissionGuidanceOJC20266013ProvenanceText())
	assert.Contains(t, note, "C/2026/6013")
	assert.Contains(t, note, "2026-11-17")
	assert.Contains(t, note, "C(2026) 5252 final, Annex")
	assert.Contains(t, note, "Commission CRA guidance line")
	assert.Contains(t, note, "same")
	assert.Contains(t, note, "does not create, modify, or supersede any CRA obligation")

	// The OJ publication is provenance for the same guidance line; it must not be
	// cited as separate guidance on the obligation (that would duplicate meaning).
	o, ok := reg.Obligation(ObligationCRAArticle14Report)
	require.True(t, ok)
	for _, g := range o.Guidance {
		assert.NotEqual(t, oj.Key(), g, "OJ provenance record must not be cited as obligation guidance")
	}
	// The retained C(2026) 5252 annex remains the cited guidance source.
	cited := false
	for _, g := range o.Guidance {
		src, ok := reg.SourceByKey(g)
		require.True(t, ok)
		if src.Document == commissionGuidanceDocument && src.Version == commissionGuidanceVersion {
			cited = true
			assert.True(t, src.IsVerifiable())
		}
	}
	assert.True(t, cited, "C(2026) 5252 annex must remain the cited guidance source")
}
