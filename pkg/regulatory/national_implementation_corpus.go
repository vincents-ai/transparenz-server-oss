// SPDX-FileCopyrightText: 2026 Vincent Palmer
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of Transparenz, an open-source CRA compliance server.
// It is licensed under the GNU Affero General Public License v3.0; see LICENSE.

package regulatory

import "time"

// National implementation record IDs. These identify versioned national records,
// not EU Regulation sources/obligations.
const (
	NationalImplementationDECRABGBl355 = "DE-CRA-BGBL-2026-I-NR-355"
	NationalImplementationFRNIS2Bill   = "FR-NIS2-TRANSPOSITION-BILL"
)

// DefaultNationalImplementations returns the built-in national implementation
// records. These records are separate from EU Regulation sources/obligations:
// they track national implementation/transposition status and must not mutate the
// legal meaning of Regulation (EU) 2024/2847 or other EU instruments.
func DefaultNationalImplementations() []NationalImplementation {
	dePublished := time.Date(2026, 11, 25, 0, 0, 0, 0, time.UTC)
	deAusfertigung := time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)
	deRetrieved := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	frAdopted := time.Date(2026, 11, 17, 0, 0, 0, 0, time.UTC)
	frRetrieved := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)

	return []NationalImplementation{
		{
			ID:           NationalImplementationDECRABGBl355,
			Version:      "2026-11-25",
			Jurisdiction: "DE",
			Instrument:   "Gesetz zur Durchführung der Verordnung (EU) 2024/2847 über horizontale Cybersicherheitsanforderungen für Produkte mit digitalen Elementen (Cyberresilienz-Verordnung), BGBl. 2026 I Nr. 355",
			LegalBasis:   "Regulation (EU) 2024/2847 (Cyber Resilience Act) — national implementation measure",
			AuthorityRoles: []NationalAuthorityRole{
				{
					Role:      "market_surveillance_authority",
					Authority: "Bundesamt für Sicherheit in der Informationstechnik (BSI)",
					Notes:     "BSI designated as zuständige nationale Marktüberwachungsbehörde under the CRA implementation law (BSIG §65).",
				},
				{
					Role:      "notifying_authority",
					Authority: "Bundesamt für Sicherheit in der Informationstechnik (BSI)",
					Notes:     "BSI designated as notifizierende Behörde for CRA conformity assessment bodies (BSIG §66).",
				},
				{
					Role:      "csirt",
					Authority: "Bundesamt für Sicherheit in der Informationstechnik (BSI)",
					Notes:     "BSI CSIRT role for CRA reporting coordination as reflected in BSIG §5(3) sentence 2 no. 6; included as national implementation context, not an EU-level manufacturer obligation change.",
				},
			},
			EffectiveDates: []NationalEffectiveDate{
				{
					Scope:       "specified_bsi_authority_provisions",
					Date:        time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC),
					Description: "BSIG §3(1) sentence 2 nos. 30-31, §5(3) sentence 2 nos. 5-6, and §66, and related provisions entered into force the day after promulgation.",
				},
				{
					Scope:       "remaining_provisions",
					Date:        time.Date(2027, 12, 11, 0, 0, 0, 0, time.UTC),
					Description: "Remaining provisions of the CRA implementation law take effect on 11 December 2027.",
				},
			},
			Status:        LegislativeStatusPartiallyEffective,
			PublishedAt:   &dePublished,
			PromulgatedAt: &deAusfertigung,
			Sources: []NationalImplementationSource{
				{
					Name:        "BGBl. 2026 I Nr. 355 - Gesetz zur Durchführung der Verordnung (EU) 2024/2847 (Cyberresilienz-Verordnung)",
					URL:         "https://www.recht.bund.de/bgbl/1/2026/355/VO.html",
					RetrievedAt: &deRetrieved,
					Notes:       "Official Bundesgesetzblatt publication. Ausfertigung 20.11.2026; Verkündung 25.11.2026. PDF hash shown by BGBl page: a717b3dec14670ce05c255db62d44d93 (MD5, publisher-provided).",
				},
				{
					Name:        "BGBl. 2026 I Nr. 355 Regelungstext (PDF)",
					URL:         "https://www.recht.bund.de/bgbl/1/2026/355/regelungstext.pdf?__blob=publicationFile&v=1",
					RetrievedAt: &deRetrieved,
					Notes:       "Official regulation text PDF; SHA-256 not retained in-repo in this change.",
				},
			},
			Notes: "German CRA national implementation measure. Bundesrat approved 20 November 2026; promulgated/published in BGBl on 25 November 2026. Commencement is staggered as recorded in EffectiveDates. This record is national implementation context only and does not create a new EU-wide manufacturer obligation or change CRA application dates.",
		},
		{
			ID:           NationalImplementationFRNIS2Bill,
			Version:      "2026-11-17-first-reading",
			Jurisdiction: "FR",
			Instrument:   "Projet de loi relatif à la résilience des infrastructures critiques et au renforcement de la cybersécurité (NIS2/CER/DORA transposition bill)",
			LegalBasis:   "Directive (EU) 2022/2555 (NIS2), Directive (EU) 2022/2557 (CER), and DORA-related provisions — national transposition tracking",
			AuthorityRoles: []NationalAuthorityRole{
				{
					Role:      "competent_authority_tbd",
					Authority: "To be determined by final enacted French law",
					Notes:     "Draft legislative status record; authority designation must be confirmed only after final legislative approval and promulgation.",
				},
			},
			EffectiveDates: nil,
			Status:         LegislativeStatusAssembleeAdopted,
			PublishedAt:    &frAdopted,
			Sources: []NationalImplementationSource{
				{
					Name:        "French National Assembly first-reading adoption (as reported in task brief)",
					URL:         "https://www.assemblee-nationale.fr/",
					RetrievedAt: &frRetrieved,
					Notes:       "Brief states: adopted in first reading 17 November 2026 (464/64/16). Specific bill dossier URL not retained; verify against official Assemblée nationale dossier before treating as authoritative citation.",
				},
			},
			Notes: "DRAFT/NOT LEGALLY EFFECTIVE: Assemblée nationale first-reading adoption only (17 November 2026, vote 464/64/16 per brief). The bill still requires completion of the national legislative process and promulgation. This record must not be treated as enacted French law and must not activate draft French requirements as current legal obligations.",
		},
	}
}
