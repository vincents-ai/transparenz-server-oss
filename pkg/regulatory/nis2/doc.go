// SPDX-FileCopyrightText: 2026 Vincent Palmer
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of Transparenz, an open-source CRA compliance server.
// It is licensed under the GNU Affero General Public License v3.0; see LICENSE.

// Package nis2 implements a pure regulatory domain model for NIS2 Directive
// Article 23 incident reporting (early warning, incident notification, final
// report).
//
// It is deliberately separate from pkg/regulatory/cra: CRA Article 14 and NIS2
// Article 23 are different regimes with different reportable events, recipients,
// and deadline anchors. Shared evidence concepts do not make the obligations the
// same.
//
// The package is pure: models, transitions and deadline rules with no database,
// HTTP or clock dependencies beyond an explicit `now`. Unknown Commission draft
// implementing-act annex/template fields are intentionally not modelled here;
// see pkg/regulatory/nis2draft for the non-binding template scaffold.
package nis2
