// SPDX-FileCopyrightText: 2026 Vincent Palmer
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of Transparenz, an open-source CRA compliance server.
// It is licensed under the GNU Affero General Public License v3.0; see LICENSE.

package regulatory

import (
	"bufio"
	_ "embed"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The published requiredness matrix, extracted mechanically from the retained
// v1.7 glossary page artifact.
//
//go:embed ENISA_SRP_GLOSSARY_v1.7.table.tsv
var srpGlossaryV17Table []byte

func parsePublishedV17Table(t *testing.T) []publishedRow {
	t.Helper()
	var rows []publishedRow
	scanner := bufio.NewScanner(strings.NewReader(string(srpGlossaryV17Table)))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	headerSeen := false
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !headerSeen {
			require.Equal(t, "position\tapplies\tEW\t72h\tFR\tfield", line,
				"the extracted v1.7 table's header is not the one this parser expects")
			headerSeen = true
			continue
		}
		parts := strings.Split(line, "\t")
		require.Len(t, parts, 6, "malformed row in the extracted v1.7 table: %q", line)
		rows = append(rows, publishedRow{
			Position: parts[0], Applies: parts[1],
			EW: parts[2], H72: parts[3], FR: parts[4],
			FieldName: parts[5],
		})
	}
	require.NoError(t, scanner.Err())
	require.True(t, headerSeen, "the extracted v1.7 table has no header row")
	return rows
}

func TestV17MatrixMatchesThePublishedTable(t *testing.T) {
	rows := parsePublishedV17Table(t)
	require.NotEmpty(t, rows)

	schema, err := BuildSRPGlossaryV17Schema("k", time.Date(2026, 11, 27, 0, 0, 0, 0, time.UTC))
	require.NoError(t, err)

	require.Len(t, rows, 43, "the extracted v1.7 table should hold every published position")
	require.Len(t, schema.Fields(), len(rows),
		"the schema must define exactly the published positions")

	seen := map[string]bool{}
	for _, row := range rows {
		t.Run(row.Position, func(t *testing.T) {
			require.False(t, seen[row.Position], "position %s appears twice in the extracted v1.7 table", row.Position)
			seen[row.Position] = true

			f, ok := schema.Field(row.Position)
			require.True(t, ok, "the schema does not define published position %s (%s)", row.Position, row.FieldName)

			assert.True(t, nameAgrees(f.Name, row.FieldName),
				"position %s is named %q here but %q in the published table", row.Position, f.Name, row.FieldName)

			classes := classesFor(t, row.Position, row.Applies)
			for _, class := range classes {
				assert.True(t, f.AppliesTo(class),
					"position %s applies to %s in the published table", row.Position, row.Applies)
			}
			if row.Applies != "Both" {
				for _, class := range []EventClass{EventClassAEV, EventClassSI} {
					if class != classes[0] {
						assert.False(t, f.AppliesTo(class),
							"position %s does not apply to %s in the published table", row.Position, class)
					}
				}
			}

			for _, tc := range []struct {
				stage     Stage
				published string
			}{
				{StageEarlyWarning, row.EW},
				{StageNotification72h, row.H72},
				{StageFinalReport, row.FR},
			} {
				want := requirementFor(t, row.Position, string(tc.stage), tc.published)
				for _, class := range classes {
					assert.Equal(t, want, f.RequirementAt(tc.stage, class),
						"position %s at %s/%s is %q in the published table",
						row.Position, class, tc.stage, tc.published)
				}
			}
		})
	}
}
