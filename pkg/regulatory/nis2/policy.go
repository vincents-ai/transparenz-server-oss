// SPDX-FileCopyrightText: 2026 Vincent Palmer
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of Transparenz, an open-source CRA compliance server.
// It is licensed under the GNU Affero General Public License v3.0; see LICENSE.

package nis2

import (
	"fmt"
	"time"
)

// PolicyVersion identifies a versioned set of NIS2 reporting windows. It is
// recorded on the report so historical deadlines remain interpretable.
type PolicyVersion string

const (
	// PolicyDefault is the general Art. 23 profile: early warning 24h,
	// notification 72h, final report one calendar month after notification.
	PolicyDefault PolicyVersion = "art23-default"

	// PolicyTrustServiceProvider reflects the shorter notification window for
	// trust service providers (Art. 23(4) special case as implemented in
	// existing Transparenz policy): early warning 24h, notification 24h, final
	// report one calendar month after notification.
	PolicyTrustServiceProvider PolicyVersion = "art23-trust-service-provider"
)

// PolicyProfile is a versioned set of reporting windows.
type PolicyProfile struct {
	Version            PolicyVersion `json:"version"`
	Description        string        `json:"description"`
	EarlyWarningWindow time.Duration `json:"early_warning_window"`
	NotificationWindow time.Duration `json:"notification_window"`
	FinalReportMonths  int           `json:"final_report_months"`
}

// DefaultPolicyProfile returns the general Art. 23 profile.
func DefaultPolicyProfile() PolicyProfile {
	return PolicyProfile{
		Version:            PolicyDefault,
		Description:        "NIS2 Art.23: early warning 24h, notification 72h, final report one calendar month after notification",
		EarlyWarningWindow: EarlyWarningWindow,
		NotificationWindow: NotificationWindow,
		FinalReportMonths:  FinalReportMonths,
	}
}

// TrustServiceProviderPolicyProfile returns the trust-service-provider profile.
func TrustServiceProviderPolicyProfile() PolicyProfile {
	return PolicyProfile{
		Version:            PolicyTrustServiceProvider,
		Description:        "NIS2 Art.23 trust service provider: early warning 24h, notification 24h, final report one calendar month after notification",
		EarlyWarningWindow: EarlyWarningWindow,
		NotificationWindow: EarlyWarningWindow,
		FinalReportMonths:  FinalReportMonths,
	}
}

// PolicyProfileFor returns the profile identified by version. Unknown versions
// return an error rather than silently falling back.
func PolicyProfileFor(version PolicyVersion) (PolicyProfile, error) {
	switch version {
	case "", PolicyDefault:
		return DefaultPolicyProfile(), nil
	case PolicyTrustServiceProvider:
		return TrustServiceProviderPolicyProfile(), nil
	default:
		return PolicyProfile{}, fmt.Errorf("nis2: unknown policy profile %q", version)
	}
}

// PolicyProfileForEntityClass selects a profile from an operator-recorded
// entity classification. It never infers significance from technical findings.
func PolicyProfileForEntityClass(entityClass string) PolicyProfile {
	switch normalizeEntityClass(entityClass) {
	case "trustserviceprovider", "tsp", "trustservice":
		return TrustServiceProviderPolicyProfile()
	default:
		return DefaultPolicyProfile()
	}
}

func normalizeEntityClass(s string) string {
	out := make([]rune, 0, len(s))
	for _, r := range s {
		switch {
		case r >= 'A' && r <= 'Z':
			out = append(out, r+('a'-'A'))
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			out = append(out, r)
		}
	}
	return string(out)
}
