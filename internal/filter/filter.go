package filter

import (
	"encoding/json"
	"strings"

	"trivy-plugin-govulncheck/internal/trivy"
)

// Given the original Trivy results and the map of reachableVulns, filter out the false positives
func FilterResults(results []trivy.Result, reachableVulns map[string]map[string]bool) []trivy.Result {

	var filteredResults []trivy.Result

	for _, result := range results {
		if result.Type != "gobinary" {
			filteredResults = append(filteredResults, result)
			continue
		}

		// reachableVulns is keyed by path without the leading "/" (see image.ExtractBinaries)
		reachableVulnIDsForTarget, analysed := reachableVulns[strings.TrimPrefix(result.Target, "/")]
		if !analysed {
			// govulncheck didn't run on this binary, so we can't tell what's reachable: keep Trivy's findings
			filteredResults = append(filteredResults, result)
			continue
		}
		var actuallyReachableVulnsForTarget []json.RawMessage

		for _, rawVuln := range result.Vulnerabilities {
			var vuln struct {
				VulnerabilityID string `json:"VulnerabilityID"`
			}
			if err := json.Unmarshal(rawVuln, &vuln); err != nil {
				continue
			}
			if reachableVulnIDsForTarget[vuln.VulnerabilityID] {
				actuallyReachableVulnsForTarget = append(actuallyReachableVulnsForTarget, rawVuln)
			}
		}
		result.Vulnerabilities = actuallyReachableVulnsForTarget
		filteredResults = append(filteredResults, result)
	}
	return filteredResults
}
