package exec

import (
	"fmt"
	"strings"
)

func splitLines(s string) []string {
	s = strings.TrimSuffix(s, "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// computeSimpleDiff generates a compact unified-style diff comparing baseLines to targetLines.
func computeSimpleDiff(baseLabel, targetLabel string, baseLines, targetLines []string) string {
	var b strings.Builder
	_, _ = fmt.Fprintf(&b, "--- %s\n+++ %s\n", baseLabel, targetLabel)

	n, m := len(baseLines), len(targetLines)
	// LCS DP table
	dp := make([][]int, n+1)
	for i := range dp {
		dp[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if baseLines[i] == targetLines[j] {
				dp[i][j] = 1 + dp[i+1][j+1]
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}

	i, j := 0, 0
	for i < n || j < m {
		if i < n && j < m && baseLines[i] == targetLines[j] {
			_, _ = fmt.Fprintf(&b, " %s\n", baseLines[i])
			i++
			j++
		} else if j < m && (i == n || dp[i][j+1] >= dp[i+1][j]) {
			_, _ = fmt.Fprintf(&b, "+%s\n", targetLines[j])
			j++
		} else {
			_, _ = fmt.Fprintf(&b, "-%s\n", baseLines[i])
			i++
		}
	}
	return b.String()
}
