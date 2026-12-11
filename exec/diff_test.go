package exec

import (
	"bytes"
	"strings"
	"testing"
)

func TestComputeSimpleDiffAndOutlierReport(t *testing.T) {
	base := splitLines("version=1.2.0\nenv=prod\nstatus=healthy\n")
	outlier := splitLines("version=1.1.9\nenv=prod\nstatus=degraded\n")

	d := computeSimpleDiff("baseline", "outlier", base, outlier)
	if !strings.Contains(d, "-version=1.2.0") || !strings.Contains(d, "+version=1.1.9") {
		t.Fatalf("expected version diff in output, got:\n%s", d)
	}
	if !strings.Contains(d, "-status=healthy") || !strings.Contains(d, "+status=degraded") {
		t.Fatalf("expected status diff in output, got:\n%s", d)
	}

	results := []HostResult{
		{Host: "web-1", OK: true, ExitCode: 0, Stdout: "v1.2.0\nok\n"},
		{Host: "web-2", OK: true, ExitCode: 0, Stdout: "v1.2.0\nok\n"},
		{Host: "web-3", OK: true, ExitCode: 0, Stdout: "v1.1.0\nok\n"},
	}
	groups := computeUniqueOutputs(results)
	if len(groups) != 2 {
		t.Fatalf("expected 2 groups, got %d", len(groups))
	}
	groups[1].Diff = computeSimpleDiff("baseline", "outlier", splitLines(groups[0].Stdout), splitLines(groups[1].Stdout))

	rep := RunReport{
		OK:            true,
		UniqueOutputs: groups,
		Results:       results,
	}
	var buf bytes.Buffer
	if err := FormatReport(&buf, rep, "text"); err != nil {
		t.Fatalf("FormatReport failed: %v", err)
	}
	if !strings.Contains(buf.String(), "--- drift diff vs baseline ---") || !strings.Contains(buf.String(), "-v1.2.0") || !strings.Contains(buf.String(), "+v1.1.0") {
		t.Fatalf("expected drift diff in text output, got:\n%s", buf.String())
	}
}
