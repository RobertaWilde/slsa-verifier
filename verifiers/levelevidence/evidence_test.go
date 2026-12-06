package levelevidence

import (
	"errors"
	"strings"
	"testing"
	"time"

	serrors "github.com/slsa-framework/slsa-verifier/v2/errors"
)

const (
	provenanceDigest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	hostedDigest     = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	isolationDigest  = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
)

func TestMinimumEvidenceSet(t *testing.T) {
	t.Parallel()

	tests := []struct {
		level string
		want  []string
	}{
		{
			level: "SLSA_BUILD_LEVEL_1",
			want:  []string{"provenance"},
		},
		{
			level: "SLSA_BUILD_LEVEL_2",
			want:  []string{"provenance", "hosted_build"},
		},
		{
			level: "SLSA_BUILD_LEVEL_3",
			want:  []string{"provenance", "hosted_build", "build_isolation"},
		},
		{
			level: "SLSA_SOURCE_LEVEL_4",
			want:  []string{"provenance", "hosted_source", "source_isolation", "two_party_review"},
		},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.level, func(t *testing.T) {
			t.Parallel()

			requirements, err := MinimumEvidenceSet(tc.level)
			if err != nil {
				t.Fatalf("MinimumEvidenceSet() error = %v", err)
			}
			if len(requirements) != len(tc.want) {
				t.Fatalf("MinimumEvidenceSet() got %d requirements, want %d", len(requirements), len(tc.want))
			}
			for i, requirement := range requirements {
				if requirement.Kind != tc.want[i] {
					t.Fatalf("requirement %d = %q, want %q", i, requirement.Kind, tc.want[i])
				}
			}
		})
	}
}

func TestValidate_TableAndMismatchReport(t *testing.T) {
	t.Parallel()

	report := Validate(
		[]string{"SLSA_BUILD_LEVEL_3"},
		[]Evidence{
			evidence("https://example.com/provenance/v1", "sha256", provenanceDigest),
			evidence("https://example.com/hosted-build", "sha256", hostedDigest),
			evidence("https://example.com/build-isolation", "sha256", isolationDigest),
		},
	)
	if !report.OK() {
		t.Fatalf("Validate() returned mismatches: %s", report.MismatchReport())
	}

	table := report.Table()
	for _, want := range []string{
		"声明级别-证据项-满足情况",
		"| 声明级别 | 证据项 | 满足情况 |",
		"| SLSA_BUILD_LEVEL_3 | provenance | 满足 |",
		"| SLSA_BUILD_LEVEL_3 | hosted_build | 满足 |",
		"| SLSA_BUILD_LEVEL_3 | build_isolation | 满足 |",
	} {
		if !strings.Contains(table, want) {
			t.Fatalf("table does not contain %q:\n%s", want, table)
		}
	}
	if report.SupportedLevels["BUILD"] != 3 {
		t.Fatalf("SupportedLevels[BUILD] = %d, want 3", report.SupportedLevels["BUILD"])
	}
}

func TestValidate_EdgeCases(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		levels    []string
		evidence  []Evidence
		wantError error
		wantRow   string
	}{
		{
			name:   "missing build isolation evidence",
			levels: []string{"SLSA_BUILD_LEVEL_3"},
			evidence: []Evidence{
				evidence("https://example.com/provenance/v1", "sha256", provenanceDigest),
				evidence("https://example.com/hosted-build", "sha256", hostedDigest),
			},
			wantError: serrors.ErrorMissingLevelEvidence,
			wantRow:   "| SLSA_BUILD_LEVEL_3 | build_isolation | 缺失 |",
		},
		{
			name:   "forged build isolation evidence",
			levels: []string{"SLSA_BUILD_LEVEL_3"},
			evidence: []Evidence{
				evidence("https://example.com/provenance/v1", "sha256", provenanceDigest),
				evidence("https://example.com/hosted-build", "sha256", hostedDigest),
				evidence("https://example.com/build-isolation", "sha256", "forged"),
			},
			wantError: serrors.ErrorForgedLevelEvidence,
			wantRow:   "| SLSA_BUILD_LEVEL_3 | build_isolation | 伪造 |",
		},
		{
			name:   "declared level downgraded",
			levels: []string{"SLSA_BUILD_LEVEL_1"},
			evidence: []Evidence{
				evidence("https://example.com/provenance/v1", "sha256", provenanceDigest),
				evidence("https://example.com/hosted-build", "sha256", hostedDigest),
				evidence("https://example.com/build-isolation", "sha256", isolationDigest),
			},
			wantError: serrors.ErrorLevelDowngrade,
			wantRow:   "| SLSA_BUILD_LEVEL_1 | 级别一致性 | 降级 |",
		},
		{
			name:   "same evidence reused by multiple levels",
			levels: []string{"SLSA_BUILD_LEVEL_2", "SLSA_BUILD_LEVEL_3"},
			evidence: []Evidence{
				evidence("https://example.com/provenance/v1", "sha256", provenanceDigest),
				evidence("https://example.com/hosted-build", "sha256", hostedDigest),
				evidence("https://example.com/build-isolation", "sha256", isolationDigest),
			},
			wantError: serrors.ErrorReusedLevelEvidence,
			wantRow:   "| SLSA_BUILD_LEVEL_3 | provenance | 复用 |",
		},
		{
			name:   "same digest presented as separate evidence",
			levels: []string{"SLSA_BUILD_LEVEL_3"},
			evidence: []Evidence{
				evidence("https://example.com/provenance/v1", "sha256", provenanceDigest),
				evidence("https://example.com/hosted-build", "sha256", hostedDigest),
				evidence("https://example.com/build-isolation", "sha256", isolationDigest),
				evidence("https://example.com/another-build-isolation", "sha256", isolationDigest),
			},
			wantError: serrors.ErrorReusedLevelEvidence,
			wantRow:   "| SLSA_BUILD_LEVEL_3 | 证据完整性 | 复用 |",
		},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			report := Validate(tc.levels, tc.evidence)
			if report.OK() {
				t.Fatalf("Validate() unexpectedly passed")
			}
			if err := report.Error(); !errors.Is(err, tc.wantError) {
				t.Fatalf("Error() = %v, want errors.Is(..., %v)", err, tc.wantError)
			}
			if !strings.Contains(report.Table(), tc.wantRow) {
				t.Fatalf("table does not contain %q:\n%s", tc.wantRow, report.Table())
			}
			// MismatchReport is human-readable; this check mainly guards
			// that an itemized report was produced.
			if !strings.Contains(report.MismatchReport(), "不符报告") {
				t.Fatalf("missing mismatch report:\n%s", report.MismatchReport())
			}
		})
	}
}

func TestValidate_NonSLSALevels(t *testing.T) {
	t.Parallel()

	report := Validate([]string{"BCID_L1"}, nil)
	if !report.OK() {
		t.Fatalf("Validate() returned mismatches: %s", report.MismatchReport())
	}
	if !strings.Contains(report.Table(), "无 SLSA 级别声明") {
		t.Fatalf("unexpected table:\n%s", report.Table())
	}
}

func TestValidate_TenThousandAttestationsUnderThreeSeconds(t *testing.T) {
	levels := []string{"SLSA_BUILD_LEVEL_3"}
	evidence := []Evidence{
		evidence("https://example.com/provenance/v1", "sha256", provenanceDigest),
		evidence("https://example.com/hosted-build", "sha256", hostedDigest),
		evidence("https://example.com/build-isolation", "sha256", isolationDigest),
	}

	start := time.Now()
	for i := 0; i < 10000; i++ {
		if report := Validate(levels, evidence); !report.OK() {
			t.Fatalf("iteration %d failed: %s", i, report.MismatchReport())
		}
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("10,000 attestations took %v, want <= 3s", elapsed)
	}
}

func evidence(uri, algorithm, digest string) Evidence {
	return Evidence{
		URI: uri,
		Digest: map[string]string{
			algorithm: digest,
		},
	}
}
