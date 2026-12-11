package proofchain

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"testing"
	"time"

	serrors "github.com/slsa-framework/slsa-verifier/v2/errors"
)

const testChainID = "production"

func TestVerifyCompleteChainAndClaim(t *testing.T) {
	t.Parallel()

	proofs := sealedChain(t, "release-1", artifactDigest(1), "SLSA_BUILD_LEVEL_3")
	report, err := Verify(proofs, Policy{
		ExpectedChainID:   testChainID,
		ExpectedReleaseID: "release-1",
		ClaimedLevel:      "L3",
	})
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	if report.Status != StatusVerified || report.Decision != DecisionAllow {
		t.Fatalf("unexpected decision: %#v", report)
	}
	if !report.Complete || !report.LevelMatched || !report.RollbackVerifiable {
		t.Fatalf("incomplete successful report: %#v", report)
	}
	if report.EffectiveLevel != "SLSA_BUILD_LEVEL_3" {
		t.Fatalf("EffectiveLevel = %q", report.EffectiveLevel)
	}
	if len(report.Stages) != 3 || len(report.Links) != 2 {
		t.Fatalf("unexpected report rows: stages=%d links=%d", len(report.Stages), len(report.Links))
	}
	for _, link := range report.Links {
		if !link.Valid {
			t.Fatalf("invalid link: %#v", link)
		}
	}
}

func TestVerifyRejectsFieldMismatch(t *testing.T) {
	t.Parallel()

	proofs := sealedChain(t, "release-fields", artifactDigest(2), "L3")
	proofs[1].ArtifactDigest = artifactDigest(3)
	report, err := Verify(proofs, Policy{})
	if !errors.Is(err, serrors.ErrorProofChainFieldMismatch) {
		t.Fatalf("Verify() error = %v, want field mismatch", err)
	}
	if report.Status != StatusRejected || report.Decision != DecisionBlock {
		t.Fatalf("mismatch must block: %#v", report)
	}
}

func TestVerifyRejectsLevelMismatch(t *testing.T) {
	t.Parallel()

	proofs := makeProofs("release-level", artifactDigest(4), "L3")
	proofs[1].VerifiedLevel = "L2"
	sealed, err := Seal(proofs)
	if err != nil {
		t.Fatalf("Seal() error = %v", err)
	}
	report, verifyErr := Verify(sealed, Policy{ClaimedLevel: "L3"})
	if !errors.Is(verifyErr, serrors.ErrorProofChainLevelMismatch) {
		t.Fatalf("Verify() error = %v, want level mismatch", verifyErr)
	}
	if report.Decision != DecisionBlock {
		t.Fatalf("level mismatch must block: %#v", report)
	}

	proofs = sealedChain(t, "release-claim", artifactDigest(5), "L3")
	report, verifyErr = Verify(proofs, Policy{ClaimedLevel: "L2"})
	if !errors.Is(verifyErr, serrors.ErrorProofChainLevelMismatch) {
		t.Fatalf("Verify() error = %v, want claimed-level mismatch", verifyErr)
	}
	if report.Decision != DecisionBlock {
		t.Fatalf("claimed-level mismatch must block: %#v", report)
	}
}

func TestVerifyRejectsBrokenLink(t *testing.T) {
	t.Parallel()

	proofs := sealedChain(t, "release-link", artifactDigest(6), "L3")
	proofs[0].EvidenceDigest = "sha256:tampered"
	report, err := Verify(proofs, Policy{})
	if !errors.Is(err, serrors.ErrorProofChainBroken) {
		t.Fatalf("Verify() error = %v, want broken link", err)
	}
	if report.Decision != DecisionBlock {
		t.Fatalf("broken link must block: %#v", report)
	}
}

func TestVerifyRejectsDuplicateStage(t *testing.T) {
	t.Parallel()

	proofs := sealedChain(t, "release-dup", artifactDigest(7), "L3")
	proofs[2] = proofs[1]
	report, err := Verify(proofs, Policy{})
	if !errors.Is(err, serrors.ErrorProofChainDuplicateStage) {
		t.Fatalf("Verify() error = %v, want duplicate stage", err)
	}
	if report.Decision != DecisionBlock {
		t.Fatalf("duplicate stage must block: %#v", report)
	}
}

func TestVerifyMissingProofDegradesWithExplanation(t *testing.T) {
	t.Parallel()

	sealed := sealedChain(t, "release-gap", artifactDigest(8), "L3")
	proofs := []Proof{sealed[0], sealed[2]}
	report, err := Verify(proofs, Policy{AllowDegradation: true})
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	if report.Status != StatusDegraded || report.Decision != DecisionDegrade {
		t.Fatalf("expected degradation: %#v", report)
	}
	if report.RollbackVerifiable {
		t.Fatalf("degraded chain must not authorize rollback")
	}
	if len(report.MissingStages) != 1 || report.MissingStages[0] != StageRelease {
		t.Fatalf("MissingStages = %v", report.MissingStages)
	}
	if len(report.DegradationReasons) == 0 {
		t.Fatalf("missing deduction reason")
	}
	for _, reason := range report.DegradationReasons {
		if reason == "" {
			t.Fatalf("empty degradation reason")
		}
	}

	withReason := []Proof{
		sealed[0],
		{Stage: StageRelease, Missing: true, MissingReason: "release attestation was not retained"},
		sealed[2],
	}
	report, err = Verify(withReason, Policy{AllowDegradation: true})
	if err != nil {
		t.Fatalf("Verify() with known gap error = %v", err)
	}
	if report.Status != StatusDegraded {
		t.Fatalf("known gap status = %s", report.Status)
	}
	foundReason := false
	for _, reason := range report.DegradationReasons {
		if reason == "missing release proof: release attestation was not retained" {
			foundReason = true
		}
	}
	if !foundReason {
		t.Fatalf("custom missing reason absent: %v", report.DegradationReasons)
	}
}

func TestVerifyMissingProofBlocksWithoutPolicy(t *testing.T) {
	t.Parallel()

	sealed := sealedChain(t, "release-block", artifactDigest(9), "L3")
	report, err := Verify([]Proof{sealed[0], sealed[2]}, Policy{})
	if !errors.Is(err, serrors.ErrorProofChainIncomplete) {
		t.Fatalf("Verify() error = %v, want incomplete", err)
	}
	if report.Status != StatusRejected || report.Decision != DecisionBlock {
		t.Fatalf("expected block: %#v", report)
	}

	report, err = Verify(nil, Policy{AllowDegradation: true})
	if err != nil {
		t.Fatalf("Verify(empty, degrade) error = %v", err)
	}
	if report.Status != StatusDegraded || len(report.MissingStages) != 3 {
		t.Fatalf("empty chain must degrade all stages: %#v", report)
	}
}

func TestVerifyRollback(t *testing.T) {
	t.Parallel()

	proofs := sealedChain(t, "release-rollback", artifactDigest(10), "L3")
	tip, err := TipDigest(proofs)
	if err != nil {
		t.Fatalf("TipDigest() error = %v", err)
	}
	target := Target{
		ChainID:        testChainID,
		ReleaseID:      "release-rollback",
		ArtifactDigest: artifactDigest(10),
		SourceCommit:   sourceCommit("release-rollback"),
		TipDigest:      tip,
	}
	report, err := VerifyRollback(proofs, target, Policy{ClaimedLevel: "L3"})
	if err != nil {
		t.Fatalf("VerifyRollback() error = %v", err)
	}
	if report.Purpose != "rollback" || !report.RollbackVerifiable || report.Status != StatusVerified {
		t.Fatalf("rollback should be verifiable: %#v", report)
	}

	badTarget := target
	badTarget.TipDigest = "sha256:not-the-deploy-proof"
	report, err = VerifyRollback(proofs, badTarget, Policy{})
	if !errors.Is(err, serrors.ErrorProofChainRollback) {
		t.Fatalf("VerifyRollback() error = %v, want rollback mismatch", err)
	}
	if report.RollbackVerifiable || report.Decision != DecisionBlock {
		t.Fatalf("mismatched rollback target must block: %#v", report)
	}
}

func TestVerifyRollbackMissingProofDegrades(t *testing.T) {
	t.Parallel()

	sealed := sealedChain(t, "release-rollback-gap", artifactDigest(11), "L3")
	report, err := VerifyRollback(
		[]Proof{sealed[0], sealed[1]},
		Target{ReleaseID: "release-rollback-gap"},
		Policy{AllowDegradation: true},
	)
	if err != nil {
		t.Fatalf("VerifyRollback() error = %v", err)
	}
	if report.Status != StatusDegraded || report.RollbackVerifiable {
		t.Fatalf("missing deploy proof must degrade rollback: %#v", report)
	}
	joined := fmt.Sprintf("%v", report.DegradationReasons)
	if !contains(joined, "manual release-owner approval") {
		t.Fatalf("rollback degradation lacks operator explanation: %v", report.DegradationReasons)
	}
}

func TestParseProofNormalizesStageFields(t *testing.T) {
	t.Parallel()

	const (
		releaseID = "release-normalized"
		commit    = "commit-normalized"
		digest    = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	)
	common := map[string]any{
		"chainId":       testChainID,
		"releaseId":     releaseID,
		"sourceCommit":  commit,
		"declaredLevel": "SLSA_BUILD_LEVEL_3",
		"verifiedLevel": "SLSA_BUILD_LEVEL_3",
	}

	buildStatement := map[string]any{
		"subject": []any{map[string]any{
			"name":   "application",
			"digest": map[string]any{"sha256": digest},
		}},
		"predicate": map[string]any{"proofChain": common},
	}
	buildRaw, err := json.Marshal(buildStatement)
	if err != nil {
		t.Fatalf("marshal build: %v", err)
	}
	buildProof, err := ParseProof(StageBuild, buildRaw)
	if err != nil {
		t.Fatalf("ParseProof(build) error = %v", err)
	}

	releaseStatement := map[string]any{
		"predicate": map[string]any{
			"proofChain": common,
			"artifact": map[string]any{
				"name":   "application",
				"digest": map[string]any{"sha256": digest},
			},
		},
	}
	releasePayload, err := json.Marshal(releaseStatement)
	if err != nil {
		t.Fatalf("marshal release: %v", err)
	}
	envelope := map[string]any{
		"payloadType": inTotoPayloadType,
		"payload":     base64.StdEncoding.EncodeToString(releasePayload),
		"signatures":  []any{},
	}
	releaseRaw, err := json.Marshal(envelope)
	if err != nil {
		t.Fatalf("marshal release envelope: %v", err)
	}
	releaseProof, err := ParseProof(StageRelease, releaseRaw)
	if err != nil {
		t.Fatalf("ParseProof(release) error = %v", err)
	}

	deployStatement := map[string]any{
		"predicate": map[string]any{
			"proofChain": common,
			"image": map[string]any{
				"name":   "application",
				"digest": map[string]any{"sha256": digest},
			},
			"deployment": map[string]any{
				"environment": "production",
				"releaseId":   releaseID,
			},
		},
	}
	deployRaw, err := json.Marshal(deployStatement)
	if err != nil {
		t.Fatalf("marshal deploy: %v", err)
	}
	deployProof, err := ParseProof(StageDeploy, deployRaw)
	if err != nil {
		t.Fatalf("ParseProof(deploy) error = %v", err)
	}

	sealed, err := Seal([]Proof{buildProof, releaseProof, deployProof})
	if err != nil {
		t.Fatalf("Seal() error = %v", err)
	}
	report, err := Verify(sealed, Policy{
		ExpectedChainID:        testChainID,
		ExpectedArtifactDigest: "sha256:" + digest,
		ClaimedLevel:           "SLSA_BUILD_LEVEL_3",
	})
	if err != nil {
		t.Fatalf("Verify() normalized chain error = %v", err)
	}
	if report.Status != StatusVerified {
		t.Fatalf("normalized chain status = %s", report.Status)
	}
	for _, proof := range sealed {
		if proof.EvidenceDigest == "" {
			t.Fatalf("%s proof has no evidence digest", proof.Stage)
		}
	}
}

func TestParseProofWithDefaults(t *testing.T) {
	t.Parallel()

	raw := []byte(`{
		"subject": [{"name": "application", "digest": {"sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}}],
		"predicate": {"sourceCommit": "commit-from-attestation"}
	}`)
	proof, err := ParseProofWithDefaults(StageBuild, raw, Defaults{
		ChainID:       "production",
		ReleaseID:     "release-defaults",
		SourceURI:     "git+https://github.com/example/repo",
		ArtifactName:  "fallback-name",
		Environment:   "production",
		DeclaredLevel: "SLSA_BUILD_LEVEL_3",
		VerifiedLevel: "SLSA_BUILD_LEVEL_3",
	})
	if err != nil {
		t.Fatalf("ParseProofWithDefaults() error = %v", err)
	}
	if proof.ChainID != "production" || proof.ReleaseID != "release-defaults" {
		t.Fatalf("defaults not applied: %#v", proof)
	}
	if proof.SourceCommit != "commit-from-attestation" {
		t.Fatalf("attestation value should win: %#v", proof)
	}
	if proof.ArtifactName != "application" {
		t.Fatalf("subject name should win: %#v", proof)
	}
	if proof.ArtifactDigest != "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" {
		t.Fatalf("artifact digest = %q", proof.ArtifactDigest)
	}
}

func TestVerifyConcurrent(t *testing.T) {
	proofs := sealedChain(t, "release-concurrent", artifactDigest(12), "L3")
	policy := Policy{ExpectedChainID: testChainID, ClaimedLevel: "L3"}

	const goroutines = 128
	const iterations = 100
	var wait sync.WaitGroup
	failures := make(chan error, goroutines)
	for worker := 0; worker < goroutines; worker++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			for iteration := 0; iteration < iterations; iteration++ {
				report, err := Verify(proofs, policy)
				if err != nil {
					failures <- err
					return
				}
				if report.Status != StatusVerified || !report.RollbackVerifiable {
					failures <- fmt.Errorf("bad concurrent report: %#v", report)
					return
				}
			}
		}()
	}
	wait.Wait()
	close(failures)
	for failure := range failures {
		t.Fatalf("concurrent Verify() failure: %v", failure)
	}
}

func TestVerifyP99Below300Milliseconds(t *testing.T) {
	proofs := sealedChain(t, "release-perf", artifactDigest(13), "L3")
	policy := Policy{ExpectedChainID: testChainID, ClaimedLevel: "L3"}

	const iterations = 3000
	samples := make([]time.Duration, 0, iterations)
	for index := 0; index < iterations; index++ {
		start := time.Now()
		if _, err := Verify(proofs, policy); err != nil {
			t.Fatalf("Verify() iteration %d error = %v", index, err)
		}
		samples = append(samples, time.Since(start))
	}
	sort.Slice(samples, func(i, j int) bool {
		return samples[i] < samples[j]
	})
	p99Index := (len(samples)*99)/100 - 1
	if p99Index < 0 {
		p99Index = 0
	}
	p99 := samples[p99Index]
	t.Logf("chain verification P99 = %s over %d samples", p99, iterations)
	if p99 > 300*time.Millisecond {
		t.Fatalf("P99 = %s, want <= 300ms", p99)
	}
}

func TestParseAndVerifyP99Below300Milliseconds(t *testing.T) {
	source := makeProofs("release-parse-perf", artifactDigest(14), "L3")
	var raw [3][]byte
	for index := range source {
		encoded, err := json.Marshal(source[index])
		if err != nil {
			t.Fatalf("marshal %s proof: %v", source[index].Stage, err)
		}
		raw[index] = encoded
	}

	const iterations = 2000
	samples := make([]time.Duration, 0, iterations)
	for iteration := 0; iteration < iterations; iteration++ {
		start := time.Now()
		proofs := make([]Proof, 0, 3)
		for index := range raw {
			proof, err := ParseProof(source[index].Stage, raw[index])
			if err != nil {
				t.Fatalf("ParseProof() iteration %d error = %v", iteration, err)
			}
			proofs = append(proofs, proof)
		}
		sealed, err := Seal(proofs)
		if err != nil {
			t.Fatalf("Seal() iteration %d error = %v", iteration, err)
		}
		if _, err := Verify(sealed, Policy{ClaimedLevel: "L3"}); err != nil {
			t.Fatalf("Verify() iteration %d error = %v", iteration, err)
		}
		samples = append(samples, time.Since(start))
	}
	sort.Slice(samples, func(i, j int) bool {
		return samples[i] < samples[j]
	})
	p99Index := (len(samples)*99)/100 - 1
	if p99Index < 0 {
		p99Index = 0
	}
	p99 := samples[p99Index]
	t.Logf("parse+seal+verify P99 = %s over %d samples", p99, iterations)
	if p99 > 300*time.Millisecond {
		t.Fatalf("P99 = %s, want <= 300ms", p99)
	}
}

func TestVerifySequenceOneHundredReleases(t *testing.T) {
	chains := make([]ReleaseChain, 0, 100)
	previousTip := ""
	for index := 1; index <= 100; index++ {
		releaseID := fmt.Sprintf("release-%03d", index)
		proofs := sealedChain(t, releaseID, artifactDigest(uint64(index)), "L3")
		tip, err := TipDigest(proofs)
		if err != nil {
			t.Fatalf("TipDigest(%s) error = %v", releaseID, err)
		}
		chains = append(chains, ReleaseChain{
			ReleaseID:           releaseID,
			Sequence:            uint64(index),
			PreviousChainDigest: previousTip,
			Proofs:              proofs,
		})
		previousTip = tip
	}

	report, err := VerifySequence(chains, Policy{
		ExpectedChainID:  testChainID,
		ClaimedLevel:     "L3",
		AllowDegradation: false,
	})
	if err != nil {
		t.Fatalf("VerifySequence() error = %v", err)
	}
	if report.Status != StatusVerified || report.Decision != DecisionAllow {
		t.Fatalf("unexpected sequence decision: %s", report.Summary())
	}
	if report.Length != 100 || report.VerifiedCount != 100 || len(report.Gaps) != 0 {
		t.Fatalf("unexpected sequence counts/gaps: %s gaps=%v", report.Summary(), report.Gaps)
	}
}

func TestVerifySequenceRejectsGap(t *testing.T) {
	t.Parallel()

	first := sealedChain(t, "release-a", artifactDigest(101), "L3")
	second := sealedChain(t, "release-b", artifactDigest(102), "L3")
	reports, err := VerifySequence([]ReleaseChain{
		{ReleaseID: "release-a", Sequence: 1, Proofs: first},
		{ReleaseID: "release-b", Sequence: 2, PreviousChainDigest: "sha256:wrong", Proofs: second},
	}, Policy{})
	if !errors.Is(err, serrors.ErrorProofChainBroken) {
		t.Fatalf("VerifySequence() error = %v, want broken sequence", err)
	}
	if reports.Status != StatusRejected || reports.Decision != DecisionBlock {
		t.Fatalf("sequence gap must block: %s", reports.Summary())
	}
}

func TestVerifySequenceRejectsNumberGap(t *testing.T) {
	t.Parallel()

	first := sealedChain(t, "release-number-a", artifactDigest(103), "L3")
	second := sealedChain(t, "release-number-b", artifactDigest(104), "L3")
	tip, err := TipDigest(first)
	if err != nil {
		t.Fatalf("TipDigest() error = %v", err)
	}
	report, err := VerifySequence([]ReleaseChain{
		{ReleaseID: "release-number-a", Sequence: 1, Proofs: first},
		{ReleaseID: "release-number-b", Sequence: 3, PreviousChainDigest: tip, Proofs: second},
	}, Policy{})
	if !errors.Is(err, serrors.ErrorProofChainSequence) {
		t.Fatalf("VerifySequence() error = %v, want sequence-number gap", err)
	}
	if report.Status != StatusRejected || len(report.Gaps) == 0 {
		t.Fatalf("sequence-number gap must block: %s", report.Summary())
	}
}

func makeProofs(releaseID, digest, level string) []Proof {
	commit := sourceCommit(releaseID)
	return []Proof{
		{
			Stage:          StageBuild,
			ChainID:        testChainID,
			ReleaseID:      releaseID,
			SourceURI:      "git+https://github.com/example/repo",
			SourceCommit:   commit,
			ArtifactName:   "application",
			ArtifactDigest: digest,
			Environment:    "production",
			DeclaredLevel:  level,
			VerifiedLevel:  level,
			EvidenceDigest: "sha256:build-" + releaseID,
		},
		{
			Stage:          StageRelease,
			ChainID:        testChainID,
			ReleaseID:      releaseID,
			SourceURI:      "git+https://github.com/example/repo",
			SourceCommit:   commit,
			ArtifactName:   "application",
			ArtifactDigest: digest,
			Environment:    "production",
			DeclaredLevel:  level,
			VerifiedLevel:  level,
			EvidenceDigest: "sha256:release-" + releaseID,
		},
		{
			Stage:          StageDeploy,
			ChainID:        testChainID,
			ReleaseID:      releaseID,
			SourceURI:      "git+https://github.com/example/repo",
			SourceCommit:   commit,
			ArtifactName:   "application",
			ArtifactDigest: digest,
			Environment:    "production",
			DeclaredLevel:  level,
			VerifiedLevel:  level,
			EvidenceDigest: "sha256:deploy-" + releaseID,
		},
	}
}

func sealedChain(t *testing.T, releaseID, digest, level string) []Proof {
	t.Helper()
	proofs, err := Seal(makeProofs(releaseID, digest, level))
	if err != nil {
		t.Fatalf("Seal() error = %v", err)
	}
	return proofs
}

func artifactDigest(index uint64) string {
	return fmt.Sprintf("sha256:%064x", index)
}

func sourceCommit(releaseID string) string {
	return "commit-" + releaseID
}

func contains(value, substring string) bool {
	for index := 0; index+len(substring) <= len(value); index++ {
		if value[index:index+len(substring)] == substring {
			return true
		}
	}
	return false
}
