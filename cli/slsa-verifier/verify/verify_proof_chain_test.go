package verify

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/slsa-framework/slsa-verifier/v2/verifiers/proofchain"
)

const chainTestDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func TestVerifyProofChainCommandExec(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	buildPath := writeProof(t, dir, "build.json", proofchain.Proof{
		Stage:          proofchain.StageBuild,
		ChainID:        "production",
		ReleaseID:      "release-cli",
		SourceCommit:   "commit-cli",
		ArtifactName:   "application",
		ArtifactDigest: chainTestDigest,
		Environment:    "production",
		DeclaredLevel:  "L3",
		VerifiedLevel:  "L3",
	})
	releasePath := writeProof(t, dir, "release.json", proofchain.Proof{
		Stage:          proofchain.StageRelease,
		ChainID:        "production",
		ReleaseID:      "release-cli",
		SourceCommit:   "commit-cli",
		ArtifactName:   "application",
		ArtifactDigest: chainTestDigest,
		Environment:    "production",
		DeclaredLevel:  "L3",
		VerifiedLevel:  "L3",
	})
	deployPath := writeProof(t, dir, "deploy.json", proofchain.Proof{
		Stage:          proofchain.StageDeploy,
		ChainID:        "production",
		ReleaseID:      "release-cli",
		SourceCommit:   "commit-cli",
		ArtifactName:   "application",
		ArtifactDigest: chainTestDigest,
		Environment:    "production",
		DeclaredLevel:  "L3",
		VerifiedLevel:  "L3",
	})

	command := &VerifyProofChainCommand{
		BuildPath:    buildPath,
		ReleasePath:  releasePath,
		DeployPath:   deployPath,
		ChainID:      "production",
		ReleaseID:    "release-cli",
		ClaimedLevel: "L3",
		Environment:  "production",
	}
	report, err := command.Exec()
	if err != nil {
		t.Fatalf("Exec() error = %v", err)
	}
	if report.Status != proofchain.StatusVerified || !report.RollbackVerifiable {
		t.Fatalf("unexpected report: %s", report.Explanation())
	}
}

func TestVerifyProofChainCommandMissingProofDegrades(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	buildPath := writeProof(t, dir, "build.json", proofchain.Proof{
		Stage:          proofchain.StageBuild,
		ChainID:        "production",
		ReleaseID:      "release-cli-gap",
		SourceCommit:   "commit-cli",
		ArtifactName:   "application",
		ArtifactDigest: chainTestDigest,
		DeclaredLevel:  "L3",
		VerifiedLevel:  "L3",
	})
	deployPath := writeProof(t, dir, "deploy.json", proofchain.Proof{
		Stage:          proofchain.StageDeploy,
		ChainID:        "production",
		ReleaseID:      "release-cli-gap",
		SourceCommit:   "commit-cli",
		ArtifactName:   "application",
		ArtifactDigest: chainTestDigest,
		DeclaredLevel:  "L3",
		VerifiedLevel:  "L3",
	})

	command := &VerifyProofChainCommand{
		BuildPath:        buildPath,
		DeployPath:       deployPath,
		ClaimedLevel:     "L3",
		AllowDegradation: true,
	}
	report, err := command.Exec()
	if err != nil {
		t.Fatalf("Exec() error = %v", err)
	}
	if report.Status != proofchain.StatusDegraded || report.RollbackVerifiable {
		t.Fatalf("missing release proof must degrade: %s", report.Explanation())
	}
	if len(report.DegradationReasons) == 0 {
		t.Fatalf("degraded report has no explanation")
	}
}

func writeProof(t *testing.T, dir, name string, proof proofchain.Proof) string {
	t.Helper()
	encoded, err := json.Marshal(proof)
	if err != nil {
		t.Fatalf("marshal %s: %v", name, err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, encoded, 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return path
}
