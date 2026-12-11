package verify

import (
	"fmt"
	"os"

	"github.com/slsa-framework/slsa-verifier/v2/verifiers/proofchain"
)

// VerifyProofChainCommand verifies a build-release-deploy proof chain.
type VerifyProofChainCommand struct {
	BuildPath   string
	ReleasePath string
	DeployPath  string

	ChainID        string
	ReleaseID      string
	ArtifactDigest string
	SourceCommit   string
	Environment    string
	ClaimedLevel   string

	AllowDegradation bool
	Rollback         bool
	RollbackTip      string
}

// Exec reads the supplied stage proofs, normalizes them, and verifies the chain.
func (c *VerifyProofChainCommand) Exec() (*proofchain.Report, error) {
	paths := []struct {
		stage proofchain.Stage
		path  string
	}{
		{proofchain.StageBuild, c.BuildPath},
		{proofchain.StageRelease, c.ReleasePath},
		{proofchain.StageDeploy, c.DeployPath},
	}

	proofs := make([]proofchain.Proof, 0, len(paths))
	for _, entry := range paths {
		if entry.path == "" {
			continue
		}
		raw, err := os.ReadFile(entry.path)
		if err != nil {
			return nil, fmt.Errorf("reading %s proof: %w", entry.stage, err)
		}
		proof, err := proofchain.ParseProof(entry.stage, raw)
		if err != nil {
			return nil, fmt.Errorf("parsing %s proof: %w", entry.stage, err)
		}
		proofs = append(proofs, proof)
	}

	if len(proofs) == 3 {
		sealed, err := proofchain.Seal(proofs)
		if err != nil {
			return nil, fmt.Errorf("linking proof chain: %w", err)
		}
		proofs = sealed
	}

	policy := proofchain.Policy{
		ExpectedChainID:        c.ChainID,
		ExpectedReleaseID:      c.ReleaseID,
		ExpectedArtifactDigest: c.ArtifactDigest,
		ExpectedSourceCommit:   c.SourceCommit,
		ExpectedEnvironment:    c.Environment,
		ClaimedLevel:           c.ClaimedLevel,
		AllowDegradation:       c.AllowDegradation,
	}
	if c.Rollback {
		return proofchain.VerifyRollback(proofs, proofchain.Target{
			ChainID:        c.ChainID,
			ReleaseID:      c.ReleaseID,
			ArtifactDigest: c.ArtifactDigest,
			SourceCommit:   c.SourceCommit,
			TipDigest:      c.RollbackTip,
		}, policy)
	}
	return proofchain.Verify(proofs, policy)
}
