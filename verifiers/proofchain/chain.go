// Package proofchain links build, release, and deploy proofs into one
// content-addressed verification chain.
package proofchain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	serrors "github.com/slsa-framework/slsa-verifier/v2/errors"
)

// Stage identifies one leg of a release proof chain.
type Stage string

const (
	StageBuild   Stage = "build"
	StageRelease Stage = "release"
	StageDeploy  Stage = "deploy"
)

const proofDigestVersion = "proofchain/v1"

// Proof is the normalized, verifiable view of one stage attestation.
// It intentionally contains the fields shared by all three stages so a proof
// does not need to carry stage-specific JSON field names into the chain.
type Proof struct {
	Stage   Stage  `json:"stage"`
	ChainID string `json:"chainId"`

	// ReleaseID identifies one release. ChainID identifies the environment or
	// policy lineage that must remain stable across all three stages.
	ReleaseID string `json:"releaseId"`

	SourceURI    string `json:"sourceUri,omitempty"`
	SourceCommit string `json:"sourceCommit"`

	ArtifactName   string `json:"artifactName,omitempty"`
	ArtifactDigest string `json:"artifactDigest"`
	Environment    string `json:"environment,omitempty"`

	// DeclaredLevel is what the producer claimed. VerifiedLevel is the
	// conclusion reached by the stage verifier. They must agree.
	DeclaredLevel string `json:"declaredLevel"`
	VerifiedLevel string `json:"verifiedLevel"`

	// PreviousDigest is the digest of the immediately preceding stage proof.
	// It is empty only for the build proof, which is the chain root.
	PreviousDigest string `json:"previousDigest,omitempty"`

	// EvidenceDigest binds the normalized proof to the signed attestation
	// payload it was extracted from. It is optional for callers that already
	// verified and normalized the proof themselves.
	EvidenceDigest string `json:"evidenceDigest,omitempty"`

	// Missing represents a known gap. A missing proof never participates in a
	// digest and cannot be used as a chain link.
	Missing       bool   `json:"missing,omitempty"`
	MissingReason string `json:"missingReason,omitempty"`
}

type digestMaterial struct {
	Version        string `json:"version"`
	Stage          Stage  `json:"stage"`
	ChainID        string `json:"chainId"`
	ReleaseID      string `json:"releaseId"`
	SourceURI      string `json:"sourceUri"`
	SourceCommit   string `json:"sourceCommit"`
	ArtifactName   string `json:"artifactName"`
	ArtifactDigest string `json:"artifactDigest"`
	Environment    string `json:"environment"`
	DeclaredLevel  string `json:"declaredLevel"`
	VerifiedLevel  string `json:"verifiedLevel"`
	PreviousDigest string `json:"previousDigest"`
	EvidenceDigest string `json:"evidenceDigest"`
}

// Digest returns the canonical SHA-256 digest of a present proof.
// The same normalized fields always produce the same digest; changing any
// field or the bound evidence digest changes the result.
func (p Proof) Digest() (string, error) {
	if err := validateProof(p); err != nil {
		return "", err
	}

	material := digestMaterial{
		Version:        proofDigestVersion,
		Stage:          p.Stage,
		ChainID:        normalizeField(p.ChainID),
		ReleaseID:      normalizeField(p.ReleaseID),
		SourceURI:      normalizeField(p.SourceURI),
		SourceCommit:   normalizeField(p.SourceCommit),
		ArtifactName:   normalizeField(p.ArtifactName),
		ArtifactDigest: normalizeDigest(p.ArtifactDigest),
		Environment:    normalizeField(p.Environment),
		DeclaredLevel:  normalizeLevel(p.DeclaredLevel),
		VerifiedLevel:  normalizeLevel(p.VerifiedLevel),
		PreviousDigest: normalizeDigest(p.PreviousDigest),
		EvidenceDigest: normalizeDigest(p.EvidenceDigest),
	}
	encoded, err := json.Marshal(material)
	if err != nil {
		return "", fmt.Errorf("%w: encoding digest material: %v", serrors.ErrorProofChainInvalid, err)
	}
	sum := sha256.Sum256(encoded)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// Seal links a complete three-stage chain. It returns a copy so concurrent
// callers can share the input safely.
func Seal(proofs []Proof) ([]Proof, error) {
	if len(proofs) != 3 {
		return nil, fmt.Errorf("%w: got %d proofs, want build, release, deploy", serrors.ErrorProofChainIncomplete, len(proofs))
	}

	ordered := append([]Proof(nil), proofs...)
	sort.Slice(ordered, func(i, j int) bool {
		return stageRank(ordered[i].Stage) < stageRank(ordered[j].Stage)
	})
	for index := range ordered {
		if ordered[index].Stage != stageAt(index) {
			return nil, fmt.Errorf("%w: expected %s at position %d, got %s",
				serrors.ErrorProofChainInvalid, stageAt(index), index, ordered[index].Stage)
		}
	}
	if ordered[0].PreviousDigest != "" {
		return nil, fmt.Errorf("%w: build proof must not have a previous digest", serrors.ErrorProofChainInvalid)
	}

	buildDigest, err := ordered[0].Digest()
	if err != nil {
		return nil, err
	}
	ordered[1].PreviousDigest = buildDigest
	releaseDigest, err := ordered[1].Digest()
	if err != nil {
		return nil, err
	}
	ordered[2].PreviousDigest = releaseDigest

	return ordered, nil
}

// TipDigest returns the digest of the deploy proof, which is the identity a
// rollback record or the next release in a sequence should reference.
func TipDigest(proofs []Proof) (string, error) {
	for _, proof := range proofs {
		if proof.Stage == StageDeploy && !proof.Missing {
			return proof.Digest()
		}
	}
	return "", fmt.Errorf("%w: deploy proof is missing", serrors.ErrorProofChainIncomplete)
}

func validateProof(p Proof) error {
	if !validStage(p.Stage) {
		return fmt.Errorf("%w: unknown stage %q", serrors.ErrorProofChainInvalid, p.Stage)
	}
	if p.Missing {
		return fmt.Errorf("%w: missing %s proof cannot be digested", serrors.ErrorProofChainInvalid, p.Stage)
	}
	required := []struct {
		name  string
		value string
	}{
		{"chainId", p.ChainID},
		{"releaseId", p.ReleaseID},
		{"sourceCommit", p.SourceCommit},
		{"artifactDigest", p.ArtifactDigest},
		{"declaredLevel", p.DeclaredLevel},
		{"verifiedLevel", p.VerifiedLevel},
	}
	for _, field := range required {
		if strings.TrimSpace(field.value) == "" {
			return fmt.Errorf("%w: empty %s in %s proof", serrors.ErrorProofChainInvalid, field.name, p.Stage)
		}
	}
	return nil
}

func validStage(stage Stage) bool {
	switch stage {
	case StageBuild, StageRelease, StageDeploy:
		return true
	default:
		return false
	}
}

func stageRank(stage Stage) int {
	switch stage {
	case StageBuild:
		return 0
	case StageRelease:
		return 1
	case StageDeploy:
		return 2
	default:
		return 3
	}
}

func stageAt(index int) Stage {
	switch index {
	case 0:
		return StageBuild
	case 1:
		return StageRelease
	case 2:
		return StageDeploy
	default:
		return ""
	}
}

func orderedStages() []Stage {
	return []Stage{StageBuild, StageRelease, StageDeploy}
}

func normalizeField(value string) string {
	return strings.TrimSpace(value)
}

func normalizeDigest(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

func normalizeLevel(value string) string {
	return strings.ToUpper(strings.TrimSpace(value))
}
