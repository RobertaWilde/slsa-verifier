package proofchain

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	serrors "github.com/slsa-framework/slsa-verifier/v2/errors"
)

const inTotoPayloadType = "application/vnd.in-toto+json"

// Defaults supplies trusted context that a stage-specific attestation may not
// carry, such as the chain identity or the verifier's level conclusion.
type Defaults struct {
	ChainID        string
	ReleaseID      string
	SourceURI      string
	SourceCommit   string
	ArtifactName   string
	ArtifactDigest string
	Environment    string
	DeclaredLevel  string
	VerifiedLevel  string
	PreviousDigest string
}

// ParseProof normalizes a stage-specific attestation into the common chain
// fields. It accepts a raw in-toto statement or a DSSE envelope containing one.
// Field aliases cover v0.2/v1 build provenance, release manifests, and deploy
// records so differing producer schemas converge on one chain vocabulary.
func ParseProof(stage Stage, raw []byte) (Proof, error) {
	return ParseProofWithDefaults(stage, raw, Defaults{})
}

// ParseProofWithDefaults is ParseProof with trusted pipeline context applied
// only where the attestation does not already provide the field.
func ParseProofWithDefaults(stage Stage, raw []byte, defaults Defaults) (Proof, error) {
	if !validStage(stage) {
		return Proof{}, fmt.Errorf("%w: unknown stage %q", serrors.ErrorProofChainInvalid, stage)
	}

	proof, err := parseProof(stage, raw)
	if err != nil {
		return proof, err
	}
	applyDefaults(&proof, defaults)
	proof = normalizeProof(proof)
	if err := validateProof(proof); err != nil {
		return proof, err
	}
	return proof, nil
}

func parseProof(stage Stage, raw []byte) (Proof, error) {
	root, payload, err := decodeAttestation(raw)
	if err != nil {
		return Proof{}, err
	}
	payloadDigest := sha256.Sum256(payload)

	artifactName, subjectDigest := subjectIdentity(root)
	proof := Proof{
		Stage:          stage,
		ChainID:        firstString(root, "chainId", "chain_id", "proofChain.chainId", "proofChain.chain_id"),
		ReleaseID:      firstString(root, "releaseId", "release_id", "proofChain.releaseId", "proofChain.release_id"),
		SourceURI:      firstString(root, "sourceUri", "sourceURI", "proofChain.sourceUri", "proofChain.sourceURI", "source.uri"),
		SourceCommit:   firstString(root, "sourceCommit", "source_commit", "proofChain.sourceCommit", "source.commit", "git.commit"),
		ArtifactName:   artifactName,
		ArtifactDigest: subjectDigest,
		Environment:    firstString(root, "environment", "proofChain.environment", "deployment.environment", "deploy.environment"),
		DeclaredLevel:  firstLevel(root, "declaredLevel", "claimedLevel", "proofChain.declaredLevel", "claim.level", "levels.declared"),
		VerifiedLevel:  firstLevel(root, "verifiedLevel", "conclusionLevel", "proofChain.verifiedLevel", "conclusion.level", "levels.verified", "verifiedLevels"),
		PreviousDigest: firstDigest(root, "previousDigest", "prevDigest", "prevProofDigest", "proofChain.previousDigest"),
		EvidenceDigest: "sha256:" + hex.EncodeToString(payloadDigest[:]),
	}

	if proof.ChainID == "" {
		proof.ChainID = firstString(root,
			"predicate.chainId", "predicate.chain_id", "predicate.proofChain.chainId", "predicate.proofChain.chain_id",
			"predicate.release.chainId", "predicate.deployment.chainId")
	}
	if proof.ReleaseID == "" {
		proof.ReleaseID = firstString(root,
			"predicate.releaseId", "predicate.release_id", "predicate.proofChain.releaseId",
			"predicate.proofChain.release_id", "predicate.release.id", "predicate.deployment.releaseId")
	}
	if proof.SourceURI == "" {
		proof.SourceURI = firstString(root,
			"predicate.sourceUri", "predicate.sourceURI", "predicate.proofChain.sourceUri",
			"predicate.source.uri", "predicate.buildDefinition.resolvedDependencies[0].uri",
			"predicate.invocation.configSource.uri", "predicate.materials[0].uri")
	}
	if proof.SourceCommit == "" {
		proof.SourceCommit = firstString(root,
			"predicate.sourceCommit", "predicate.source_commit", "predicate.proofChain.sourceCommit",
			"predicate.source.commit", "predicate.source.digest.gitCommit",
			"predicate.buildDefinition.resolvedDependencies[0].digest.gitCommit",
			"predicate.invocation.configSource.digest.sha1", "predicate.materials[0].digest.sha1")
	}
	if proof.ArtifactName == "" {
		proof.ArtifactName = firstString(root,
			"artifactName", "artifact.name", "proofChain.artifactName",
			"predicate.artifactName", "predicate.artifact.name", "predicate.image.name")
	}
	if proof.ArtifactDigest == "" {
		proof.ArtifactDigest = firstDigest(root,
			"artifactDigest", "artifact.digest", "artifact.digest.sha256", "proofChain.artifactDigest",
			"predicate.artifactDigest", "predicate.proofChain.artifactDigest",
			"predicate.artifact.digest", "predicate.artifact.digest.sha256",
			"predicate.image.digest", "predicate.image.digest.sha256",
			"predicate.deployment.artifactDigest")
	}
	if proof.Environment == "" {
		proof.Environment = firstString(root,
			"predicate.environment", "predicate.proofChain.environment",
			"predicate.deployment.environment", "predicate.deploy.environment")
	}
	if proof.DeclaredLevel == "" {
		proof.DeclaredLevel = firstLevel(root,
			"predicate.declaredLevel", "predicate.claimedLevel", "predicate.proofChain.declaredLevel",
			"predicate.claim.level", "predicate.levels.declared")
	}
	if proof.VerifiedLevel == "" {
		proof.VerifiedLevel = firstLevel(root,
			"predicate.verifiedLevel", "predicate.conclusionLevel", "predicate.proofChain.verifiedLevel",
			"predicate.conclusion.level", "predicate.levels.verified", "predicate.verifiedLevels")
	}
	if proof.PreviousDigest == "" {
		proof.PreviousDigest = firstDigest(root,
			"predicate.previousDigest", "predicate.prevDigest", "predicate.prevProofDigest",
			"predicate.proofChain.previousDigest")
	}

	return proof, nil
}

func applyDefaults(proof *Proof, defaults Defaults) {
	values := []struct {
		target *string
		value  string
	}{
		{&proof.ChainID, defaults.ChainID},
		{&proof.ReleaseID, defaults.ReleaseID},
		{&proof.SourceURI, defaults.SourceURI},
		{&proof.SourceCommit, defaults.SourceCommit},
		{&proof.ArtifactName, defaults.ArtifactName},
		{&proof.ArtifactDigest, defaults.ArtifactDigest},
		{&proof.Environment, defaults.Environment},
		{&proof.DeclaredLevel, defaults.DeclaredLevel},
		{&proof.VerifiedLevel, defaults.VerifiedLevel},
		{&proof.PreviousDigest, defaults.PreviousDigest},
	}
	for _, value := range values {
		if strings.TrimSpace(*value.target) == "" {
			*value.target = value.value
		}
	}
}

func decodeAttestation(raw []byte) (map[string]any, []byte, error) {
	root, err := decodeJSONObject(raw)
	if err != nil {
		return nil, nil, err
	}

	payloadType, _ := root["payloadType"].(string)
	payloadValue, _ := root["payload"].(string)
	if payloadType == "" || payloadValue == "" || payloadType != inTotoPayloadType {
		return root, raw, nil
	}

	payload, err := decodeBase64(payloadValue)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: decoding DSSE payload: %v", serrors.ErrorProofChainInvalid, err)
	}
	statement, err := decodeJSONObject(payload)
	if err != nil {
		return nil, nil, err
	}
	return statement, payload, nil
}

func decodeBase64(value string) ([]byte, error) {
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err == nil {
		return decoded, nil
	}
	return base64.URLEncoding.DecodeString(value)
}

func decodeJSONObject(raw []byte) (map[string]any, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, fmt.Errorf("%w: decoding JSON: %v", serrors.ErrorProofChainInvalid, err)
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: expected a JSON object", serrors.ErrorProofChainInvalid)
	}
	return object, nil
}

func subjectIdentity(root map[string]any) (string, string) {
	value, ok := lookup(root, "subject")
	if !ok {
		return "", ""
	}
	subjects, ok := value.([]any)
	if !ok || len(subjects) == 0 {
		return "", ""
	}
	first, ok := subjects[0].(map[string]any)
	if !ok {
		return "", ""
	}
	name, _ := first["name"].(string)
	digest, _ := first["digest"].(map[string]any)
	return name, digestMapValue(digest)
}

func firstString(root map[string]any, paths ...string) string {
	for _, path := range paths {
		value, ok := lookup(root, path)
		if !ok {
			continue
		}
		if text, ok := valueToString(value); ok && text != "" {
			return text
		}
	}
	return ""
}

func firstDigest(root map[string]any, paths ...string) string {
	for _, path := range paths {
		value, ok := lookup(root, path)
		if !ok {
			continue
		}
		switch typed := value.(type) {
		case string:
			if typed != "" {
				return normalizeDigestValue(typed)
			}
		case map[string]any:
			if digest := digestMapValue(typed); digest != "" {
				return digest
			}
		}
	}
	return ""
}

func firstLevel(root map[string]any, paths ...string) string {
	for _, path := range paths {
		value, ok := lookup(root, path)
		if !ok {
			continue
		}
		switch typed := value.(type) {
		case string:
			if typed != "" {
				return typed
			}
		case json.Number:
			return typed.String()
		case []any:
			if level := highestLevel(typed); level != "" {
				return level
			}
		}
	}
	return ""
}

func highestLevel(levels []any) string {
	var highest string
	highestRank := -1
	for _, value := range levels {
		level, ok := valueToString(value)
		if !ok || level == "" {
			continue
		}
		rank, rankOK := levelRank(level)
		if !rankOK {
			if highest == "" {
				highest = level
			}
			continue
		}
		if rank > highestRank {
			highestRank = rank
			highest = level
		}
	}
	return highest
}

func digestMapValue(digest map[string]any) string {
	if len(digest) == 0 {
		return ""
	}
	if value, ok := digest["sha256"]; ok {
		if text, ok := valueToString(value); ok && text != "" {
			return normalizeDigestValue("sha256:" + text)
		}
	}
	keys := make([]string, 0, len(digest))
	for key := range digest {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if text, ok := valueToString(digest[key]); ok && text != "" {
			return normalizeDigestValue(key + ":" + text)
		}
	}
	return ""
}

func normalizeDigestValue(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	parts := strings.SplitN(value, ":", 2)
	if len(parts) == 2 {
		return strings.ToLower(parts[0]) + ":" + strings.ToLower(strings.TrimSpace(parts[1]))
	}
	if len(value) == 64 {
		return "sha256:" + strings.ToLower(value)
	}
	return strings.ToLower(value)
}

func valueToString(value any) (string, bool) {
	switch typed := value.(type) {
	case string:
		return typed, true
	case json.Number:
		return typed.String(), true
	case float64:
		return strconv.FormatFloat(typed, 'f', -1, 64), true
	default:
		return "", false
	}
}

func lookup(root map[string]any, path string) (any, bool) {
	if path == "" {
		return root, true
	}
	var current any = root
	segments := strings.Split(path, ".")
	for _, segment := range segments {
		name, indexes, err := parsePathSegment(segment)
		if err != nil {
			return nil, false
		}
		object, ok := current.(map[string]any)
		if !ok {
			return nil, false
		}
		current, ok = object[name]
		if !ok {
			return nil, false
		}
		for _, index := range indexes {
			array, ok := current.([]any)
			if !ok || index < 0 || index >= len(array) {
				return nil, false
			}
			current = array[index]
		}
	}
	return current, true
}

func parsePathSegment(segment string) (string, []int, error) {
	name := segment
	var indexes []int
	if open := strings.IndexByte(segment, '['); open >= 0 {
		name = segment[:open]
		rest := segment[open:]
		for len(rest) > 0 {
			if rest[0] != '[' {
				return "", nil, fmt.Errorf("invalid path index")
			}
			closeIndex := strings.IndexByte(rest, ']')
			if closeIndex < 0 {
				return "", nil, fmt.Errorf("invalid path index")
			}
			index, err := strconv.Atoi(rest[1:closeIndex])
			if err != nil {
				return "", nil, err
			}
			indexes = append(indexes, index)
			rest = rest[closeIndex+1:]
		}
	}
	return name, indexes, nil
}
