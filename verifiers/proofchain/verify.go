package proofchain

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	serrors "github.com/slsa-framework/slsa-verifier/v2/errors"
)

// Status is the outcome of chain verification.
type Status string

const (
	StatusVerified Status = "VERIFIED"
	StatusDegraded Status = "DEGRADED"
	StatusRejected Status = "REJECTED"
)

// Decision tells a release controller how to proceed.
type Decision string

const (
	DecisionAllow   Decision = "allow"
	DecisionDegrade Decision = "degrade"
	DecisionBlock   Decision = "block"
)

// Policy controls chain identity and the allowed fallback for missing proofs.
type Policy struct {
	ExpectedChainID        string `json:"expectedChainId,omitempty"`
	ExpectedReleaseID      string `json:"expectedReleaseId,omitempty"`
	ExpectedArtifactDigest string `json:"expectedArtifactDigest,omitempty"`
	ExpectedSourceCommit   string `json:"expectedSourceCommit,omitempty"`
	ExpectedEnvironment    string `json:"expectedEnvironment,omitempty"`
	ClaimedLevel           string `json:"claimedLevel,omitempty"`

	// AllowDegradation permits a missing proof to produce a DEGRADED report
	// instead of a hard rejection. Degradation never authorizes rollback.
	AllowDegradation bool `json:"allowDegradation"`
}

// Target identifies the release that a rollback intends to restore.
type Target struct {
	ChainID        string `json:"chainId,omitempty"`
	ReleaseID      string `json:"releaseId,omitempty"`
	ArtifactDigest string `json:"artifactDigest,omitempty"`
	SourceCommit   string `json:"sourceCommit,omitempty"`
	TipDigest      string `json:"tipDigest,omitempty"`
}

// StageReport is one normalized stage row in a chain report.
type StageReport struct {
	Stage         Stage  `json:"stage"`
	Present       bool   `json:"present"`
	Digest        string `json:"digest,omitempty"`
	DeclaredLevel string `json:"declaredLevel,omitempty"`
	VerifiedLevel string `json:"verifiedLevel,omitempty"`
	LevelMatched  bool   `json:"levelMatched"`
	Detail        string `json:"detail,omitempty"`
}

// LinkReport records whether a stage points at the exact preceding proof.
type LinkReport struct {
	From     Stage  `json:"from"`
	To       Stage  `json:"to"`
	Expected string `json:"expected,omitempty"`
	Actual   string `json:"actual,omitempty"`
	Valid    bool   `json:"valid"`
	Detail   string `json:"detail,omitempty"`
}

// Report is the machine-readable result of chain verification.
type Report struct {
	Status   Status   `json:"status"`
	Decision Decision `json:"decision"`
	Purpose  string   `json:"purpose"`

	ChainID        string `json:"chainId,omitempty"`
	ReleaseID      string `json:"releaseId,omitempty"`
	ClaimedLevel   string `json:"claimedLevel,omitempty"`
	EffectiveLevel string `json:"effectiveLevel,omitempty"`
	LevelMatched   bool   `json:"levelMatched"`

	Complete      bool          `json:"complete"`
	TipDigest     string        `json:"tipDigest,omitempty"`
	Stages        []StageReport `json:"stages"`
	Links         []LinkReport  `json:"links"`
	MissingStages []Stage       `json:"missingStages,omitempty"`

	DegradationReasons []string `json:"degradationReasons,omitempty"`
	Issues             []string `json:"issues,omitempty"`

	RollbackVerifiable bool `json:"rollbackVerifiable"`
}

// Verify validates a build -> release -> deploy chain.
// The input is never mutated. Each call owns its report, so verification is
// safe to run concurrently on shared proofs.
func Verify(proofs []Proof, policy Policy) (*Report, error) {
	report := &Report{
		Status:   StatusRejected,
		Decision: DecisionBlock,
		Purpose:  "release",
		Stages:   make([]StageReport, 0, 3),
		Links:    make([]LinkReport, 0, 2),
	}

	present, missingReasons, issues := collectProofs(proofs)
	report.Stages = stageReports(present, missingReasons)
	issues = append(issues, validatePresent(present)...)
	if len(issues) > 0 {
		return reject(report, issues...)
	}

	fillMissing(report, present, missingReasons)
	report.Complete = len(report.MissingStages) == 0
	report.ClaimedLevel = normalizeLevel(policy.ClaimedLevel)
	if len(present) == 0 {
		return finishIncomplete(report, policy, "no proof supplied")
	}

	referenceStage, referenceProof := firstPresent(present)
	report.ChainID = referenceProof.ChainID
	report.ReleaseID = referenceProof.ReleaseID

	issues = append(issues, consistentFields(referenceStage, referenceProof, present)...)
	issues = append(issues, expectedFields(referenceProof, policy)...)
	if len(issues) > 0 {
		return reject(report, issues...)
	}

	report.EffectiveLevel, report.LevelMatched, issues = evaluateLevels(present, policy)
	if len(issues) > 0 {
		return reject(report, issues...)
	}

	report.Links, report.TipDigest, issues = verifyLinks(present)
	if len(issues) > 0 {
		return reject(report, issues...)
	}

	if !report.Complete {
		report.LevelMatched = false
		return finishIncomplete(report, policy, "")
	}

	report.Status = StatusVerified
	report.Decision = DecisionAllow
	report.RollbackVerifiable = true
	return report, nil
}

func collectProofs(proofs []Proof) (map[Stage]Proof, map[Stage]string, []error) {
	present := make(map[Stage]Proof, 3)
	missingReasons := make(map[Stage]string, 3)
	var issues []error
	for _, proof := range proofs {
		if !validStage(proof.Stage) {
			issues = append(issues, fmt.Errorf("%w: unknown stage %q", serrors.ErrorProofChainInvalid, proof.Stage))
			continue
		}
		if _, exists := present[proof.Stage]; exists {
			issues = append(issues, fmt.Errorf("%w: %s", serrors.ErrorProofChainDuplicateStage, proof.Stage))
			continue
		}
		if _, exists := missingReasons[proof.Stage]; exists {
			issues = append(issues, fmt.Errorf("%w: %s", serrors.ErrorProofChainDuplicateStage, proof.Stage))
			continue
		}
		if proof.Missing {
			missingReasons[proof.Stage] = proof.MissingReason
			continue
		}
		present[proof.Stage] = normalizeProof(proof)
	}
	return present, missingReasons, issues
}

func stageReports(present map[Stage]Proof, missingReasons map[Stage]string) []StageReport {
	reports := make([]StageReport, 0, 3)
	for _, stage := range orderedStages() {
		proof, ok := present[stage]
		if !ok {
			reports = append(reports, StageReport{
				Stage:   stage,
				Present: false,
				Detail:  missingDetail(stage, missingReasons[stage]),
			})
			continue
		}
		stageReport := StageReport{
			Stage:         stage,
			Present:       true,
			DeclaredLevel: proof.DeclaredLevel,
			VerifiedLevel: proof.VerifiedLevel,
			LevelMatched:  levelsEquivalent(proof.DeclaredLevel, proof.VerifiedLevel),
		}
		if digest, err := proof.Digest(); err == nil {
			stageReport.Digest = digest
		}
		reports = append(reports, stageReport)
	}
	return reports
}

func validatePresent(present map[Stage]Proof) []error {
	var issues []error
	for _, stage := range orderedStages() {
		proof, ok := present[stage]
		if !ok {
			continue
		}
		if err := validateProof(proof); err != nil {
			issues = append(issues, err)
		}
		if !levelsEquivalent(proof.DeclaredLevel, proof.VerifiedLevel) {
			issues = append(issues, fmt.Errorf("%w: %s declared %q but verified %q",
				serrors.ErrorProofChainLevelMismatch, stage, proof.DeclaredLevel, proof.VerifiedLevel))
		}
	}
	return issues
}

func fillMissing(report *Report, present map[Stage]Proof, missingReasons map[Stage]string) {
	for _, stage := range orderedStages() {
		if _, ok := present[stage]; ok {
			continue
		}
		report.MissingStages = append(report.MissingStages, stage)
		report.DegradationReasons = append(report.DegradationReasons,
			missingDetail(stage, missingReasons[stage]))
	}
}

type consistencyField struct {
	name     string
	value    string
	normal   func(string) string
	required bool
}

func consistentFields(referenceStage Stage, reference Proof, present map[Stage]Proof) []error {
	fields := []consistencyField{
		{"chainId", reference.ChainID, normalizeField, true},
		{"releaseId", reference.ReleaseID, normalizeField, true},
		{"sourceCommit", reference.SourceCommit, normalizeField, true},
		{"artifactDigest", reference.ArtifactDigest, normalizeDigest, true},
		{"sourceUri", reference.SourceURI, normalizeField, false},
		{"artifactName", reference.ArtifactName, normalizeField, false},
		{"environment", reference.Environment, normalizeField, false},
	}
	var issues []error
	for _, stage := range orderedStages() {
		proof, ok := present[stage]
		if !ok {
			continue
		}
		for _, field := range fields {
			got := field.normal(proofField(proof, field.name))
			want := field.normal(field.value)
			if !field.required && (got == "" || want == "") {
				continue
			}
			if got != want {
				issues = append(issues, fmt.Errorf("%w: %s field %s is %q, expected %q from %s",
					serrors.ErrorProofChainFieldMismatch, stage, field.name, got, want, referenceStage))
			}
		}
	}
	return issues
}

func expectedFields(reference Proof, policy Policy) []error {
	fields := []struct {
		name     string
		expected string
		actual   string
		normal   func(string) string
	}{
		{"chainId", policy.ExpectedChainID, reference.ChainID, normalizeField},
		{"releaseId", policy.ExpectedReleaseID, reference.ReleaseID, normalizeField},
		{"artifactDigest", policy.ExpectedArtifactDigest, reference.ArtifactDigest, normalizeDigest},
		{"sourceCommit", policy.ExpectedSourceCommit, reference.SourceCommit, normalizeField},
		{"environment", policy.ExpectedEnvironment, reference.Environment, normalizeField},
	}
	var issues []error
	for _, field := range fields {
		if field.expected == "" {
			continue
		}
		want := field.normal(field.expected)
		got := field.normal(field.actual)
		if want != got {
			issues = append(issues, fmt.Errorf("%w: %s is %q, expected %q",
				serrors.ErrorProofChainFieldMismatch, field.name, got, want))
		}
	}
	return issues
}

func evaluateLevels(present map[Stage]Proof, policy Policy) (string, bool, []error) {
	effective := minimumLevel(present)
	matched := stagesLevelsMatch(present)
	if len(present) == 3 && policy.ClaimedLevel != "" &&
		!levelsEquivalent(policy.ClaimedLevel, effective) {
		return effective, false, []error{fmt.Errorf("%w: claimed level %q but chain concludes %q",
			serrors.ErrorProofChainLevelMismatch, policy.ClaimedLevel, effective)}
	}
	return effective, matched, nil
}

func verifyLinks(present map[Stage]Proof) ([]LinkReport, string, []error) {
	var links []LinkReport
	var tip string
	var issues []error
	for _, stage := range orderedStages() {
		current, ok := present[stage]
		if !ok {
			continue
		}
		if stage == StageBuild {
			if current.PreviousDigest != "" {
				issues = append(issues, fmt.Errorf("%w: build proof has a previous digest",
					serrors.ErrorProofChainBroken))
			}
			continue
		}

		previousStage := previousStageOf(stage)
		previous, previousPresent := present[previousStage]
		link := LinkReport{From: previousStage, To: stage, Actual: current.PreviousDigest}
		if !previousPresent {
			link.Detail = fmt.Sprintf("predecessor %s proof is missing", previousStage)
			links = append(links, link)
			continue
		}
		expected, err := previous.Digest()
		if err != nil {
			issues = append(issues, err)
			links = append(links, link)
			continue
		}
		link.Expected = expected
		link.Valid = normalizeDigest(current.PreviousDigest) == normalizeDigest(expected)
		if !link.Valid {
			link.Detail = fmt.Sprintf("expected predecessor digest %q, got %q", expected, current.PreviousDigest)
			issues = append(issues, fmt.Errorf("%w: %s -> %s", serrors.ErrorProofChainBroken, previousStage, stage))
		}
		links = append(links, link)
		if stage == StageDeploy {
			tip = current.DigestOrEmpty()
		}
	}
	return links, tip, issues
}

func finishIncomplete(report *Report, policy Policy, detail string) (*Report, error) {
	if policy.AllowDegradation {
		return degrade(report)
	}
	if detail != "" {
		return reject(report, fmt.Errorf("%w: %s", serrors.ErrorProofChainIncomplete, detail))
	}
	return reject(report, fmt.Errorf("%w: missing stage(s): %s",
		serrors.ErrorProofChainIncomplete, joinStages(report.MissingStages)))
}

// VerifyRollback validates that a rollback target has a complete, verifiable
// chain. A missing proof may degrade, but it deliberately cannot mark the
// rollback as verifiable.
func VerifyRollback(proofs []Proof, target Target, policy Policy) (*Report, error) {
	if target.ChainID != "" {
		policy.ExpectedChainID = target.ChainID
	}
	if target.ReleaseID != "" {
		policy.ExpectedReleaseID = target.ReleaseID
	}
	if target.ArtifactDigest != "" {
		policy.ExpectedArtifactDigest = target.ArtifactDigest
	}
	if target.SourceCommit != "" {
		policy.ExpectedSourceCommit = target.SourceCommit
	}

	report, err := Verify(proofs, policy)
	report.Purpose = "rollback"
	if target.TipDigest != "" {
		expected := normalizeDigest(target.TipDigest)
		actual := normalizeDigest(report.TipDigest)
		switch {
		case report.Complete && actual != expected:
			report.Status = StatusRejected
			report.Decision = DecisionBlock
			report.RollbackVerifiable = false
			issue := fmt.Errorf("%w: expected tip %q, got %q",
				serrors.ErrorProofChainRollback, expected, actual)
			report.Issues = append(report.Issues, issue.Error())
			return report, errors.Join(err, issue)
		case !report.Complete:
			reason := fmt.Sprintf("rollback target %s is not verifiable: chain is incomplete", report.ReleaseID)
			report.DegradationReasons = append(report.DegradationReasons, reason)
		}
	}
	if report.Status == StatusVerified {
		report.RollbackVerifiable = true
	} else {
		report.RollbackVerifiable = false
		if report.Status == StatusDegraded {
			report.DegradationReasons = append(report.DegradationReasons,
				"degraded verification cannot authorize rollback; manual release-owner approval is required")
		}
	}
	return report, err
}

func normalizeProof(p Proof) Proof {
	p.ChainID = normalizeField(p.ChainID)
	p.ReleaseID = normalizeField(p.ReleaseID)
	p.SourceURI = normalizeField(p.SourceURI)
	p.SourceCommit = normalizeField(p.SourceCommit)
	p.ArtifactName = normalizeField(p.ArtifactName)
	p.ArtifactDigest = normalizeDigest(p.ArtifactDigest)
	p.Environment = normalizeField(p.Environment)
	p.DeclaredLevel = normalizeLevel(p.DeclaredLevel)
	p.VerifiedLevel = normalizeLevel(p.VerifiedLevel)
	p.PreviousDigest = normalizeDigest(p.PreviousDigest)
	p.EvidenceDigest = normalizeDigest(p.EvidenceDigest)
	p.MissingReason = strings.TrimSpace(p.MissingReason)
	return p
}

func firstPresent(present map[Stage]Proof) (Stage, Proof) {
	for _, stage := range orderedStages() {
		if proof, ok := present[stage]; ok {
			return stage, proof
		}
	}
	return "", Proof{}
}

func proofField(proof Proof, name string) string {
	switch name {
	case "chainId":
		return proof.ChainID
	case "releaseId":
		return proof.ReleaseID
	case "sourceCommit":
		return proof.SourceCommit
	case "artifactDigest":
		return proof.ArtifactDigest
	case "sourceUri":
		return proof.SourceURI
	case "artifactName":
		return proof.ArtifactName
	case "environment":
		return proof.Environment
	default:
		return ""
	}
}

func previousStageOf(stage Stage) Stage {
	switch stage {
	case StageRelease:
		return StageBuild
	case StageDeploy:
		return StageRelease
	default:
		return ""
	}
}

func stagesLevelsMatch(present map[Stage]Proof) bool {
	for _, proof := range present {
		if !levelsEquivalent(proof.DeclaredLevel, proof.VerifiedLevel) {
			return false
		}
	}
	return true
}

func minimumLevel(present map[Stage]Proof) string {
	var minimum string
	minimumRank := int(^uint(0) >> 1)
	for _, proof := range present {
		rank, ok := levelRank(proof.VerifiedLevel)
		if !ok {
			if minimum == "" {
				minimum = proof.VerifiedLevel
			} else if !levelsEquivalent(minimum, proof.VerifiedLevel) {
				return ""
			}
			continue
		}
		if rank < minimumRank {
			minimumRank = rank
			minimum = proof.VerifiedLevel
		}
	}
	return minimum
}

func levelsEquivalent(left, right string) bool {
	left = normalizeLevel(left)
	right = normalizeLevel(right)
	if left == "" || right == "" {
		return false
	}
	if left == right {
		return true
	}
	leftTrack, leftRank, leftOK := parseLevel(left)
	rightTrack, rightRank, rightOK := parseLevel(right)
	if !leftOK || !rightOK {
		return false
	}
	if leftTrack != "" && rightTrack != "" && leftTrack != rightTrack {
		return false
	}
	return leftRank == rightRank
}

func levelRank(level string) (int, bool) {
	_, rank, ok := parseLevel(normalizeLevel(level))
	return rank, ok
}

func parseLevel(level string) (string, int, bool) {
	level = normalizeLevel(level)
	if level == "" {
		return "", 0, false
	}
	if rank, err := strconv.Atoi(level); err == nil {
		return "", rank, true
	}
	if strings.HasPrefix(level, "L") {
		if rank, err := strconv.Atoi(strings.TrimPrefix(level, "L")); err == nil {
			return "", rank, true
		}
	}
	if !strings.HasPrefix(level, "SLSA_") {
		return "", 0, false
	}
	parts := strings.SplitN(level, "_", 4)
	if len(parts) != 4 || parts[2] != "LEVEL" {
		return "", 0, false
	}
	rank, err := strconv.Atoi(parts[3])
	if err != nil {
		return "", 0, false
	}
	return parts[1], rank, true
}

func missingDetail(stage Stage, reason string) string {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return fmt.Sprintf("missing %s proof; the three stages cannot be verified end to end", stage)
	}
	return fmt.Sprintf("missing %s proof: %s", stage, reason)
}

func joinStages(stages []Stage) string {
	values := make([]string, 0, len(stages))
	for _, stage := range stages {
		values = append(values, string(stage))
	}
	return strings.Join(values, ", ")
}

func reject(report *Report, issues ...error) (*Report, error) {
	report.Status = StatusRejected
	report.Decision = DecisionBlock
	report.RollbackVerifiable = false
	for _, issue := range issues {
		if issue != nil {
			report.Issues = append(report.Issues, issue.Error())
		}
	}
	return report, errors.Join(issues...)
}

func degrade(report *Report) (*Report, error) {
	report.Status = StatusDegraded
	report.Decision = DecisionDegrade
	report.RollbackVerifiable = false
	return report, nil
}

// DigestOrEmpty returns the proof digest or an empty string for invalid input.
func (p Proof) DigestOrEmpty() string {
	digest, err := p.Digest()
	if err != nil {
		return ""
	}
	return digest
}

// Explanation renders a concise human-readable report for a release controller.
func (r *Report) Explanation() string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "status=%s decision=%s purpose=%s\n", r.Status, r.Decision, r.Purpose)
	if r.ChainID != "" {
		fmt.Fprintf(&builder, "chainId=%s releaseId=%s\n", r.ChainID, r.ReleaseID)
	}
	if r.ClaimedLevel != "" || r.EffectiveLevel != "" {
		fmt.Fprintf(&builder, "claimedLevel=%s effectiveLevel=%s levelMatched=%t\n",
			r.ClaimedLevel, r.EffectiveLevel, r.LevelMatched)
	}
	fmt.Fprintf(&builder, "complete=%t tipDigest=%s rollbackVerifiable=%t\n",
		r.Complete, r.TipDigest, r.RollbackVerifiable)
	for _, stage := range r.Stages {
		if !stage.Present {
			fmt.Fprintf(&builder, "- %s: missing (%s)\n", stage.Stage, stage.Detail)
			continue
		}
		fmt.Fprintf(&builder, "- %s: digest=%s declared=%s verified=%s levelMatched=%t\n",
			stage.Stage, stage.Digest, stage.DeclaredLevel, stage.VerifiedLevel, stage.LevelMatched)
	}
	for _, link := range r.Links {
		fmt.Fprintf(&builder, "link %s->%s: valid=%t expected=%s actual=%s\n",
			link.From, link.To, link.Valid, link.Expected, link.Actual)
	}
	for _, reason := range r.DegradationReasons {
		fmt.Fprintf(&builder, "degradation: %s\n", reason)
	}
	for _, issue := range r.Issues {
		fmt.Fprintf(&builder, "issue: %s\n", issue)
	}
	return builder.String()
}
