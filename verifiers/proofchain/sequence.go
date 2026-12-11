package proofchain

import (
	"errors"
	"fmt"
	"strings"

	serrors "github.com/slsa-framework/slsa-verifier/v2/errors"
)

// ReleaseChain is one release cycle in a run of consecutive releases.
type ReleaseChain struct {
	ReleaseID           string  `json:"releaseId"`
	Sequence            uint64  `json:"sequence,omitempty"`
	PreviousChainDigest string  `json:"previousChainDigest,omitempty"`
	Proofs              []Proof `json:"proofs"`
}

// SequenceReport is the result of validating consecutive release chains.
type SequenceReport struct {
	Status   Status   `json:"status"`
	Decision Decision `json:"decision"`

	Length        int       `json:"length"`
	VerifiedCount int       `json:"verifiedCount"`
	DegradedCount int       `json:"degradedCount"`
	RejectedCount int       `json:"rejectedCount"`
	Gaps          []string  `json:"gaps,omitempty"`
	Chains        []*Report `json:"chains"`
	Issues        []string  `json:"issues,omitempty"`
}

// VerifySequence validates a run of release chains and their predecessor
// links. Every chain is independently race-free; sequence validation only
// uses call-local state.
func VerifySequence(chains []ReleaseChain, policy Policy) (*SequenceReport, error) {
	report := &SequenceReport{
		Status:   StatusVerified,
		Decision: DecisionAllow,
		Length:   len(chains),
		Chains:   make([]*Report, 0, len(chains)),
	}
	if len(chains) == 0 {
		report.Status = StatusRejected
		report.Decision = DecisionBlock
		return report, fmt.Errorf("%w: no release chains supplied", serrors.ErrorProofChainSequence)
	}

	numbersEnabled := hasSequenceNumbers(chains)
	sequenceGaps := missingSequenceNumbers(chains, numbersEnabled)
	report.Gaps = append(report.Gaps, sequenceGaps...)

	seenReleases := make(map[string]bool, len(chains))
	var hardIssues []error
	for _, gap := range sequenceGaps {
		hardIssues = append(hardIssues, fmt.Errorf("%w: %s", serrors.ErrorProofChainSequence, gap))
	}
	for index, chain := range chains {
		chainReport, chainIssues := verifyReleaseChain(chain, policy, seenReleases)
		report.Chains = append(report.Chains, chainReport)
		hardIssues = append(hardIssues, chainIssues...)

		if index > 0 {
			linkIssues := verifySequenceLink(chains[index-1], chain, report.Chains[index-1], report,
				numbersEnabled, policy.AllowDegradation)
			hardIssues = append(hardIssues, linkIssues...)
		}
	}

	return finalizeSequence(report, hardIssues)
}

func hasSequenceNumbers(chains []ReleaseChain) bool {
	for _, chain := range chains {
		if chain.Sequence > 0 {
			return true
		}
	}
	return false
}

func missingSequenceNumbers(chains []ReleaseChain, enabled bool) []string {
	if !enabled {
		return nil
	}
	var gaps []string
	for index, chain := range chains {
		if chain.Sequence == 0 {
			gaps = append(gaps, fmt.Sprintf("release %q at position %d has no sequence number",
				chain.ReleaseID, index))
		}
	}
	return gaps
}

func verifyReleaseChain(chain ReleaseChain, policy Policy,
	seenReleases map[string]bool,
) (*Report, []error) {
	var issues []error
	if chain.ReleaseID != "" {
		if seenReleases[chain.ReleaseID] {
			issues = append(issues, fmt.Errorf("%w: duplicate releaseId %q",
				serrors.ErrorProofChainSequence, chain.ReleaseID))
		}
		seenReleases[chain.ReleaseID] = true
	}

	chainPolicy := policy
	if chain.ReleaseID != "" {
		chainPolicy.ExpectedReleaseID = chain.ReleaseID
	}
	chainReport, err := Verify(chain.Proofs, chainPolicy)
	if err != nil {
		issues = append(issues, err)
	}
	if chain.ReleaseID != "" && chainReport.ReleaseID != "" &&
		normalizeField(chainReport.ReleaseID) != normalizeField(chain.ReleaseID) {
		issues = append(issues, fmt.Errorf("%w: sequence releaseId %q but proof chain has %q",
			serrors.ErrorProofChainSequence, chain.ReleaseID, chainReport.ReleaseID))
	}
	return chainReport, issues
}

func verifySequenceLink(previous ReleaseChain, current ReleaseChain, previousReport *Report,
	report *SequenceReport, numbersEnabled, allowDegradation bool,
) []error {
	var issues []error
	if numbersEnabled && previous.Sequence > 0 && current.Sequence > 0 &&
		current.Sequence != previous.Sequence+1 {
		reason := fmt.Sprintf("sequence jumped from %d to %d at release %q",
			previous.Sequence, current.Sequence, current.ReleaseID)
		report.Gaps = append(report.Gaps, reason)
		issues = append(issues, fmt.Errorf("%w: %s", serrors.ErrorProofChainSequence, reason))
	}

	actual := normalizeDigest(current.PreviousChainDigest)
	expected := normalizeDigest(previousReport.TipDigest)
	switch {
	case actual == "":
		reason := fmt.Sprintf("release %q does not reference the previous release", current.ReleaseID)
		report.Gaps = append(report.Gaps, reason)
		issues = append(issues, fmt.Errorf("%w: %s", serrors.ErrorProofChainBroken, reason))
	case expected == "":
		reason := fmt.Sprintf("release %q cannot link to %q because the previous chain has no deploy tip",
			current.ReleaseID, previous.ReleaseID)
		report.Gaps = append(report.Gaps, reason)
		if previousReport.Status == StatusDegraded && allowDegradation {
			report.Status = StatusDegraded
			report.Decision = DecisionDegrade
		} else {
			issues = append(issues, fmt.Errorf("%w: %s", serrors.ErrorProofChainBroken, reason))
		}
	case actual != expected:
		issues = append(issues, fmt.Errorf("%w: release %q references %q, expected %q",
			serrors.ErrorProofChainBroken, current.ReleaseID, actual, expected))
	}
	return issues
}

func finalizeSequence(report *SequenceReport, hardIssues []error) (*SequenceReport, error) {
	for _, chainReport := range report.Chains {
		switch chainReport.Status {
		case StatusVerified:
			report.VerifiedCount++
		case StatusDegraded:
			report.DegradedCount++
			if report.Status != StatusRejected {
				report.Status = StatusDegraded
				report.Decision = DecisionDegrade
			}
		case StatusRejected:
			report.RejectedCount++
			report.Status = StatusRejected
			report.Decision = DecisionBlock
		}
	}
	if len(report.Gaps) > 0 && report.Status == StatusVerified {
		report.Status = StatusDegraded
		report.Decision = DecisionDegrade
	}
	if len(hardIssues) == 0 {
		return report, nil
	}
	report.Status = StatusRejected
	report.Decision = DecisionBlock
	for _, issue := range hardIssues {
		report.Issues = append(report.Issues, issue.Error())
	}
	return report, errors.Join(hardIssues...)
}

// Summary renders a short human-readable sequence explanation.
func (r *SequenceReport) Summary() string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "%s: %d release chains, verified=%d degraded=%d rejected=%d",
		r.Status, r.Length, r.VerifiedCount, r.DegradedCount, r.RejectedCount)
	if len(r.Gaps) > 0 {
		fmt.Fprintf(&builder, ", gaps=%s", strings.Join(r.Gaps, "; "))
	}
	return builder.String()
}
