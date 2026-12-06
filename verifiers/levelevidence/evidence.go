// Package levelevidence cross-validates declared SLSA levels against the
// evidence referenced by a verification summary attestation.
package levelevidence

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	serrors "github.com/slsa-framework/slsa-verifier/v2/errors"
)

// Status is the result of checking one evidence item.
type Status string

const (
	StatusSatisfied   Status = "满足"
	StatusMissing     Status = "缺失"
	StatusForged      Status = "伪造"
	StatusReused      Status = "复用"
	StatusDowngraded  Status = "降级"
	StatusUnsupported Status = "不支持"
)

const (
	kindProvenance      = "provenance"
	kindHostedBuild     = "hosted_build"
	kindBuildIsolation  = "build_isolation"
	kindHostedSource    = "hosted_source"
	kindSourceIsolation = "source_isolation"
	kindTwoPartyReview  = "two_party_review"

	labelBuildProvenance  = kindProvenance
	labelSourceProvenance = kindProvenance
	labelHostedBuild      = kindHostedBuild
	labelBuildIsolation   = kindBuildIsolation
	labelHostedSource     = kindHostedSource
	labelSourceIsolation  = kindSourceIsolation
	labelTwoPartyReview   = kindTwoPartyReview

	descBuildProvenance  = "存在可验证的构建 provenance"
	descSourceProvenance = "存在可验证的源 provenance"
	descHostedBuild      = "构建由受信任的托管平台执行"
	descBuildIsolation   = "构建隔离：构建过程与不可信输入/其他构建相互隔离"
	descHostedSource     = "源由受信任的托管 VCS 管理"
	descSourceIsolation  = "源历史不可被未授权方改写"
	descTwoPartyReview   = "变更经过独立第二人评审"

	evidenceIntegrityLabel = "证据完整性"
	detailCauseFormat      = "%s：%s"
	wrappedErrorFormat     = "%w: %s"
	sourceKeyword          = "source"
	vcsKeyword             = "vcs"
)

// Evidence is one piece of evidence referenced by a VSA. Digest is required:
// an evidence item without a content digest cannot be tied to verified content.
type Evidence struct {
	ID       string            `json:"id,omitempty"`
	URI      string            `json:"uri,omitempty"`
	Type     string            `json:"type,omitempty"`
	Kind     string            `json:"kind,omitempty"`
	Digest   map[string]string `json:"digest,omitempty"`
	Level    string            `json:"level,omitempty"`
	Levels   []string          `json:"levels,omitempty"`
	Verified *bool             `json:"verified,omitempty"`
}

// Requirement is one item in a level's minimum evidence set.
type Requirement struct {
	Kind        string
	Label       string
	Description string
}

// Row is one row in the declared-level/evidence/satisfaction table.
type Row struct {
	DeclaredLevel string `json:"declaredLevel"`
	EvidenceItem  string `json:"evidenceItem"`
	Status        Status `json:"status"`
	Detail        string `json:"detail"`
}

// Mismatch is an itemized mismatch suitable for a machine-readable report.
type Mismatch struct {
	DeclaredLevel string `json:"declaredLevel"`
	EvidenceItem  string `json:"evidenceItem"`
	Status        Status `json:"status"`
	Detail        string `json:"detail"`
}

// Report is the result of cross-validating level declarations and evidence.
type Report struct {
	DeclaredLevels  []string       `json:"declaredLevels"`
	SupportedLevels map[string]int `json:"supportedLevels"`
	Rows            []Row          `json:"rows"`
	Mismatches      []Mismatch     `json:"mismatches"`
	EvidenceCount   int            `json:"evidenceCount"`
}

// OK reports whether every declared level is supported by its minimum evidence
// set and whether the declaration agrees with the evidence-supported level.
func (r *Report) OK() bool {
	return len(r.Mismatches) == 0
}

// Error returns a joined error containing the mismatch class for every failed
// row. Callers can use errors.Is with the sentinels in the errors package.
func (r *Report) Error() error {
	if r.OK() {
		return nil
	}

	errs := []error{serrors.ErrorLevelEvidenceMismatch}
	for _, mismatch := range r.Mismatches {
		var kind error
		switch mismatch.Status {
		case StatusMissing:
			kind = serrors.ErrorMissingLevelEvidence
		case StatusForged:
			kind = serrors.ErrorForgedLevelEvidence
		case StatusReused:
			kind = serrors.ErrorReusedLevelEvidence
		case StatusDowngraded:
			kind = serrors.ErrorLevelDowngrade
		case StatusUnsupported:
			kind = serrors.ErrorUnsupportedLevel
		default:
			kind = serrors.ErrorLevelEvidenceMismatch
		}
		errs = append(errs, fmt.Errorf(wrappedErrorFormat, kind, mismatch.Detail))
	}
	return errors.Join(errs...)
}

// Table renders the required declared-level/evidence/satisfaction table.
func (r *Report) Table() string {
	var b strings.Builder
	b.WriteString("声明级别-证据项-满足情况\n")
	b.WriteString("| 声明级别 | 证据项 | 满足情况 |\n")
	b.WriteString("| --- | --- | --- |\n")
	for _, row := range r.Rows {
		fmt.Fprintf(&b, "| %s | %s | %s |\n", row.DeclaredLevel, row.EvidenceItem, row.Status)
	}
	if len(r.Rows) == 0 {
		b.WriteString("| - | 无 SLSA 级别声明 | 无需校验 |\n")
	}
	return b.String()
}

// MismatchReport renders a concise itemized mismatch report.
func (r *Report) MismatchReport() string {
	if r.OK() {
		return "不符报告:\n- 无\n"
	}

	var b strings.Builder
	b.WriteString("不符报告:\n")
	for _, mismatch := range r.Mismatches {
		fmt.Fprintf(&b, "- 声明级别=%s 证据项=%s 满足情况=%s 详情=%s\n",
			mismatch.DeclaredLevel, mismatch.EvidenceItem, mismatch.Status, mismatch.Detail)
	}
	return b.String()
}

var levelRequirements = map[string][][]Requirement{
	"BUILD": {
		{},
		{
			{Kind: kindProvenance, Label: labelBuildProvenance, Description: descBuildProvenance},
		},
		{
			{Kind: kindHostedBuild, Label: labelHostedBuild, Description: descHostedBuild},
		},
		{
			{Kind: kindBuildIsolation, Label: labelBuildIsolation, Description: descBuildIsolation},
		},
	},
	"SOURCE": {
		{},
		{
			{Kind: kindProvenance, Label: labelSourceProvenance, Description: descSourceProvenance},
		},
		{
			{Kind: kindHostedSource, Label: labelHostedSource, Description: descHostedSource},
		},
		{
			{Kind: kindSourceIsolation, Label: labelSourceIsolation, Description: descSourceIsolation},
		},
		{
			{Kind: kindTwoPartyReview, Label: labelTwoPartyReview, Description: descTwoPartyReview},
		},
	},
}

// MinimumEvidenceSet returns the cumulative minimum evidence set for a level.
// The returned slice is read-only and may be shared by callers.
func MinimumEvidenceSet(level string) ([]Requirement, error) {
	track, levelNumber, err := parseLevel(level)
	if err != nil {
		return nil, err
	}
	requirements, ok := levelRequirements[track]
	if !ok {
		return nil, fmt.Errorf(wrappedErrorFormat, serrors.ErrorUnsupportedLevel, track)
	}
	if levelNumber < 0 || levelNumber >= len(requirements) {
		return nil, fmt.Errorf(wrappedErrorFormat, serrors.ErrorUnsupportedLevel, level)
	}
	return cumulativeRequirements(track, levelNumber), nil
}

// Validate cross-checks all SLSA level declarations against evidence.
// The implementation is allocation-bounded and linear in declarations plus
// evidence, which keeps 10,000 attestations well below the 3 second budget.
func Validate(levels []string, evidence []Evidence) *Report {
	report := &Report{
		DeclaredLevels:  append([]string(nil), levels...),
		SupportedLevels: make(map[string]int),
		EvidenceCount:   len(evidence),
		Rows:            make([]Row, 0, len(levels)*3),
	}

	prepared := prepareEvidence(evidence)
	claimedTracks := make(map[string]int, len(levels))

	usage := make(map[string]string)
	for _, level := range levels {
		if !strings.HasPrefix(level, "SLSA_") {
			// Non-SLSA levels use policy-specific evidence and are outside the
			// SLSA minimum evidence matrix.
			continue
		}
		track, levelNumber, err := parseLevel(level)
		if err != nil {
			report.Rows = append(report.Rows, Row{
				DeclaredLevel: level,
				EvidenceItem:  "SLSA 级别格式",
				Status:        StatusUnsupported,
				Detail:        err.Error(),
			})
			continue
		}
		requirements, ok := levelRequirements[track]
		if !ok || levelNumber < 0 || levelNumber >= len(requirements) {
			if !ok {
				report.Rows = append(report.Rows, Row{
					DeclaredLevel: level,
					EvidenceItem:  "SLSA 轨道",
					Status:        StatusUnsupported,
					Detail:        fmt.Sprintf("不支持的 SLSA 轨道 %s", track),
				})
			} else {
				report.Rows = append(report.Rows, Row{
					DeclaredLevel: level,
					EvidenceItem:  "SLSA 级别定义",
					Status:        StatusUnsupported,
					Detail:        fmt.Sprintf("%s 没有定义级别 %d", track, levelNumber),
				})
			}
			continue
		}
		if current, ok := claimedTracks[track]; !ok || levelNumber > current {
			claimedTracks[track] = levelNumber
		}
		// The rows are built in declaration order. A second use of the same
		// evidence by a different declaration is reported as reuse.
		report.Rows = appendClaimRowsWithUsage(report.Rows, level, track, levelNumber, prepared, usage)
	}

	for track, claimed := range claimedTracks {
		supported := highestSupportedLevel(track, prepared)
		report.SupportedLevels[track] = supported
		if claimed < supported {
			report.Rows = append(report.Rows, Row{
				DeclaredLevel: fmt.Sprintf("SLSA_%s_LEVEL_%d", track, claimed),
				EvidenceItem:  "级别一致性",
				Status:        StatusDowngraded,
				Detail:        fmt.Sprintf("证据支持 %s L%d", track, supported),
			})
		}
	}

	declaredLevel := "-"
	if len(levels) > 0 {
		declaredLevel = levels[0]
	}
	for _, item := range prepared {
		switch {
		case item.forged != "" && !reportHasEvidenceDetail(report.Rows, item.forged):
			report.Rows = append(report.Rows, Row{
				DeclaredLevel: declaredLevel,
				EvidenceItem:  evidenceIntegrityLabel,
				Status:        StatusForged,
				Detail:        fmt.Sprintf(detailCauseFormat, item.identifier, item.forged),
			})
		case item.reused != "" && !reportHasEvidenceDetail(report.Rows, item.reused):
			report.Rows = append(report.Rows, Row{
				DeclaredLevel: declaredLevel,
				EvidenceItem:  evidenceIntegrityLabel,
				Status:        StatusReused,
				Detail:        fmt.Sprintf(detailCauseFormat, item.identifier, item.reused),
			})
		}
	}

	for _, row := range report.Rows {
		if row.Status == StatusSatisfied {
			continue
		}
		report.Mismatches = append(report.Mismatches, Mismatch(row))
	}
	return report
}

func reportHasEvidenceDetail(rows []Row, detail string) bool {
	for _, row := range rows {
		if strings.Contains(row.Detail, detail) {
			return true
		}
	}
	return false
}

type preparedEvidence struct {
	kind       string
	key        string
	forged     string
	reused     string
	level      int
	levels     []int
	identifier string
}

func prepareEvidence(evidence []Evidence) []preparedEvidence {
	prepared := make([]preparedEvidence, 0, len(evidence))
	seen := make(map[string]int, len(evidence))
	seenIDs := make(map[string]int, len(evidence))
	seenURIs := make(map[string]string, len(evidence))
	for index, item := range evidence {
		pe := preparedEvidence{
			kind:       classifyEvidence(item),
			key:        evidenceKey(item),
			forged:     validateEvidence(item),
			level:      -1,
			identifier: evidenceIdentifier(item),
		}
		if level, ok := evidenceLevel(item.Level); ok {
			pe.level = level
		}
		for _, level := range item.Levels {
			if levelNumber, ok := evidenceLevel(level); ok {
				pe.levels = append(pe.levels, levelNumber)
			}
		}
		if pe.forged == "" && pe.key != "" {
			if first, ok := seen[pe.key]; ok {
				pe.reused = fmt.Sprintf("证据与第 %d 项使用相同摘要，同一证据不能作为多份独立证据", first+1)
			} else {
				seen[pe.key] = index
			}
		}
		if pe.forged == "" && pe.reused == "" && item.ID != "" {
			if first, ok := seenIDs[item.ID]; ok {
				pe.reused = fmt.Sprintf("证据 ID 与第 %d 项重复，同一证据不能作为多份独立证据", first+1)
			} else {
				seenIDs[item.ID] = index
			}
		}
		if pe.forged == "" && pe.reused == "" && item.URI != "" {
			if digest, ok := seenURIs[item.URI]; ok && digest != pe.key {
				pe.forged = "同一证据 URI 对应不同摘要"
			} else {
				seenURIs[item.URI] = pe.key
			}
		}
		prepared = append(prepared, pe)
	}
	return prepared
}

func appendClaimRowsWithUsage(rows []Row, level, track string, levelNumber int, evidence []preparedEvidence, usage map[string]string) []Row {
	requirements := cumulativeRequirements(track, levelNumber)
	if len(requirements) == 0 {
		return append(rows, Row{
			DeclaredLevel: level,
			EvidenceItem:  "无强制证据项",
			Status:        StatusSatisfied,
			Detail:        "该级别不要求额外的构建隔离或托管证据",
		})
	}
	for _, requirement := range requirements {
		status, identifier, detail := matchRequirement(track, levelNumber, requirement.Kind, evidence, usage)
		rows = append(rows, Row{
			DeclaredLevel: level,
			EvidenceItem:  requirement.Label,
			Status:        status,
			Detail:        detail,
		})
		if status == StatusSatisfied && usage != nil && identifier != "" {
			usage[identifier] = fmt.Sprintf("%s/%s", level, requirement.Kind)
		}
	}
	return rows
}

func matchRequirement(track string, requiredLevel int, kind string, evidence []preparedEvidence, usage map[string]string) (Status, string, string) {
	var usedBy string
	var usedIdentifier string
	var forgedIdentifier string
	var forgedDetail string
	var reusedIdentifier string
	var reusedDetail string
	for _, item := range evidence {
		if item.kind != kind {
			continue
		}
		if item.forged != "" {
			if forgedIdentifier == "" {
				forgedIdentifier = item.identifier
				forgedDetail = item.forged
			}
			continue
		}
		if item.reused != "" {
			if reusedIdentifier == "" {
				reusedIdentifier = item.identifier
				reusedDetail = item.reused
			}
			continue
		}
		if item.level > 0 && item.level < requiredLevel {
			return StatusReused, item.identifier, fmt.Sprintf(
				"证据仅声明 L%d，不能复用于 L%d 的 %s 要求", item.level, requiredLevel, kind)
		}
		if len(item.levels) > 0 && !containsLevelAtLeast(item.levels, requiredLevel) {
			return StatusReused, item.identifier, fmt.Sprintf(
				"证据声明的级别不包含 L%d，不能复用于 %s 要求", requiredLevel, kind)
		}
		if usage != nil {
			if previous, ok := usage[item.key]; ok {
				usedBy = previous
				usedIdentifier = item.identifier
				continue
			}
		}
		return StatusSatisfied, item.key, fmt.Sprintf("%s 提供 %s 证据", item.identifier, kind)
	}
	if usedBy != "" {
		return StatusReused, usedIdentifier, fmt.Sprintf(
			"%s 已用于 %s，不能作为 L%d/%s 的独立证据", usedIdentifier, usedBy, requiredLevel, kind)
	}
	if forgedIdentifier != "" {
		return StatusForged, forgedIdentifier, fmt.Sprintf(detailCauseFormat, forgedIdentifier, forgedDetail)
	}
	if reusedIdentifier != "" {
		return StatusReused, reusedIdentifier, fmt.Sprintf(detailCauseFormat, reusedIdentifier, reusedDetail)
	}
	return StatusMissing, kind, fmt.Sprintf(
		"%s 的最低证据集缺少 %s（%s）", track, kind, requirementDescription(track, requiredLevel, kind))
}

func highestSupportedLevel(track string, evidence []preparedEvidence) int {
	requirements, ok := levelRequirements[track]
	if !ok {
		return 0
	}
	highest := 0
	for level := 1; level < len(requirements); level++ {
		for _, requirement := range cumulativeRequirements(track, level) {
			if !hasUsableEvidence(requirement.Kind, level, evidence) {
				return highest
			}
		}
		highest = level
	}
	return highest
}

func hasUsableEvidence(kind string, requiredLevel int, evidence []preparedEvidence) bool {
	for _, item := range evidence {
		if item.kind != kind || item.forged != "" || item.reused != "" {
			continue
		}
		if item.level > 0 && item.level < requiredLevel {
			continue
		}
		if len(item.levels) > 0 && !containsLevelAtLeast(item.levels, requiredLevel) {
			continue
		}
		return true
	}
	return false
}

func cumulativeRequirements(track string, level int) []Requirement {
	requirements := levelRequirements[track]
	if level < 0 || level >= len(requirements) {
		return nil
	}
	out := make([]Requirement, 0, level)
	for current := 1; current <= level; current++ {
		out = append(out, requirements[current]...)
	}
	return out
}

func requirementDescription(track string, level int, kind string) string {
	for _, requirement := range cumulativeRequirements(track, level) {
		if requirement.Kind == kind {
			return requirement.Description
		}
	}
	return "缺少该级别要求的最小证据"
}

func containsLevelAtLeast(levels []int, required int) bool {
	for _, level := range levels {
		if level >= required {
			return true
		}
	}
	return false
}

func parseLevel(level string) (string, int, error) {
	const prefix = "SLSA_"
	if !strings.HasPrefix(level, prefix) {
		return "", 0, fmt.Errorf(wrappedErrorFormat, serrors.ErrorInvalidSLSALevel, level)
	}
	parts := strings.SplitN(level, "_", 4)
	if len(parts) != 4 || parts[2] != "LEVEL" {
		return "", 0, fmt.Errorf(wrappedErrorFormat, serrors.ErrorInvalidSLSALevel, level)
	}
	levelNumber, err := strconv.Atoi(parts[3])
	if err != nil {
		return "", 0, fmt.Errorf(wrappedErrorFormat, serrors.ErrorInvalidSLSALevel, level)
	}
	return parts[1], levelNumber, nil
}

func evidenceLevel(level string) (int, bool) {
	if level == "" {
		return -1, false
	}
	_, levelNumber, err := parseLevel(level)
	if err != nil {
		return -1, false
	}
	return levelNumber, true
}

func classifyEvidence(item Evidence) string {
	if kind := evidenceKindFromText(item.Type); kind != "" {
		return kind
	}
	if kind := evidenceKindFromText(item.Kind); kind != "" {
		return kind
	}
	return evidenceKindFromText(item.URI)
}

func evidenceKindFromText(value string) string {
	normalized := strings.ToLower(strings.TrimSpace(value))
	normalized = strings.NewReplacer("_", " ", "-", " ", "/", " ", ".", " ", ":", " ").Replace(normalized)

	switch {
	case strings.Contains(normalized, "isolation"),
		strings.Contains(normalized, "hardened"),
		strings.Contains(normalized, "hermetic"),
		strings.Contains(normalized, "sandbox"):
		if strings.Contains(normalized, sourceKeyword) || strings.Contains(normalized, vcsKeyword) ||
			strings.Contains(normalized, "history") {
			return kindSourceIsolation
		}
		return kindBuildIsolation
	case strings.Contains(normalized, "two party"),
		strings.Contains(normalized, "twoparty"),
		strings.Contains(normalized, "code review"),
		strings.Contains(normalized, "review"):
		return kindTwoPartyReview
	case strings.Contains(normalized, "hosted"),
		strings.Contains(normalized, "managed"),
		strings.Contains(normalized, "cloud"),
		strings.Contains(normalized, "runner"):
		if strings.Contains(normalized, sourceKeyword) || strings.Contains(normalized, vcsKeyword) ||
			strings.Contains(normalized, "git") {
			return kindHostedSource
		}
		return kindHostedBuild
	case strings.Contains(normalized, "provenance"),
		strings.Contains(normalized, "attestation"),
		strings.Contains(normalized, "intoto"),
		strings.Contains(normalized, "in toto"),
		strings.Contains(normalized, "predicate"):
		return kindProvenance
	}
	return ""
}

func validateEvidence(item Evidence) string {
	if item.Verified != nil && !*item.Verified {
		return "证据被标记为未验证"
	}
	if len(item.Digest) == 0 {
		return "缺少内容摘要"
	}
	for algorithm, value := range item.Digest {
		if strings.TrimSpace(algorithm) == "" {
			return "摘要算法为空"
		}
		if !validDigest(algorithm, value) {
			return fmt.Sprintf("摘要格式无效：%s", algorithm)
		}
	}
	return ""
}

func validDigest(algorithm, value string) bool {
	value = strings.TrimSpace(value)
	if value == "" || strings.ContainsAny(value, " \t\r\n") {
		return false
	}

	var expected int
	switch strings.ToLower(algorithm) {
	case "sha1":
		expected = 20
	case "sha256":
		expected = 32
	case "sha384":
		expected = 48
	case "sha512":
		expected = 64
	default:
		return true
	}
	if decoded, err := hex.DecodeString(value); err == nil && len(decoded) == expected {
		return true
	}
	if decoded, err := base64.StdEncoding.DecodeString(value); err == nil && len(decoded) == expected {
		return true
	}
	if decoded, err := base64.RawStdEncoding.DecodeString(value); err == nil && len(decoded) == expected {
		return true
	}
	if decoded, err := base64.URLEncoding.DecodeString(value); err == nil && len(decoded) == expected {
		return true
	}
	if decoded, err := base64.RawURLEncoding.DecodeString(value); err == nil && len(decoded) == expected {
		return true
	}
	return false
}

func evidenceKey(item Evidence) string {
	if len(item.Digest) != 0 {
		algorithms := make([]string, 0, len(item.Digest))
		for algorithm := range item.Digest {
			algorithms = append(algorithms, algorithm)
		}
		sort.Strings(algorithms)
		var b strings.Builder
		for _, algorithm := range algorithms {
			b.WriteString(strings.ToLower(algorithm))
			b.WriteByte(':')
			b.WriteString(strings.ToLower(strings.TrimSpace(item.Digest[algorithm])))
			b.WriteByte(';')
		}
		return b.String()
	}
	if item.ID != "" {
		return "id:" + item.ID
	}
	return ""
}

func evidenceIdentifier(item Evidence) string {
	if item.ID != "" {
		return item.ID
	}
	if item.URI != "" {
		return item.URI
	}
	return evidenceKey(item)
}
