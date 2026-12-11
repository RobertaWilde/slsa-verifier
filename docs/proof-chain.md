# 构建-发布-部署证明链

`verifiers/proofchain` 把构建、发布、部署三段证明归一化为同一组字段，并用内容摘要把三段串成不可跳段的证明链。该实现面向发布回滚场景：回滚目标只有在三段证明完整、字段一致、摘要链接连续且级别结论相符时，才会被标记为 `rollbackVerifiable`。

前置条件是每段的 `verifiedLevel` 来自独立完成的签名/证明验证。证明链校验负责字段归一化、内容绑定、阶段串联、级别一致性和缺失降级，不替代各阶段已有的 DSSE/证书验证。

## 统一字段

三段证明必须具有相同的：

- `chainId`：证明链所属的环境或策略谱系。
- `releaseId`：本次发布标识。
- `sourceCommit`：被构建的源码提交。
- `artifactDigest`：构造成果、发布物和部署物的同一个内容摘要。

`sourceUri`、`artifactName`、`environment` 为可选字段；若多段都提供，则必须一致。`declaredLevel` 是生产方声明级别，`verifiedLevel` 是验证方结论级别，二者按 SLSA/`Lx`/数字级别归一化后必须相符。

原始证明可直接是 in-toto statement，也可以是包含 in-toto payload 的 DSSE envelope。`ParseProof` 支持下列常见别名并输出统一字段：

| 统一字段 | 可识别的原始字段示例 |
| --- | --- |
| `chainId` | `chainId`, `chain_id`, `predicate.proofChain.chainId` |
| `releaseId` | `releaseId`, `release_id`, `predicate.release.id` |
| `sourceCommit` | `sourceCommit`, `buildDefinition.resolvedDependencies[0].digest.gitCommit`, `invocation.configSource.digest.sha1` |
| `artifactDigest` | `subject[0].digest.sha256`, `artifact.digest`, `image.digest` |
| `environment` | `environment`, `deployment.environment` |
| `declaredLevel` / `verifiedLevel` | `claim.level`, `conclusion.level`, `verifiedLevels` |

如果原始构建证明本身不携带链 ID 或验证结论，使用 `ParseProofWithDefaults` 注入流水线已知的受信任上下文。已存在于证明中的字段优先，缺省值只填补空字段。

## 串联规则

1. 每段恰好出现一次，顺序固定为 `build -> release -> deploy`。
2. `build` 是链根，不能带前序摘要。
3. `release.previousDigest` 必须等于 `build` 的规范化内容摘要。
4. `deploy.previousDigest` 必须等于 `release` 的规范化内容摘要。
5. 摘要覆盖全部统一字段和 `evidenceDigest`；篡改任一段都会使后一段链接失效。
6. 三段字段不一致、级别声明/结论不一致或链接摘要不一致时，结果为 `REJECTED`，发布决策为 `block`。

`TipDigest` 返回部署证明摘要，可被回滚记录或下一次发布引用。

## 缺失与降级

缺少任一段时，默认结果为 `REJECTED` 并阻断发布。若策略允许降级：

```go
policy := proofchain.Policy{
    ExpectedChainID:  "production",
    ClaimedLevel:     "SLSA_BUILD_LEVEL_3",
    AllowDegradation: true,
}
```

则返回 `DEGRADED`，并同时返回：

- `missingStages`：缺失阶段列表。
- `degradationReasons`：逐条说明缺失阶段及其影响。
- `decision: "degrade"`：调用方可以进入人工审批或降低保障级别，而不是静默通过。

降级链的 `rollbackVerifiable` 始终为 `false`。缺失证明可以解释并降级，但不能作为回滚授权依据。

## 回滚

调用 `VerifyRollback` 时，目标发布标识、产物摘要、源码提交以及可选的 `TipDigest` 会作为额外期望值参与校验：

```go
report, err := proofchain.VerifyRollback(proofs, proofchain.Target{
    ChainID:        "production",
    ReleaseID:      "release-2026-12-12",
    ArtifactDigest: "sha256:...",
    SourceCommit:   "abc123",
    TipDigest:      deployTipDigest,
}, policy)
```

- 完整链且所有期望值匹配：`VERIFIED`，`rollbackVerifiable: true`。
- 缺少证明且允许降级：`DEGRADED`，`rollbackVerifiable: false`，并说明必须人工审批。
- 目标摘要、发布标识或链尾摘要不匹配：`REJECTED`，回滚阻断。

## 连续发布

`ReleaseChain.PreviousChainDigest` 指向上一次发布的 `TipDigest`，`Sequence` 必须连续递增。`VerifySequence` 会同时检查：

- 每个发布自身的三段证明链。
- 发布标识唯一性。
- `Sequence` 无跳号。
- 下一次发布的 `PreviousChainDigest` 与上一次发布链尾完全一致。

任一硬校验失败都会返回 `REJECTED`；缺少证明仅在允许降级时进入 `DEGRADED`，并记录断点原因。

## 性能与并发

`Verify`、`VerifyRollback` 和 `VerifySequence` 都是无共享可变状态的纯调用：

- 输入 `[]Proof` 不会被修改；`Seal` 返回副本。
- 每次调用创建独立的 map、报告和链接状态。
- 摘要只使用标准库 SHA-256，不访问网络或全局缓存。

测试 `TestVerifyP99Below300Milliseconds` 对完整三段链执行 3,000 次校验并计算 P99，门槛为 300 ms。`TestParseAndVerifyP99Below300Milliseconds` 进一步覆盖“解析三段原始证明 + 封链 + 校验”的完整路径，执行 2,000 次并同样要求 P99 不超过 300 ms。测试 `TestVerifyConcurrent` 使用 128 个 goroutine 共享同一链并发校验；配合 `go test -race` 验证无数据竞争。测试 `TestVerifySequenceOneHundredReleases` 构造 100 个连续发布及其链尾链接，要求全部 `VERIFIED` 且无断点。

## 调用入口

库调用可直接使用：

```go
report, err := proofchain.Verify(proofs, policy)
rollback, err := proofchain.VerifyRollback(proofs, target, policy)
sequence, err := proofchain.VerifySequence(chains, policy)
```

也可通过 `verifiers.VerifyProofChain`、`verifiers.VerifyProofChainRollback` 和 `verifiers.VerifyReleaseSequence` 使用相同的公共能力。

CLI：

```bash
slsa-verifier verify-proof-chain \
  --build-path build.intoto.jsonl \
  --release-path release.intoto.jsonl \
  --deploy-path deploy.intoto.jsonl \
  --chain-id production \
  --release-id release-2026-12-12 \
  --artifact-digest sha256:... \
  --source-commit abc123 \
  --claimed-level SLSA_BUILD_LEVEL_3
```

缺证时显式降级：

```bash
slsa-verifier verify-proof-chain \
  --build-path build.intoto.jsonl \
  --release-path release.intoto.jsonl \
  --allow-degradation
```

回滚校验：

```bash
slsa-verifier verify-proof-chain \
  --build-path build.intoto.jsonl \
  --release-path release.intoto.jsonl \
  --deploy-path deploy.intoto.jsonl \
  --release-id release-2026-12-12 \
  --rollback \
  --rollback-tip sha256:... \
  --print-json
```
