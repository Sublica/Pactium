<p align="center">
  <img src="docs/logo.svg" alt="Pactium" width="120" />
</p>

<h1 align="center">Pactium</h1>

<p align="center">纯 TypeScript、宿主中立、证明优先的协议基底，用于后量子签名信封、Hash-DAG 盲承诺、门限法定人数证明、可验证快照与仅追加操作账本。</p>

<p align="center">
  <a href="./README.md">English</a> |
  <a href="./PRODUCT.md">产品边界</a> |
  <a href="./docs/API.md">API 参考</a> |
  <a href="./docs/protocols/PROTOCOLS.md">协议规范</a> |
  <a href="./vectors/v1/CONTRACT.md">v1 黄金测试向量</a>
</p>

英文正式文档是规范来源；本文件同步投影相同的产品事实。

## Pactium 是什么

Pactium（`pactium.v1`）是一个零 I/O 的纯 TypeScript 协议基底，基于 WebCrypto（`crypto.subtle`）与纯 TypeScript FIPS 204 `ML-DSA-87`（`@noble/post-quantum`），可在 Cloudflare Workers（`workerd`）、Node.js 22/24/26 及容器中以完全一致的语义运行。它提供：

- 严格 RFC 8785 JCS（键和字符串均强制 Unicode NFC、仅允许安全整数、拒绝重复键与浮点数）以及 RFC 8949 §4.2 确定性 CBOR；
- 宿主中立的参数化 `ProofPolicyConfig` 引擎，支持 `payloadMode`（`"blind_commitment"` | `"structured_fact"`）、`topologyMode`（`"hash_dag"` | `"linear"`）、`quorumPolicy`（`"single"` | `"roles"` | `"threshold"`）与 `snapshotPolicy`；
- 统一的后量子 `SignedEnvelope`（`v: 1`、`pq-mldsa87-v1`、1–4 个唯一 `(alg, keyId)` 签名）与 `SignedReceipt`；
- MPC 与门限原语：Shamir GF(256)（`0x11b`）秘密共享与可验证 Merkle 份额承诺（`splitSecret`、`verifyShareCommitment`、`combineShares`），以及基于 HKDF/HMAC-SHA256 的纪元盲成员写入令牌（`deriveEpochAuthKey`、`deriveEpochBlindToken`、`verifyEpochBlindToken`）；
- 多父因果 Hash-DAG 承诺（`BlindCommit`、`computeDagMergeStateRoot`、`verifyDagConsistency`，支持分裂视图与 equivocation 检测）；
- 可验证快照压缩（`SnapshotProof`、`createSnapshotProof`、`verifySnapshotProof`、`commitSnapshot`），在裁剪历史中间增量前校验证据链 `(prevStateRoot, deltaMerkleRoot, nextStateRoot)` 及 RFC 6962 一致性/包含性证明；
- RFC 6962 仅追加 Operation Ledger、Intent/Outcome/Receipt 生命周期事实、Canonical Prolly Tree 索引、工作空间投影、可移植证明包、确定性修复规划与显式维护任务；
- 独立子路径 `StoragePort` 适配器（`pactium/storage/memory`、`pactium/storage/do-sqlite`、`pactium/storage/d1`、`pactium/storage/node-sqlite`）及可选的 Node HTTP 适配器（`pactium/http`）；以及
- 位于 `vectors/v1/` 的跨语言黄金测试向量。

Pactium 不是业务数据库、工作流引擎、授权服务、租户边界、公共透明日志服务、分布式共识系统或副作用执行器。

Meshrix 是独立的下游框架，通过 Pactium 的公共包 API 使用通用证明能力。Meshrix 拥有平台治理、权限、策略、服务、插件、执行和运维；Pactium 不包含 Meshrix 专用 Aspect 或产品模式。

## 证据与内容边界

Pactium 在协议事实中记录操作输入和结果的哈希，默认不保存这些业务值。在 `"blind_commitment"` 模式下，服务端仅校验不透明的 `payloadCid`、字节大小边界、`parentHashes[]`、`stateRoot`、`epoch`、盲写入令牌与法定人数证明，对业务明文零可见。

只有调用方显式提供下列内容时，Pactium 才会持久化内容：

- `stateMutations` 值：成为内容寻址的可验证状态；
- Proof Extension 的 `value`：成为哈希绑定块，并在信封可达时随证明包导出。

宿主负责内容最小化、授权、披露、保留和脱敏。Pactium 证明完整性，不证明宿主内容的真实性或披露安全性。

## 安装

```bash
npm install pactium
```

要求：Cloudflare Workers（`workerd`）或 Node.js `>=22.19.0 <23 || >=24.3.0 <25 || >=26.0.0 <27`，仅支持 ESM。

## 快速开始

```ts
import { createPactium, verifyProofBundle } from "pactium";
import { createNodeSqliteStoragePort } from "pactium/storage/node-sqlite";

const pactium = createPactium({
  storage: createNodeSqliteStoragePort({ dataDir: "./.pactium" })
});

const envelope = await pactium.recordOperation({
  operationId: "workspace.file.write",
  workspaceId: "workspace-a",
  idempotencyKey: "intent-001",
  input: { path: "docs/readme.md" },
  result: { status: "written" }
});

const local = await pactium.verifyEnvelope(envelope);
const bundle = await pactium.exportProofBundle(envelope);
const portable = await verifyProofBundle(bundle);

console.log(local.ok, portable.ok);
```

## 公共 API

| 导出 | 用途 |
| --- | --- |
| `pactium` | 零 I/O 纯 TypeScript 核心协议（`workerd`、Node、容器一致运行） |
| `pactium/storage/memory` | 内存 `StoragePort` |
| `pactium/storage/do-sqlite` | Cloudflare Durable Objects `SqlStorage` 同步事务适配器 |
| `pactium/storage/d1` | Cloudflare D1 `batch()` 适配器 |
| `pactium/storage/node-sqlite` | Node 内置 `node:sqlite`（`DatabaseSync`）适配器 |
| `pactium/http` | 宿主受控 Node HTTP 适配器 |
| `pactium/package.json` | 包元数据 |

HTTP 适配器默认只读。写入路由需要 `enableMutations: true` 以及宿主提供的授权控制。

## 重要边界

- Workspace Projection 证明逻辑账本成员关系和工作空间内顺序，不提供租户或授权隔离。
- Proof Bundle 包含可达的证明块和显式扩展块，不会自动包含操作输入或结果值。
- 状态变更值会被显式持久化，可能包含敏感内容。
- Repair Planner 只生成任务，不执行修复，也不追加 Repair Fact。
- 维护仅在宿主调用时运行；Pactium 没有常驻调度器或守护进程。

## CLI

```bash
pactium catalog --in-memory
pactium doctor --data-dir ./.pactium
pactium verify-envelope ./envelope.json
pactium verify-bundle ./bundle.json
pactium serve --data-dir ./.pactium --port 8787
```

## 文档

| 权威 | 用途 |
| --- | --- |
| [产品](./PRODUCT.md) | 持久目标与仓库边界 |
| [领域语言](./CONTEXT.md) | 规范术语与不变量 |
| [文档索引](./docs/README.md) | 维护中文档地图 |
| [API](./docs/API.md) | JavaScript、TypeScript、HTTP 与 CLI 公共表面 |
| [架构](./docs/architecture/ARCHITECTURE.md) | 模块、数据流、所有权与存储行为 |
| [协议](./docs/protocols/PROTOCOLS.md) | 协议事实与证明语义 |
| [协议画像](./docs/protocols/PROFILE.md) | 固定协议参数与当前能力矩阵 |
| [v1 黄金测试向量](./vectors/v1/CONTRACT.md) | 跨语言契约与黄金测试向量 |
| [安全](./SECURITY.md) | 安全范围与漏洞披露流程 |

## 验证

```bash
npm test
npm run verify:release
```

## 许可证

Apache-2.0 许可证。参见 [LICENSE](./LICENSE)。
