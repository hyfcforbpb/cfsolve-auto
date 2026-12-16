# cfsolve-auto

> 生产端轻量原生求解，GitHub 负责学习、修改、构建和发布的 Cloudflare 自动化框架。

把 Cloudflare 变化从“人工救火”变成一条**可监测、可学习、可验证、可降级、可回滚**的自动化维护流水线。

**项目状态：原生求解与本地运行层可用，生产稳定性、跨平台和 GitHub 自愈仍在建设。** 本文同时描述目标架构与当前接口；实际能力以 [STATUS.md](docs/STATUS.md)、[上游覆盖矩阵](docs/UPSTREAM-COVERAGE.md) 和 [项目审计](docs/PROJECT-AUDIT-2026-12-13.md) 为准，不把目标维护流水线视为已在线完成。

## 项目愿景

`cfsolve` 带来了优秀的 Rust 原生求解核心，`cfsolve-python` 带来了 Python 集成与 Profile 生成能力。`cfsolve-auto` 在此基础上继续向前一步：

- 让原生求解器保持轻量和高效。
- 让生产环境始终运行轻量原生求解器，由 GitHub 维护环境完成浏览器采集、修改、构建和发布。
- 让新 Profile 经过严格验证后自动抵达部署端。
- 让本机与 GitHub Actions 使用同一套维护算法。
- 让缓存、重试、并发、代理和更新回滚成为项目默认能力。

## 它能带来的改变

| 场景 | 传统方式 | cfsolve-auto 的目标体验 |
|---|---|---|
| Cloudflare 挑战变化 | 人工查日志、抓包、改配置 | 自动形成 incident、采集证据、分类并进入恢复流程 |
| Profile 失效 | 手动重新采集和替换 | GitHub 浏览器学习 → 差分验证 → 签名发布 → 原生热切换 |
| 原生求解失败 | 人工分析并更新 | 自动生成 incident，由 GitHub 学习、验证并发布原生更新 |
| 多任务并发 | 重复求解、队列失控 | 精确 singleflight、分层并发、有限队列和总 deadline |
| 代理环境复杂 | Cookie 与出口混用 | 路由身份、代理粘性、完整 Cookie 生命周期管理 |
| 新版本发布 | 手动下载、安装、验证 | 签名 channel、灰度、健康检查和自动回滚 |
| 本地与 CI 协作 | 两套脚本、行为不一致 | 同一个维护 CLI，本机和 Actions 共享 |

## 核心能力地图

### 1. NativeEngine：轻量原生求解

- 自持 Rust core、PyO3、Profile 和 vendor。
- 支持 Turnstile token 与 Challenge Page clearance。
- 共享不可变 Browser 实例，每次求解使用独立会话和 Cookie jar。
- 通过 `ProfileBundle` 内容哈希标识真实浏览器身份版本。

### 2. ProfileLab：GitHub 维护实验室

浏览器只存在于 GitHub 维护环境，承担它最适合的采集和验证工作：

- 在受控 runner 中驱动 Chromium 完成授权挑战采集。
- 为 CaptureLearner 提供真实挑战应答与对照证据。
- 验证新 Profile、核心补丁和构建产物。
- 将验证后的产物发布到签名 channel，供生产端原生更新。

生产求解进程不启动 Chromium 或 Playwright，始终保持轻量原生路径。

当前 ProfileLab 已提供显式 `--live` 采集、候选 Profile 生成、原生 `validate` 和 `release_gate` 三段接口。证据绑定 target/capture/资源哈希，manifest 不导出 URL query、授权 ticket、Cookie/token 名称；失败候选只进入 rejected，显式 rollback 才恢复 previous stable。稳定历史包含 exact candidate，不只保存文件名。以上均有离线测试和本地 CLI 冒烟；GitHub 在线执行、跨 run 稳定恢复和完整协议矩阵尚未验证，不能当成已上线自愈。

### 3. CaptureLearner：从成功中自动学习

- 采集真实浏览器挑战应答。
- 分别处理普通 Turnstile 和 Challenge Page answers。
- 记录采集完整度、未知 collector、缺失探针和 CSSOM 状态。
- 通过动态字段归一化和多轮 A/B 验证新旧 Profile。
- 只将证据完整的候选送入 ProfileBundle 发布流程。

### 4. ProfileBundle：可验证的知识包

每个 Bundle 包含：

```text
fingerprint + answers + challenge_page_answers
schema_version + content_sha256 + browser_identity
min_core_version + max_core_version + created_at + signature
```

它让 Profile 从“手工配置文件”升级为**可兼容检查、可签名分发、可灰度、可回滚的版本化资产**。

### 5. UpdateManager：部署端自动恢复

- ProfileBundle 在进程内验签、预检、灰度、原子热切换。
- 旧任务继续使用旧实例并自然排空，新任务使用新实例。
- 健康检查异常时自动恢复上一 Bundle。
- 核心程序包使用 staged 环境、独立 canary 进程和外部 supervisor 重启。
- 宿主不允许重启时，核心更新只暂存，不影响当前服务。

### 6. Maintenance Engine：GitHub 维护中心

- 第一版采用完全确定性的维护算法，不依赖模型 API Key。
- GitHub Actions 统一执行采集、修改、构建、验证和发布。
- incident、证据、候选和发布状态保存在统一状态存储中。
- 本机 CLI 用于开发、复现和调试，与 Actions 共享同一算法。
- 生产端通过签名 channel 接收 ProfileBundle 和核心构建产物。

### 7. Production Runtime：生产级运行层

- 精确 singleflight 与独立 clearance 缓存。
- 总 deadline、有限重试、有限队列和取消语义。
- direct/system proxy/named proxy 的明确路由身份。
- 完整 Cookie、主动失效、LRU 和关闭清理。
- 结构化日志、敏感字段保护和诊断证据管理。

## 典型使用场景

### 长期运行的授权自动化任务

原生求解保持日常效率；遇到挑战变化时，系统自动切换恢复路径，并记录完整过程。

### 多域名、多代理任务

按目标、Profile 内容、路由和 Widget 参数精确隔离任务，避免不同站点或不同 Widget 错误共享结果。

### 内部安全研究与兼容性验证

通过授权目标注册表、正负对照、浏览器对照组和可回放证据，持续验证求解器与浏览器适配情况。

### 本机先行、云端协作

开发者先在本机运行维护 CLI、验证 Profile 和生成候选；上传 GitHub 后，将同一流程接入定时 Canary、跨平台构建和签名发布。

## 自愈工作流

### 生产平面：始终轻量原生

```text
业务请求
   │
   ▼
NativeEngine 原生求解
   │
   ├─ 成功 → 返回 Outcome
   │
   └─ 异常 → 生成 incident + 返回明确错误
                   │
                   ▼
        UpdateManager 接收新原生产物
                   │
                   ▼
        验签 / 灰度 / 热切换 / 健康检查
                   │
                   ▼
              原生任务恢复
```

生产进程只负责原生求解、缓存、调度、路由和更新，不承载浏览器采集任务。

### 维护平面：GitHub 负责学习与产出

```text
GitHub Canary 发现变化
          │
          ▼
复现、分类并生成 incident
          │
          ▼
ProfileLab 驱动浏览器采集与对照验证
          │
          ▼
CaptureLearner 生成新 Profile 或核心补丁候选
          │
          ▼
GitHub 修改 / 构建 / 测试 / 签名发布
          │
          ▼
生产端通过 channel 接收原生更新
```

这条链路把一次变化转化为三类价值：

1. **生产端保持轻量**：业务进程始终只有原生求解路径。
2. **维护端持续学习**：GitHub 将真实浏览器知识转化为新 Profile 或核心构建。
3. **部署群体共同受益**：验证后的产物通过签名 channel 自动抵达并支持回滚。

## 六条恢复路径

| 变化类型 | 系统恢复策略 |
|---|---|
| 短时网络波动 | 有限重试、指数退避、路由保持、负结果不缓存 |
| Profile 数据漂移 | 浏览器采集、完整度检查、多轮差分、Profile 热更新 |
| 原生阶段暂时失效 | 生产端生成 incident，GitHub 学习并发布新原生产物 |
| 上游已有新修复 | 单变量同步、保留本地补丁、完整验证后发布 |
| 新版本部署异常 | 验签、灰度、健康检查、原子回滚 |
| 核心语义进入新阶段 | 进入 `CORE_EVOLUTION` 轨道，由 GitHub 整合上游或本地核心补丁并产出新原生构建 |

系统每次只改变一个变量，让每项恢复都能回答：**为什么失效、什么修复有效、证据在哪里。**

## Incident：每次变化都有完整档案

每个 incident 包含：

```text
incident_id
core / profile / browser / runner 的精确版本
目标、挑战模式、路由与观测出口
失败阶段、时间线、归一化证据哈希
候选类型、验证结果、发布与部署状态
```

### 分类与行动

| 分类 | 系统行动 |
|---|---|
| `TARGET_CHANGED` | 更新目标注册与测试期望，保持求解器不变 |
| `NETWORK` | 区分目标故障、出口故障与限流，选择正确恢复路径 |
| `RUNNER_ENV` | 固定 runner/browser/依赖后重新验证 |
| `RATE_LIMITED` | 自动降频并保护目标与代理健康 |
| `UPSTREAM_FIX` | 生成单变量上游同步候选 |
| `PROFILE_STALE` | GitHub 启动 ProfileLab 学习和 Profile-only 候选 |
| `DEPENDENCY` | 验证已有依赖候选，不进行无边界版本搜索 |
| `CORE_EVOLUTION` | GitHub 进入上游/本地核心补丁轨道，修改、构建并发布新原生版本 |
| `AMBIGUOUS` | 继续收集证据，保持当前稳定状态 |

incident 去重、候选并发锁和 base 变化后的自动重验，保证维护过程本身也稳定有序。

## 证据驱动的验证体系

### 有效测试目标

`tests/live/targets.json` 注册每个授权目标及其：

- 挑战模式与预期结果。
- 使用条件和允许频率。
- token/cookie 的独立接受验证方式。
- runner/browser 版本和出口要求。

第一阶段会评估 Cloudflare 公开 Turnstile demo、zerocaptcha 公开挑战页和其他授权目标。只有具备独立验收证据的目标才参与自动发布决策。

### 每次 Canary 回答四个问题

1. 预期挑战是否确实出现？
2. token/cookie 是否被目标真正接受？
3. 负对照是否按预期失败？
4. 浏览器、CaptureProxy 和求解器的实际出口是否一致？

单次结果只形成线索；多轮、交错、同证据集的配对结果才形成恢复依据。

### 发布门禁

候选版本依次通过：

1. 历史 fixtures 与本次 incident 配对验证。
2. Rust/Python 测试、lint 和类型检查。
3. 授权在线 Widget 与 Challenge Page 验证。
4. 各平台原生构建、wheel 安装与导入测试。
5. 敏感信息、依赖安全和签名检查。
6. 最新 base 与精确 head SHA 重验。
7. 全平台产物齐备后的原子 stable 晋升。

**构建一次，测试同一个产物，按 digest 晋升同一个产物。** 聚合门禁会显式处理每个依赖结果，避免跳过被误认为成功。

## Profile 学习与热更新细节

采集、学习和差分验证全部在 GitHub 维护环境完成；生产端只接收验证后的 ProfileBundle。

CaptureLearner 的候选必须满足：

- 普通 Turnstile 与 Challenge Page 分别采集和验证。
- 未知、跳过或未配对关键探针被明确标记并阻止候选。
- CSSOM 等独立数据被补齐或由后续构建步骤完成。
- `generate_profile` 与 `Answers.check()` 用作构造预检。
- 新 Profile 多轮通过，旧 Profile 在同一证据集下稳定复现原问题。

热更新时：

1. 验签并检查 core/schema/browser 兼容性。
2. 使用 `Browser.from_json` 构造新实例并离线预检。
3. 在授权目标上执行灰度 Canary。
4. AutoSolver 原子替换当前实例。
5. 旧任务自然排空，新任务使用新内容哈希。
6. 健康检查异常时恢复上一 Bundle。

## 上游与发布策略

- 以 `cfsolve-python` 完整快照为初始基线。
- 原始 `cfsolve` 作为核心参考来源，通过独立移植候选进入项目。
- `upstream.lock` 记录基线、参考上游、本地补丁、commit 和校验和。
- 本草案显式信任 `cfsolve-python` 主分支：其候选通过全部门禁后，可以自动合并并按已验证 digest 发布 stable。
- `UPSTREAM_AUTO_MERGE=false` 可切换为只生成候选。
- 工作流、签名、发布权限、CA、测试预言机及关键构建脚本采用独立受保护变更流程。
- Actions 固定完整 SHA、使用最小权限，发布 OIDC 仅授予受保护 ref。

## GitHub Actions 维护中心

本机开发与 GitHub 生产维护共用同一套 CLI；正式修改、构建、验证和发布由 GitHub 统一完成。

```bash
python -m cfsolve_auto.maintain canary
python -m cfsolve_auto.maintain reproduce <incident_id>
python -m cfsolve_auto.maintain classify <incident_id>
python -m cfsolve_auto.maintain candidate <incident_id>
python -m cfsolve_auto.maintain verify <candidate_id>
python -m cfsolve_auto.maintain export <candidate_id>
python -m cfsolve_auto.maintain update --dry-run
```

### 本机开发模式

- JSON/SQLite 保存 incident、证据哈希和状态。
- 本地 worktree 与 integration 分支承载开发候选。
- 本地签名目录和 dry-run manifest 验证更新链路。
- 本机只承担开发、复现和调试，不作为生产浏览器求解环境。

### GitHub 维护模式

- Actions 调用同一 CLI，统一执行采集、修改、构建、验证和发布。
- ProfileLab 在受控 runner 中完成浏览器采集，生产环境只接收原生产物。
- 受保护分支、Rulesets、OIDC 和跨平台 runner 承担协作与发布。
- 上传后先进行小范围真实验证，再逐步开放自动合并和发布。

## 运行时设计

### 精确 singleflight

请求键至少包含：

```text
operation + normalized_url + profile_content_hash + route_identity + user_agent
sitekey + action + cdata + page_source + html/referrer_policy（适用时）
```

- 只有真正相同的任务才共享在途执行。
- supervisor 持有共享任务，一个等待者取消不会影响其他等待者。
- 不同 URL、Widget、Profile 内容或路由始终独立。

### Clearance 生命周期

- `solve()` 合并相同在途任务，不缓存完成结果。
- Turnstile token 首版不缓存。
- `clear()` 使用独立 clearance 缓存。
- 保存完整 Cookie 列表及其 Domain、Path、Secure、SameSite 等属性。
- 有界 LRU，取显式过期与保守 TTL 的较早者。
- `invalidate()` 支持主动失效，`close()` 幂等清理缓存和在途任务。

### 重试与 deadline

- 默认总 deadline 90 秒，覆盖排队、退避和全部尝试。
- `NetworkError` 最多 3 次总尝试，指数退避加 jitter。
- 同次调用保持路由，每次原生尝试使用新的 Cookie jar。
- `RejectedError` 进入诊断和恢复流程。
- `ChallengedError` 进入一次 clear 流程。
- 取消优先保证调用方及时返回；Rust 协作式取消逐步补齐后台线程的严格资源控制。

### 路由与代理

- direct 显式使用 no_proxy 语义。
- 系统代理继承与命名代理拥有不同路由身份。
- 轮换代理使用粘性 session。
- 返回 `route_id`、实际路由句柄和 User-Agent，便于后续请求保持一致。
- 预取、求解和重试保持同一出口。
- 后续版本可接入动态健康评分与自动故障切换。

### 日志与证据

结构化事件默认包含：

```json
{
  "job_id": "job_01",
  "event": "recovery.completed",
  "mode": "profile_refresh",
  "attempts": 2,
  "duration_ms": 18420,
  "route_id": "route_7f3a",
  "profile_version": "sha256:...",
  "result": "cleared"
}
```

日志采用 allowlist 字段；代理凭据、完整 URL、Cookie、token、CA 私钥和原始诊断正文进入专门的敏感信息保护流程。

## 目标 Python API

以下是目标接口示例，Profile 由用户显式选择。当前默认 `safari-26-ios` 已通过官方 Turnstile 测试流程；内置 `chrome-149-linux` 的答案属于旧 reference，加载时会明确要求通过 ProfileLab 重新采集，不会用 Safari 答案冒充 Chrome。

独立、实验性的 `edge-158-windows` Profile 已加入 JSD-only 原生路径：动态解析当前 main.js、提交 clean-frame 报告并用同一会话验证最终页面。它在 BuyTea 首页获得真实 HTTP 200 清关，但其 Turnstile/interaction 仍被拒绝；clean-frame 明确来自 Headless Edge 且 `webdriver=true`，不是普通非 headless Chrome/Edge 身份，也不是通用 Chrome 修复或所有 JSD build 的兼容保证。

另一个独立 opt-in `safari-26-ios-jsd-webkit27-2-headless-experimental` Profile 保留 Safari answers，并绑定真实 Playwright WebKit 27.2 clean-frame。它在 BuyTea 首页及 interstitial 均完成原生清关；interstitial 两次复测均为 HTTP 200、19,006 bytes、无 challenge 标记，阶段记录包含 `orchestrator-second-*`、clearance form、`jsd-payload` 和最终正常页。该 Profile 明确标注桌面 headless、`webdriver=true`、WebKit 27.2 与 Safari 26.6.3 iOS 传输/答案的版本及平台不匹配，只作为 BuyTea 协议实验，不是生产真实 Safari 身份或通用兼容声明。默认 Safari、AutoSolver 和生产浏览器无关约束不变。

维护环境可用以下命令重新采集候选 clean-frame；命令只打开 `about:blank`，不读取 Cookie，不进入生产依赖，候选未经原生接受与负面对照不得替换 stable：

```powershell
python -m tools.profile_lab.jsd_clean_frame --output candidate-clean-frame.json --evidence candidate-evidence.json
```


```python
import asyncio
import os
from cfsolve_auto import AutoSolver
from cfsolve_auto.models import SolvePolicy, SolveRequest
from cfsolve_auto.native_backend import CfsolveNativeBackend


async def main() -> None:
    backend = CfsolveNativeBackend(
        profile=os.environ.get("CFSOLVE_PROFILE", "safari-26-ios"),
        proxy=os.environ.get("CFSOLVE_PROXY"),
    )
    solver = AutoSolver(
        backend=backend,
        max_global=8,
        max_host=2,
    )
    try:
        result = await solver.solve(
            SolveRequest(
                operation="clearance",
                url="https://example.com/",
                policy=SolvePolicy(timeout=90, attempts=3),
            )
        )
        print(result.outcome.value)
        print(result.route_id)
        print(result.recovery.attempts, result.recovery.recovered)
        if result.clearance is not None:
            response = await backend.get_cleared(result.clearance, "https://example.com/")
            print(response.status, len(response.content))
    finally:
        await solver.close()


asyncio.run(main())
```

`result.recovery` 当前记录 attempts/recovered；自动 Profile/核心恢复元数据仍是后续工作，不能把它当作已完成的自愈状态。高层 `Clearance` 保留原生句柄和真实 Profile UA，`backend.get_cleared(url, clearance)` 复用原会话。

### 清关后的页面请求

主路径使用原生会话。`Clearance` 持有求解时的原生 client，后续 `get_cleared` 复用同一 Cookie jar、TLS/HTTP 指纹、连接池和代理路由：

```python
import cfsolve_auto_native as native

browser = native.Browser.impersonate("safari-26-ios")
outcome = await browser.solve("https://example.com/")
if outcome.is_cleared:
    response = await browser.get_cleared("https://example.com/", outcome.clearance)
    print(response.status, len(response.content))
```

`get_cleared` 要求初始 URL 与清关页面同源，仅继续跟随同源 HTTP(S) 跳转，拒绝 userinfo 和 HTTPS 降级，解压后的响应体上限为 16 MiB；诊断输出不包含响应正文、敏感头或完整 URL。原始 Sink 默认脱敏，只有显式 `raw_sink=True` 才保留可能含 token、Cookie、HTML 和代理信息的诊断。

已有 curl 工作流可以显式选择 `CurlClearanceClient`。它是可选依赖，不参与求解，不自动重试，也不要求生产浏览器；近似 Profile 映射必须显式确认。详见 [curl clearance client](docs/curl-clearance-client.md)。普通 urllib/requests 不作为 clearance 重放方案。

公共 API 以 `cfsolve_auto` 为唯一支持入口；旧 `cfsolve-python` 接口通过迁移映射文档衔接，避免同时维护两套公共 API。

## 配置示例

```yaml
runtime:
  max_concurrency: 8
  per_host_concurrency: 2
  queue_capacity: 100
  timeout_seconds: 90
  attempts: 3

production:
  engine: native

profiles:
  channel: ./channels/stable
  auto_update: true

maintenance:
  interval_hours: 6
  targets: tests/live/targets.json
  state: ./var/maintenance.db

update:
  enabled: true
  verify_signatures: true
  canary_before_switch: true
```

代理凭据通过环境变量或秘密管理器提供，不写入配置文件。

## 一次恢复的状态输出

```text
incident:  cf-2026-00142
reason:    native probes rejected
lab:       GitHub browser capture and control passed
learning:  2 widget captures + 2 challenge-page captures
candidate: profile-2026.12.11.1
verify:    old 0/3 passed; new 3/3 passed
bundle:    signature and core compatibility verified
update:    canary passed; active bundle switched
rollback:  previous bundle retained
```

这使“自愈”从一句口号变成可检查、可审计的具体状态。

## 仓库结构

```text
cfsolve-auto/
├── src/                       # Rust 求解核心
├── vendor/                    # 定制依赖与补丁
├── profiles/                  # 基线 Profile
├── bindings/python/           # PyO3 扩展
├── python/cfsolve_auto/
│   ├── runtime/               # 调度、缓存、重试、路由、日志
│   ├── bundle/                # ProfileBundle 与原生热切换
│   ├── maintenance/           # incident 客户端与本机/Action 共用 CLI
│   └── update/                # 验签、灰度、健康检查、回滚
├── tests/
│   ├── fixtures/              # 合成、变异及获准再分发的样本
│   ├── offline/
│   └── live/                  # 授权测试与 targets.json
├── tools/profile-lab/         # GitHub 专用 CaptureLearner、浏览器采集与差分验证
├── scripts/
│   ├── bootstrap-windows.ps1  # 本机工具链检查与准备
│   └── maintenance/
├── channels/                  # 本地签名 channel 与 dry-run manifest
├── .github/workflows/
├── upstream.lock
├── Cargo.lock
├── LICENSE
└── NOTICE
```

## 构建与分发

### 目标平台

| 平台 | 目标产物 | 验证方式 |
|---|---|---|
| Linux x86_64 / aarch64 | wheel、Docker 镜像 | 原生构建、导入、授权 Canary |
| Windows x86_64 | wheel、离线安装包 | 原生构建、干净 venv 导入、集成测试 |
| macOS x86_64 / arm64 | wheel | 原生构建、导入、冒烟测试 |

Python 支持范围为 3.10+，具体版本由实际 CI 矩阵确认。

### 本机准备

`scripts/bootstrap-windows.ps1` 用于检查并准备 Rust、CMake、libclang 和 C/C++ 编译环境，随后完成干净 venv 与原生扩展构建。WSL 和 Docker 不是本机开发的前置条件。

### 发布内容

- 各平台 wheels 与源码归档。
- Docker 镜像和可选离线依赖包。
- ProfileBundle 与签名 channel manifest。
- SHA256、SBOM 和构建来源信息。

完整源码和本地补丁始终保存在本仓库；常规构建可以使用 crates.io/PyPI，完全断网重建则使用随发布提供的离线依赖包。

## 测试体系

| 层级 | 验证内容 |
|---|---|
| 单元测试 | 缓存键、singleflight、TTL、LRU、重试、路由、状态转换 |
| 契约测试 | Native Outcome、ProfileBundle、channel manifest |
| 故障注入 | 网络失败、慢任务、队列满、Profile 失效、ProfileLab 采集失败、更新异常 |
| 假时钟与假后端 | deadline、退避、取消、并发边界和确定性维护算法 |
| 差分测试 | 旧 Profile 失败、新 Profile 通过、动态字段归一化 |
| 原生集成 | direct 路由、资源加载、Cookie 属性、真实 socket/线程清理 |
| 生产环境审计 | AutoSolver 不导入浏览器依赖、不创建浏览器进程 |
| 授权在线测试 | 正负对照、Widget/CP 接受证据、出口一致性 |
| 发布验证 | 同一 digest、wheel 导入、签名、SBOM、敏感信息扫描 |
| 部署验证 | 灰度、热切换、supervisor 重启、健康检查与回滚 |

## 实施路线

### 阶段 1：可运行的原生基线

- 导入并锁定完整源码。
- 通过 `bootstrap-windows.ps1` 检查并准备 Rust、CMake、libclang 和 C/C++ 环境。
- 修正 direct/no_proxy、Profile 资源定位和敏感信息泄漏。
- 在干净环境完成构建与基础求解验证。

### 阶段 2：可靠的 Python 运行层

- 完成调度、缓存、重试、路由和日志。
- 建立假后端、假时钟、故障注入与原生集成测试。
- 交付可供其他 Python 项目使用的 AutoSolver 初版。

### 阶段 3：维护算法与 Profile 学习

- 在本机完成 incident 存储、维护 CLI 和离线故障注入。
- 实现 CaptureLearner、严格差分与 ProfileBundle。
- 为 GitHub ProfileLab 准备采集、验证和导出接口。

### 阶段 4：GitHub 修改、构建与发布

- 上传后接入 Actions、Rulesets、OIDC 和 ProfileLab。
- GitHub 统一执行采集、修改、构建、验证和签名发布。
- 发布 wheels、源码、镜像、ProfileBundle、签名 manifest、SHA256 和 SBOM。

### 阶段 5：部署端原生恢复与跨平台验证

- 实现签名 channel、UpdateManager、热切换和自动回滚。
- 完成“故障 → GitHub 学习构建 → 原生热更新 → 原生恢复”的端到端演示。
- 验证各目标平台的原生构建和部署结果。

每个阶段都形成可独立验证的能力，后续阶段复用前一阶段的真实代码与测试。

## 第一版验收清单

- [ ] 阻断两个上游仓库后，本地源码仍能构建并运行离线测试。
- [ ] 不同 URL、Widget、Profile 和路由不会错误合并任务。
- [ ] clearance 的 TTL、LRU、失效、关闭和完整 Cookie 属性通过测试。
- [ ] direct 在系统代理存在时仍保持真实直连。
- [ ] deadline 覆盖排队和退避，等待者取消互不影响。
- [ ] 干净环境无需安装 cfsolve-python 即可导入并加载 Profile。
- [ ] 生产运行时不导入浏览器依赖、不创建浏览器进程；GitHub ProfileLab 的采集证据可回放。
- [ ] 不完整采集会被识别，完整 Profile 候选能够完成差分验证。
- [ ] ProfileBundle 验签、兼容检查、热切换、排空和回滚通过测试。
- [ ] 核心更新通过 staged 环境和 supervisor 重启完成验证。
- [ ] Canary 能识别未出现挑战、负对照异常和出口不一致。
- [ ] stable 晋升使用同一构建 digest，所有必需门禁均明确通过。
- [ ] GitHub 维护链路能够演示“故障 → 采集学习 → 修改构建 → 热更新 → 原生恢复”。
- [ ] 日志与产物中的 Cookie、token、代理凭据和 CA 私钥得到保护。

## 工程保障

系统把每种结果都转化为明确的下一步：成功就返回，波动就重试，Profile 漂移就由 GitHub 学习，原生失效就生成 incident，新版本就灰度，异常就回滚，核心演进就进入 GitHub 修改构建轨道。

第一版聚焦轻量原生 Python 运行库和 GitHub 维护中心；HTTP 服务、分布式调度和更多智能维护策略可以作为后续扩展。所有自动发布都以真实证据和可回滚能力为基础，让项目既积极进取，也稳健可信。

## 上游与许可证

本项目基于：

- <https://github.com/chris124567/cfsolve>
- <https://github.com/iqbalmh18/cfsolve-python>

完整保留原项目的 MIT License、版权说明和 vendored 依赖各自的许可证。完整源码、补丁和校验和由本仓库自持，上游用于持续带来新的修复与参考。
