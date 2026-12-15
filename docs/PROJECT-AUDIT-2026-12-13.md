# cfsolve-auto 整体项目审计（2026-12-13）

审计对象：`1a61eeb33b8dc89a46e6ba5fe627ce0505afc755`。四路只读审计：原生性能/稳定性、Python 运行层、自愈维护、安全/跨平台/证据。未修改源码、未新增外部站点请求。本文区分已实测能力、设计目标和未验证部分。

## 一句话结论

**底层原生求解和会话连续性已具备真实可用价值；高层生产语义、资源治理和自动维护尚未达到同等成熟度。当前最合理的定位是“Windows 上经过较强原生/离线验证的开发基线”，不是稳定、跨平台、无人值守自愈的生产系统。**

## 已证明的实际能力

- 官方 Turnstile Safari 流程获得非空 token；visible/invisible/forced 等路径分别有成功记录，但重复请求存在波动，不能宣称矩阵全绿。
- `nlzq.one` 真实 403 → 原生 clearance → 原生最终 HTTP 200；最终 wheel 的 `get_cleared` 再次返回 200/30216 bytes。
- curl_cffi 0.17.1 使用近似 `safari260_ios` + 原生 UA + cf_clearance + 同一直连，真实重放返回 200/30216 bytes；普通 urllib 重放仍 403。
- `Clearance` 持有求解时的 `Arc<BrowserClient>`，原生 GET 复用 Cookie jar、TLS/HTTP、连接池和路由，而不是复制 Cookie 新建客户端。
- Python 有有界 LRU、singleflight、全局/host/proxy 信号量、队列、deadline 和 NetworkError 限定重试。
- ProfileBundle 有 canonical JSON、内容哈希、Ed25519、兼容检查、原子热切换、lease drain 和健康失败回滚；本地真实 native handle 生命周期演练通过。
- Windows CPython 3.10/3.12 wheel 构建、隔离导入和运行层测试有实证；Linux manylinux wheel 构建/auditwheel 有实证。
- 静态 GitHub 配置较好：Action full SHA、CI 聚合门、只读 token、actionlint/YAML 检查。
- 文档多数情况下能披露 Chrome、Linux/macOS、GitHub 和生产兼容性限制，没有把所有成功外推为通用 Cloudflare 适配。

## 客观优点（做得好的地方）

### 1. 不是普通上游包装器

核心源码自持，已实际上游同步和本地修复；Python 调度、ProfileBundle、ProfileLab、curl 适配和原生会话是项目自己的工程层。生产不依赖安装上游 `cfsolve-python`，也不启动浏览器 fallback。

### 2. 原生会话设计正确

每次 solve 独立 client；同一 solve 的 orchestrator/widget/clearance 共享 client。`get_cleared` 直接持有原会话，避免 UA/TLS/Cookie/IP 不一致。同源跳转、userinfo/降级拒绝、16 MiB 上限和脱敏 repr 是合理的安全边界。

### 3. curl 适配边界清晰

可选依赖、近似 Profile 显式 opt-in、fresh scoped Cookie jar、禁响应 Cookie 污染、禁重定向/自动重试、网络异常去链。真实 localhost 合同测试比单纯 fake 测试更有价值。

### 4. 失败关闭意识较强

无 native/无 driver/不完整 capture/无 POST 不生成 Profile；unbound POST 会记录并标记 incomplete。签名、内容身份和 lease drain 是良好的维护原语。

### 5. 已有性能优化基础

VM native dispatch、编译计划缓存、解密字符串缓存、locals/arguments 缓冲复用、隐藏分支 shortcut；反混淆有轮次上限并放到独立 8 MiB 栈线程。不是完全朴素解释器。

## 客观缺点（做得不好的地方）

### A. 高层生产正确性存在断点（最高优先级）

1. `CfsolveNativeBackend` 丢弃原生 Clearance/Arc 会话，只复制 Cookie；`AutoSolver` 结果不能直接使用原生 `get_cleared`。
2. 高层 `user_agent` 来自 `request.user_agent`，默认空字符串，不是 Profile 实际 UA；curl 可能因此重放失败。
3. 代理 `public_id` 只含 scheme/host/port，忽略 path；不同实际代理 URL 可共享 cache/singleflight。`system` 未配置 backend proxy 时会变成原生 `no_proxy` 直连，应该 fail closed。
4. ClearanceCache 只看固定 TTL，不看 Cookie expires；过期 Cookie 可继续命中。max_age 也未保留。
5. `RecoveryMetadata` 没有 README 使用的 `mode`，attempts/recovered 也未真实记录；operation 未约束，`clearance` 实际走 generic solve 而非专门 clear。
6. Scheduler.close 只标记关闭，不等待 active 工作；同步 Browser 初始化在 deadline 外，native 取消仍为 best-effort。

### B. ProfileBundle 生命周期有真实状态机缺陷

- 重复 rollback 可把当前 active 自身 retire 并等待自身 drain，形成死锁。
- released candidate 仍可 promote，之后 release 可让 references 变负。
- 需要明确 lease 所有权、幂等 rollback、无 previous 行为、重复 promote 和 released handle 拒绝。

### C. 原生性能与资源治理不足

- VM 初始化、probe analysis、response disassembly 等重 CPU 工作仍在 async 调用链同步执行，可阻塞 Tokio worker。
- proof 每次 interaction 最多 32 个 OS 线程，startup/digest 使用 busy-spin；全局并发可放大为 `32 × N`，导致 CPU 饱和和时间戳漂移。
- `deep_stack::run` 每阶段新建线程，取消等待不停止线程；没有统一 solve 总 deadline/cooperative cancellation。
- challenge body、手工解压、AST 输入缺少统一 encoded/decoded/压缩比/节点/深度预算；`get_cleared` 的 16 MiB 限制并未覆盖主求解路径。
- 每次响应重新 machine/VM setup，反混淆多轮 codegen 和全树 analysis 有重复成本。应先 profiling，不宜直接高风险缓存改写。

### D. 求解稳定性与诊断不足

- interaction POST 有真实波动；两次低频成功不能证明已修复。历史 600010 是服务端明确拒绝，不是等待不足。
- proof budget/startup/elapsed 口径和 probe 计划/实际时间存在漂移候选，但缺少成功/失败配对证据。
- 非 complete 响应错误分类过于笼统；需要脱敏阶段遥测、响应类别/错误码和计划/实际时间，不应盲目重试同一 POST。
- 未知 probe 4 曾出现；`Answers::capture` 对无 operation probe 可 `continue`，需要显式未知 collector 阻断门，避免不完整 Profile 被接受。

### E. 自愈目前主要是原型，不是无人值守系统

- 生产 AutoSolver 未接 incident 上报、更新订阅或 BundleManager。
- maintenance workflow 主要 fixture reproduce/classify/export，scheduled export 没有持久证据或修复执行。
- GitHub ProfileLab CLI 在无注入 runner 时固定 NOT_RUN/退出 4；workflow 没有构造真实 PlaywrightDriver + CaptureProxy + ProfileLabRunner。
- 没有完整 capture → 严格新旧 A/B diff → 签名发布 → 生产订阅 → 灰度恢复 → 远程回滚闭环。
- Release 只有矩阵构建后 PyPI publish，不依赖 CI、wheel 安装/导入、真实挑战验收或 Profile 证据门。
- 本地热切换第二候选只是修改既有 fingerprint 的测试标记，不是新采集 Profile；证明的是机制，不是自动恢复能力。

### F. 安全和供应链仍有缺口

- 原生 sink/异常可输出完整页面、payload、token、URL query/userinfo、代理凭据；Python sink 原样转发，不是强制脱敏边界。
- CA 私钥用普通 fs::write，缺少 Unix 0600/Windows 受限 ACL/原子写入和任意输出目录保护。
- `get_cleared` 只限制重定向，初始 URL 未强制绑定 clearance origin；Browser 实例本身不参与校验。
- `uv.lock` 未随 curl extra 更新，历史 lockfile PASS 不适用当前 HEAD。
- 系统包、Playwright/Chromium、uvx maturin、runner 标签等没有同等固定；缺少 cargo/pip audit 和完整 SBOM 流程。
- README/绑定文档/ProfileLab 文档有历史目标、旧测试数、旧失败状态和当前能力混杂的问题。

## 跨平台与证据边界

| 范围 | 已有证据 | 不能宣称 |
|---|---|---|
| Windows | 3.10/3.12 构建、隔离导入、382 passed/1 skipped；原生 302+6+1 测试通过 | 所有 Windows 实网路径稳定 |
| Linux | manylinux_2_28 x86_64 cp312 构建和 auditwheel | glibc 安装/导入/求解通过 |
| macOS | workflow 配置 | 任何真实 build/import/run |
| GitHub | 静态配置、actionlint、SHA、矩阵 | 实际 runner、branch protection、PyPI 配置、在线自愈 |
| 生产目标 | nlzq.one 原生和 curl 各一次成功路径 | 通用 Cloudflare、稳定成功率、其他 Profile/站点 |
| 自愈 | 本地签名热切换/回滚机制 | 新采集 Profile 自动恢复、无人值守发布 |

## 最推荐的下一步：生产正确性与安全收敛（不要先加新功能）

### 第一批：P0，立即做，范围小且收益最高

1. **修复高层 Clearance/UA 保真**
   - 保留原生 clearance 句柄或提供 `backend.get_cleared`；从 Profile/会话导出真实 UA。
   - operation/result 校验，clearance 调专门 clear，turnstile 调 solve_turnstile。
2. **修复实际路由身份**
   - 用解析后的实际路由做 cache/singleflight 身份；proxy path 纳入身份。
   - system/named 未解析到实际路由时 fail closed，禁止静默直连。
3. **修复 Cookie 生命周期**
   - cache 取 Cookie expires/max_age 与保守 TTL 的较早者；wall-clock + monotonic 映射。
   - 保留 max_age，拒绝过期结果进入缓存/重放。
4. **修复 Bundle lease 状态机**
   - 重复/无 previous rollback 幂等；拒绝 released/重复 promote；禁止负引用和自身 drain 死锁。
5. **封住敏感诊断与 CA 权限**
   - 默认关闭原始 sink，提供脱敏 sink/错误边界；Options/proxy repr 脱敏。
   - CA 私钥原子写入、Unix 0600/Windows 受限 ACL、输出目录保护。
   - 明确 `get_cleared` 初始 origin 策略，推荐默认绑定 clearance origin。
6. **更新 uv.lock 和文档状态**
   - 当前 HEAD 重新锁定 curl extra；区分目标架构/当前实现，清理陈旧测试数和失败状态。

### 第二批：P1，建立可信性能与稳定性基线

1. 用现有 capture 离线重放首次/第二/第三次响应，记录每阶段 CPU、峰值 RSS、VM 初始化次数、probe 计划/实际时间和脱敏差异。
2. 将 VM/AST 工作迁移到有界 blocking executor，加入 solve 总 deadline 和 cooperative cancellation。
3. 对 proof budget/startup/digest/worker 数和全局 proof 并发设硬上限；用可取消等待替代无界 busy-spin。
4. 对 challenge body/decompression/AST/payload 建立统一资源预算和 ResourceLimit 错误。
5. 改进脱敏 interaction 遥测和服务端错误码分类，再基于成功/失败配对修字段，不盲目调延迟或重试。

### 第三批：P1/P2，让自愈先“可信”，再“自动”

1. 接通真实 ProfileLabRunner，显式 capture 必须产生完整 POST/payload；NOT_RUN/零 POST/未知 probe/缺字段非零退出且不上传候选。
2. 将 probe 4 做成持久 incident fixture；未知 collector 默认阻断。
3. 实现同目标/同路由/同核心 digest 的新旧 Profile 多轮 A/B、负对照和动态字段归一化。
4. Release 先依赖 CI 和每平台 wheel-only 导入/native smoke，再进入受环境保护的 publish。
5. 最后才接生产签名 channel、真实健康检查、灰度、持久 known-good 和远程回滚。

## 最终建议

**下一 MR 应只做第一批 P0：Clearance/UA、实际路由、Cookie 过期、Bundle lease、敏感诊断/CA、锁文件与文档。** 这些改动范围相对小、可用离线测试充分验证，并直接修复当前用户会遇到的错误和安全问题。

随后立即做“当前 HEAD 离线 interaction/probe 差分与资源预算基线”，再实施有界可取消执行器。不要先继续扩展 macOS、更多 Profile 或无人值守发布；那会扩大尚未收敛的生产表面。
