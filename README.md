# memfd-sealed-snapshot-handoff-validator

多租户缓存服务通过 `memfd_create` + `F_SEAL_WRITE` 生成只读快照，再经
`SCM_RIGHTS` 在 worker / 进程间传递描述符。本仓库用 Python 标准库实现一套
**可运行的安全交接协议与验收器**：真实创建 memfd、加密封印、`mmap`、
Unix 套接字传 FD、独立子进程实验室、确定性竞赛负面对照、SLO 基准和有界
资源记账，并把题目描述的每条故障链都压缩成可重复执行的断言。

运行环境实测：Ubuntu/WSL2，内核 `6.18.58`，Python `3.14.4`，16 CPU；
仅依赖标准库，不需要第三方包。

## 核心结论

- **一个快照 = 一个完整内容代次 + 一个所有者**。代次状态机为
  `writing → sealing → active → superseded/invalidated → reclaimed/failed`；
  同一 `(tenant, key, generation)` 同时只允许一个进行中的所有者，并发发布
  由 `GenerationConflictError`  fencing；只有写屏障完成、整段载荷摘要校验
  通过、`F_SEAL_WRITE|F_SEAL_SEAL` 成功后才进入缓存。
- **封存后旧写入端无法改页**。内核在加 `F_SEAL_WRITE` 时检查共享映射：
  本内核上即使是只读 `MAP_SHARED` 映射也会使密封返回 `EBUSY`；安全路径在
  密封前解除全部映射并 join/等待生产者，密封后 `pwrite`/`write`/可写映射
  全部被内核拒绝（`EPERM`），并在验收中实际探测。
- **描述符复制、进程退出、编号复用不跨租户**。缓存身份永远是
  `(tenant_id, key, generation, 128-bit snapshot_id 能力令牌)`，**从不使用
  裸 FD 编号**。每个 memfd 镜像开头有 4096 字节认证信封：magic、租户/键
  槽、代次、快照 ID、载荷 BLAKE2b-256、HMAC-SHA256；接收端对收到的 FD
  重新 `pread` 校验信封 HMAC 与全量摘要，并校验一次性票据
  （HMAC + 过期时间）与信封一致、与期望租户一致。FD 编号复用后读到的信封
  会暴露真实租户，绑定校验 fail-closed。
- **未完成快照明确失败，不进缓存**。短写（账本 `< 声明长度`）、映射未
  解除、摘要不符、密封 `EBUSY/EPERM` 都抛出 `IncompleteSnapshotError` /
  `SealBusyError` / `SnapshotIntegrityError`，预算回滚，当前索引不写入。
- **失效 1 秒内完成**。`invalidate()` 在锁内同步摘除当前索引并立即
  `Event.set()` 唤醒监视者；真实跨进程实验室测得 broker→worker 推送约
  **0.3–0.4 ms**，进程内 200 快照批量失效远低于 1 s。新读取立即解析到新
  代次；已持有租约的旧 worker 可继续安全读取不可变旧镜像，按引用计数排空。
- **晚到释放不会关闭在用共享内存**。每个租约独立 `dup` FD + 只读映射并
  计数；只有 `leases == 0` 且处于 `invalidated/superseded` 才回收
  master FD、映射和版本记录。重复/未知/回收后的释放只进入有界事件环并
  返回 `duplicate-lease/unknown-snapshot`，绝不触碰其他快照。
- **SLO 达标**。严格验收最近一次运行：**155/155 检查通过**；64 KiB 快照块
  读取的安全路径吞吐比 **0.931**（门槛 0.80），P99 门控比值
  **1.040**（门槛 1.15；5 次独立 campaign 的轮次中位 P99 比为
  0.999–1.072，池化 P99 比 1.094）；独立基准 CLI 复跑吞吐比
  `1.127`、P99 比 `0.952`。交接+全量校验 P99 约 24 ms（8 MiB 镜像）。
- **资源有真实上限**。FD 数、`mmap` 映射数、快照版本数（总量/每键）、
  等待释放记录数、租约数、载荷字节数、晚到事件环、审计环全部硬上限并在
  超限抛 `CapacityExceededError`，预算带高水位；`bounded-resources` 场景
  逐类验证超限与回收后额度恢复。
- **未受影响租户稳定**。4 租户并发读 + 仅轮换其中一个租户代次 + 失效该
  租户后，其余租户持续读到各自正确内容；跨租户使用快照能力令牌被拒绝。

## 故障链与防御映射

| 题目中的故障 | 朴素负面对照（`simulation.NaiveSystem` / 真实违规演练） | 安全实现与验证 |
| --- | --- | --- |
| 生产者未写完另一 worker 就封存，部分读取看到混合页面 | 写 4/8 页后立即密封，未写页为零，读者得到 `A` 页 + 零页；竞赛 campaign 每种子复现 `partial-read-mixed-pages` | `WriterSession.complete()` 写账本屏障 + 全量摘要 + 先解映射再密封；短写抛 `IncompleteSnapshotError`；真实线程演练断言朴素路径出现 4 个零页且迟到写被 `EPERM`，安全路径全页一致 |
| 封存后旧写入端仍能改页 | 无密封/仅标志位 | `F_SEAL_WRITE|F_SEAL_SEAL` 内核强制；带共享映射密封返回 `EBUSY`；密封后 `pwrite`/dup FD 写均 `EPERM`，测试实际探测 |
| 恢复消费者从复用 FD 编号拿到另一租户旧快照 | 缓存按 `(tenant,key)→fd 编号` 索引；关闭后编号 3/4 被新租户复用，陈旧索引读到 `tenant-b`；复现 `fd-number-reuse-cross-tenant` 与 `restart-recovered-wrong-tenant` | 镜像内租户/代次/快照 ID + HMAC 信封、票据绑定、接收端全量校验；真实进程实验室中编号 `4→4` 复用，朴素别名读到 `restart-b`，安全校验对陈旧 A 票据拒绝、对 B 绑定通过 |
| 进程退出/描述符清理后编号串租户 | 持久化清单只存裸编号 | 裸编号跨进程即 `EBADF`（实验室实测 `errno=9`）；恢复只接受 `snapshot_id`+票据，broker 重新 `SCM_RIGHTS` 交付新 FD |
| 晚到释放关闭仍在使用的共享内存 | 强制 `close`+释放对象，槽位被新租户复用，活跃读者读到新租户页（`late-release-closes-in-use`） | 租约引用计数 + 延迟回收；晚到/重复释放幂等记录；场景断言失效后晚到释放时 master FD 仍开、读者内容完整，最后一个租约释放才回收 |
| 命中历史版本并把旧内容写回新会话 | 无代次栅栏，查询返回最旧版本，`write_back` 无条件覆盖新会话缓冲（`stale-version-writeback`） | 读取只解析当前代次；固定代次租约用于排空；写回必须携带与会话当前代次一致的令牌，否则 `StaleGenerationError`，新会话内容不变 |
| 描述符/映射/版本/等待记录无限增长 | 无界字典/列表 | `Limits` + `ResourceBudget` 硬上限、高水位、`deque(maxlen=)` 事件环；七个独立预算域场景逐一触发上限并验证回滚/回收 |
| 失效不及时 / 影响其他租户 | 无失效信号或全局失效 | 同步摘索引 + Event/跨进程帧推送，1 s 门槛实测毫秒级；租户级失效只影响目标 `(tenant,key)`，旁观租户命中与内容稳定 |

确定性竞赛 campaign 默认 32 个种子：朴素实现稳定产生 5 类违规各 32 次
（共 160 条），安全模型 0 违规、拒绝 32 次提前密封；单元测试用 16 种子
锁定该行为。

## 目录

```text
memfd_snapshot_validator/
  errors.py         # 异常层级（完整性/租户隔离/陈旧代次/密封忙/容量等）
  limits.py         # Limits 硬上限与 SLO 门槛、ResourceBudget 高水位记账、审计环
  hashing.py        # BLAKE2b-256、HMAC-SHA256、随机 snapshot/lease/nonce、FD 摘要
  envelope.py       # 4096 字节页对齐认证信封：编解码、HMAC、镜像/FD 校验
  memfd_core.py     # memfd_create、F_SEAL_*、mmap、SCM_RIGHTS JSON+FD 收发、SO_PEERCRED
  handoff.py        # 一次性 HMAC 票据、ReceivedSnapshot 全量绑定校验、receive/send_handoff
  registry.py      # 多租户注册中心：代次状态机、WriterSession 屏障密封、租约/引用计数、
                    #   失效 Event、晚到释放、有界回收、read_current 数据面
  readview.py       # 精简只读视图（缓存热路径：Cached bounds + 页对齐 mmap 切片）
  simulation.py     # 确定性离散竞赛：NaiveSystem 故障对照 vs SafeSystem 不变量 campaign
  scenarios.py      # 9 个端到端场景、127 条标准档断言（真实 memfd/线程/SCM_RIGHTS）
  lab_worker.py     # 独立子进程角色：producer/consumer/reuse-drill/recover-*/watch
  process_lab.py    # LabBroker（SEQPACKET + SCM_RIGHTS 中转 + 失效推送）与 5 组真实进程演练
  benchmark.py      # 基线裸 mmap vs 安全租约读取：批量计时、聚合吞吐/P99 门控、交接延迟
  acceptance.py     # 汇总场景+基准+进程实验室，写 JSON 报告，strict 退出码
  cli.py/__main__.py# acceptance | lab | benchmark | campaign | demo
tests/              # 38 个 unittest（信封/内核原语/注册中心/交接/竞赛/场景/基准/进程实验室/CLI）
run_checks.sh       # compileall + unittest discover -v + strict acceptance + lab + benchmark
artifacts/          # 验收报告、进程实验室报告、基准报告、run-checks.log
```

## 发布与交接顺序（安全协议）

1. 缓存服务为每个 `(tenant, key)` 维护单调 `generation` 与进行中所有者集合；
   生产者 `begin_writer()` 预留 FD/版本/字节预算并创建 `memfd_create(MFD_ALLOW_SEALING|MFD_CLOEXEC)`，
   镜像布局为 `[4096B 认证信封页][页对齐载荷]`。
2. 生产者写入载荷（可 `pwrite` 或可写 `mmap`），写完后**关闭全部可写/共享
   映射**并加入写屏障（线程 join / 账本完成）。
3. `complete()` 用 `pread` 对载荷重算 BLAKE2b，写入含租户/键/代次/快照
   ID/摘要的信封并附加 HMAC；再次从 FD 解析校验，然后
   `F_ADD_SEALS(F_SEAL_WRITE)`（遇 `EBUSY` 明确失败）再
   `F_ADD_SEALS(F_SEAL_SEAL)`，最后探测写被 `EPERM` 拒绝。
4. 注册中心在锁内登记 `SnapshotRecord`、建立载荷只读映射、更新当前代次；
   旧当前代次转为 `superseded`，无租约者立即回收，有租约者保留到排空。
5. 交接时控制帧（JSON 票据）与密封 FD 在**同一个 `sendmsg`** 中经
   `SCM_RIGHTS` 发出；票据绑定 `(tenant,key,generation,snapshot_id,nonce,
   expires_at)` 并 HMAC 签名。
6. 接收端 `recvmsg` 得到的是内核分配的**新本地编号**；它立即
   `verify_fd()`（信封 HMAC + 全量摘要 + fstat 尺寸 + 密封位）与
   `verify_ticket()`，并比对期望租户/键/代次；任一不符即关闭 FD 并
   fail-closed。通过后才 `mmap` 页对齐载荷区提供读取。
7. 消费者用 `snapshot_id`/`lease_id` 登记租约；读取只做缓存边界检查与
   mmap 切片（安全校验一次性完成，热路径开销约 5–8%）。
8. 失效：控制面 `invalidate()` 同步摘除当前索引并推送/置位；新请求解析新
   代次；旧租约继续读不可变镜像，释放时引用计数归零才回收；晚到释放只记
   录有界事件。

## 内存与资源上限（`Limits` 默认值，均可调）

| 资源 | 默认上限 | 强制点 |
| --- | ---: | --- |
| 单快照载荷 | 4 MiB | `begin_writer` / `publish` |
| 快照描述符（master + 租约 dup） | 256 | `ResourceBudget.acquire("fd")` |
| `mmap` 映射（节点只读映射 + 租约映射 + 生产者可写映射） | 256 | 建映射前后 |
| 保留快照版本总数 | 128 | 发布预检 + 预算 |
| 每 `(tenant,key)` 版本数 | 8 | 发布投影 + 固定旧代次场景 |
| 每快照租约数 | 64 | `acquire_session` |
| 全局活跃租约 | 4096 | `acquire_session` |
| 等待释放记录（失效且仍有租约） | 1024 | `invalidate` 先预留再改状态 |
| 晚到释放事件环 | 4096 | `deque(maxlen=...)` |
| 审计事件环 | 4096 | `AuditRing` |
| 载荷总字节 | 64 MiB | 字节预算 |
| 控制帧 | 1 MiB | 收发帧长度检查 |
| 失效时限 / 票据 TTL / 交接时限 | 1.0 s / 30 s / 5 s | 验收门槛 |
| 吞吐 / P99 门槛 | 0.80 / 1.15 | `benchmark` + `acceptance --strict` |

报告 `resource`/`budget` 字段给出当前计数、高水位、被拒次数；进程实验室
还采样 `/proc/<pid>/fd` 与 `/proc/<pid>/maps` 中的 `/memfd:` VMA。

## 性能口径与最近实测

基准对比同一 8 MiB 载荷：基线是裸密封 memfd 的只读 `mmap` 切片；安全侧
是经过票据/信封校验后的 `ConsumerSession.read()`（缓存边界检查 + 页对齐
载荷映射切片）。门控负载为 64 KiB 快照块；测量采用**批级配对交错**
（同一轮内基线/安全批相邻执行、顺序交替、偏移序列一致），每批 64 读，
标准档 7 轮 × 100 批，并运行 5 次独立 campaign，最终门控值取各 campaign
中位比值的中位数；延迟样本为批内每读均值，P99 取轮内分布。另有 4 KiB
页读微基准（仅信息项，反映 Python 调用包装地板）。

最近一次 `./run_checks.sh`（本环境、16 核共享主机、负载约 9）产物：

- `artifacts/memfd-snapshot-acceptance-report.json`：`passed=true`，
  **155/155** 检查；`throughput_ratio=0.9310`，`p99_ratio=1.0396`，
  `aggregate_p99_ratio=1.0938`；5 次 repeat 的 P99 比全部 ≤ 1.073；
  进程实验室 20 项检查全部 passed。
- `artifacts/memfd-benchmark.json`：独立基准 CLI `passed=true`，
  `throughput_ratio=1.1268`，`p99_ratio=0.9518`。
- `artifacts/memfd-process-lab-report.json`：5 组演练 20 项检查；
  失效推送 `propagation_ms≈0.3–0.4`；编号复用 `4→4`；重启裸编号
  `EBADF(errno=9)`；重启后编号 4 被 `restart-b` 复用且信封识别正确。
- `artifacts/run-checks.log`：编译、38 个 unittest（OK）、CLI quick 验收
  94/94、严格验收 155/155 与三个报告的完整输出。

数值随主机负载波动；门槛在代码中固定为题目边界（0.80 / 1.15 / 1 s），
基准通过配对交错、多样本与多 campaign 中位口径降低噪声。

## 运行

```bash
./run_checks.sh
```

等价于：

```bash
python3 -m compileall -q memfd_snapshot_validator tests
python3 -m unittest discover -s tests -v
python3 -m memfd_snapshot_validator acceptance --strict --profile standard \
  --output artifacts/memfd-snapshot-acceptance-report.json
python3 -m memfd_snapshot_validator lab --profile standard \
  --output artifacts/memfd-process-lab-report.json
python3 -m memfd_snapshot_validator benchmark --profile standard \
  --output artifacts/memfd-benchmark.json
```

单独使用：

```bash
python3 -m unittest discover -s tests -v
python3 -m memfd_snapshot_validator acceptance --quick --no-lab
python3 -m memfd_snapshot_validator lab --profile quick      # 真实多进程实验室
python3 -m memfd_snapshot_validator benchmark --profile quick
python3 -m memfd_snapshot_validator campaign --seeds 64       # 朴素 vs 安全竞赛
python3 -m memfd_snapshot_validator demo                     # 终端打印故障链对照
```

仅支持 Linux（`memfd_create`、`F_SEAL_*`、`SCM_RIGHTS`、`SO_PEERCRED`）；
Python ≥ 3.10（开发环境 3.14）。无第三方依赖。

## 验收覆盖

- `tests/test_envelope.py`：信封往返、HMAC/摘要篡改、错密钥、截断、槽长限制、
  真实 FD 校验与密封。
- `tests/test_memfd_core.py`：密封拒写、共享映射 `EBUSY`、SCM_RIGHTS 往返与
  编号复用、`/proc` 身份、`SO_PEERCRED`。
- `tests/test_registry.py`：发布/读、代次单调、并发同代单一所有者、短写失败、
  映射屏障、租约边界与预算、晚到/重复释放、失效唤醒、租户隔离、FD 硬上限。
- `tests/test_handoff.py`：票据收发、期望租户不符 fail-closed、票据篡改/过期、
  缺 FD、未密封 FD 拒绝。
- `tests/test_simulation.py`：16 种子竞赛中朴素 5 类故障齐全、安全 0 违例。
- `tests/test_scenarios.py`：9 个 quick 场景套件 ≥80 断言全过。
- `tests/test_benchmark.py`：标准档吞吐/P99 门槛与交接延迟。
- `tests/test_process_lab.py`：真实子进程实验室 quick 全过并锁定关键证据。
- `tests/test_cli.py`：campaign/demo/acceptance CLI 与报告落盘。
- 场景层（`scenarios.py`，标准档 127 断言）额外覆盖：4 租户 ×3 键 ×5 代
  完整内容、真实线程“提前密封”混合页复现、进程内 SCM_RIGHTS 编号复用攻击、
  引用计数回收时序、200 快照批量失效、并发租户负载与旋转、七类资源上限。

## 生产集成要点

- 把 `SnapshotRegistry` 放到缓存控制面（或每个 cache node），生产者 worker
  用 `begin_writer()`/`WriterSession` 写镜像；跨机/跨进程交接用
  `handoff.send_handoff()` 与 `lab_worker` 展示的同一帧协议；HMAC 密钥通过
  密钥管理分发并支持轮换（当前 `Limits`/`KeyRing` 可扩展 `key_id`）。
- 接收端必须走 `receive_handoff()`/`validate_received()`，严禁把
  `recvmsg` 得到的整数 FD 存入缓存键或持久化恢复清单；重启恢复应通过控制
  面用 `snapshot_id`+票据重新获取 FD。
- 失效传播可替换 `process_lab.LabBroker` 的本地帧为真实 pub/sub；保持
  “先摘当前索引/置 fence，再推送，旧租约引用计数排空”的顺序与 1 s 预算。
- 资源上限按部署规模调整 `Limits`，并把 `ResourceBudget.snapshot()` 接入
  监控；`CapacityExceededError` 应触发生产者退避而不是降级为部分快照。
- 热读路径使用 `ConsumerSession.read()`/`SnapshotReadView`（一次性校验后
  直接切片），不要在每次读时做全量摘要或加全局锁；摘要校验只在发布完成和
  交接接收时执行。
- 本仓库的 `simulation.NaiveSystem` 与真实违规演练可作为回归负对照：任何
  协议改动后先跑 `./run_checks.sh`，确保朴素故障仍被复现、安全不变量与
  SLO/上限断言持续为绿色。
