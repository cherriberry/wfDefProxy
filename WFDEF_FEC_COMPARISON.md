# WFDefProxy FRONT 与 FEC-as-FRONT 对比方案

## 核心问题

不能直接比较：

```text
WFDefProxy vs FEC-as-FRONT
```

因为这不是同一层次的对象。

更准确的层次是：

```text
WFDefProxy = 在线 WF 防御实现平台
FRONT      = WFDefProxy 上实现的一种具体防御方法

FeRN       = FEC/tunnel 实现平台
FEC-as-FRONT = FeRN 上实现的一种 functional padding 防御方法
```

因此，公平比较对象应该是：

```text
WFDefProxy 上的 FRONT-only
vs
FeRN 上的 FEC-as-FRONT
```

也可以扩展为：

```text
传统 dummy padding 防御
vs
用 FEC repair/parity 承担 padding 功能的防御
```

这份文档只把 WFDefProxy 当作 FRONT-only 的系统实现 baseline，不把 WFDefProxy 平台本身当作要击败的对象。

## 一句话结论

WFDefProxy 和 FEC-as-FRONT 可以对比，但比较的不是平台能力，而是两类防御策略在相同攻击者视角下的效果和开销：

```text
WFDefProxy FRONT-only:
  通过 dummy/chaff padding 改变可观察流量形态。

FEC-as-FRONT:
  通过 FEC repair/parity 包尽量填充 FRONT padding slot，
  让 cover traffic 同时具有丢包恢复价值。
```

最终不应表述为：

```text
FEC-as-FRONT 优于 WFDefProxy。
```

更严谨的表述是：

```text
FEC-as-FRONT 相比 WFDefProxy FRONT-only，
在相同或相近 WF 防御效果下，是否减少了无功能 dummy padding，
并在有丢包场景下保留或改善 FEC 恢复收益。
```

## WFDefProxy 和 FeRN 的平台功能对照

从系统形态看，WFDefProxy 和 FeRN 确实接近。它们都在两端之间提供一个在线中间传输层：

```text
上层数据
  -> 本端中间层
  -> 网络
  -> 对端中间层
  -> 上层数据
```

对应关系是：

```text
WFDefProxy:
  上层流量
    -> WF defense transport
    -> TCP
    -> 对端 WF defense transport
    -> 上层

FeRN:
  上层流量 / TUN
    -> FEC/tunnel relay
    -> UDP
    -> 对端 FEC/tunnel relay
    -> 上层 / TUN
```

相似点：

- 都是在线处理真实流量，而不是只做离线 trace 改写。
- 都有 sender/client 和 receiver/server 两端。
- 都有封装和解封装。
- 都可以在真实 A-B 链路上测 FCT、字节开销、CPU、内存。
- 都可以产生日志或 packet event，用于后续 WF attack 评估。

关键区别：

```text
WFDefProxy:
  通道 + WF padding 防御
  侧重 dummy/chaff、timing shaping、burst shaping
  不生成 FEC repair/parity
  不恢复丢包
  主要是 TCP-based pluggable transport

FeRN:
  通道 + FEC 传输优化
  侧重 UDP/TUN tunnel、FEC encoder/decoder、repair/parity
  在丢包场景下恢复数据
  FEC-as-FRONT 后增加 WF-like shaped parity
```

因此可以说：

```text
WFDefProxy 和 FeRN 都是在线通道系统。
```

但不能说它们功能完全一样。更准确的定位是：

```text
WFDefProxy 是承载 WF 防御算法的 TCP transport 平台。
FeRN 是承载 FEC/隧道优化算法的 UDP/TUN tunnel 平台。
FEC-as-FRONT 是把 FeRN 的 FEC parity 调度成 WF 防御形状。
```

实验中推荐使用 WFDefProxy 的 FRONT 作为传统 dummy-padding 在线通道基线，使用 FeRN 的 FEC-as-FRONT 作为 functional-padding 在线通道方案。

## WFDefProxy 是什么

WFDefProxy 是一个在线 pluggable transport 平台。它的作用是截获上层流量，在传输前进行防御算法处理，再发给对端。

抽象流程：

```text
上层数据
  -> WFDefProxy client transport
  -> 加密 / padding / timing shaping / dummy
  -> TCP connection
  -> WFDefProxy server transport
  -> 解封装
  -> 交给上层接收端
```

它和离线 WF trace 加工的区别是：

```text
离线 trace 加工:
  原始 trace 已经采好
  -> 离线算法添加 delay/dummy
  -> defended trace
  -> attack evaluation

WFDefProxy:
  流量正在发出
  -> transport 在线截获
  -> 实时添加 delay/dummy/control packet
  -> 通过网络发给对端
```

所以 WFDefProxy 更接近真实系统实现，但它仍然是平台。真正用于比较的是它上面的具体 defense，例如 FRONT。

## WFDefProxy FRONT-only 的数据流程

在不接 Tor 的 benchmark harness 中，可以把 WFDefProxy FRONT-only 看成：

```text
input file / CW trace
  -> sender/replayer
  -> WFDefProxy FRONT client transport
  -> TCP A-B link
  -> WFDefProxy FRONT server transport
  -> receiver
  -> discard 或 write file
  -> application-level ACK
```

重要边界：

- WFDefProxy 本身没有 FEC。
- FRONT-only 产生的是 dummy/chaff padding，不产生 repair/parity packet。
- WFDefProxy 不恢复丢包。
- WFDefProxy 不自带普通文件传输协议，需要单独写 harness。
- 现有 `obfs4proxy/obfs4proxy` 二进制是 Tor managed pluggable transport，直接运行需要 Tor 环境。
- 无 Tor 测试应直接调用 `transports/front` 等 Go API，而不是直接运行 `obfs4proxy` 二进制。

关于 WFDefProxy/obfs4 为什么使用 TCP、以及为什么现有 `obfs4proxy` 二进制需要 Tor managed transport 环境，详见 `WFDEF_BENCH_PLAN.md` 的 `obfs4 与 Tor 依赖` 小节。

## FeRN/FEC-as-FRONT 的数据流程

FeRN/FEC-as-FRONT 的关键想法是：

```text
FRONT 原本需要 dummy/chaff padding。
如果链路本来就需要 FEC repair/parity，
就尽量把 FEC repair/parity 放到 FRONT padding slot 里。
```

抽象流程：

```text
input file / flow
  -> tcp_fct_bench client 或 trace replayer
  -> FeRN tunnel ingress
  -> FEC encoder
  -> shaped parity scheduler
  -> UDP tunnel packet
  -> A-B link
  -> FEC decoder
  -> FeRN tunnel egress
  -> tcp_fct_bench server 或 receiver
  -> application-level ACK
```

FEC-as-FRONT 的约束：

- 真实 data packet 不应为了混淆而延迟。
- 只调度已经因果可用的 parity。
- parity 不足以覆盖 FRONT slot 时，可以记录 residual dummy 或补 dummy。
- 重点指标是 FRONT slot coverage、functional padding ratio、residual dummy ratio。

## ACK 的含义

实验里要区分三类 ACK：

```text
TCP ACK:
  操作系统 TCP 栈内部确认，不代表 object 已完整传到应用层。

WFDefProxy control signal:
  transport 内部握手、状态、dummy/padding 控制，不代表文件传输完成。

application-level ACK:
  receiver 确认完整收到本次 object/trace 后返回给 sender。
```

对比实验应统一使用 application-level ACK 作为 FCT 完成点。

FeRN 当前 `tcp_fct_bench` 的完成语义是：

```text
client connect()
client 发送 8 字节 object_size header
client 发送 object body
server read_exact(header)
server read_exact(body)
server write_all("OK")
client read_exact("OK")
client 记录 FCT
```

WFDefProxy harness 应实现同等语义：

```text
sender 写入 object_size header
sender 写入 object body 或按 trace 重放 events
receiver 读满预期数据
receiver 返回 "OK"
sender 收到 "OK"
sender 记录 FCT
```

如果只做 WF trace 防御效果评估，receiver 可以只读出数据并丢弃；但如果要测 FCT，必须有 application-level ACK。

## 两者为什么可以比较

两者面对的是同一个攻击者模型：

```text
被动 WF 攻击者观察 A-B 链路上的外层 packet sequence。
攻击者使用 timing、direction、size、burst 等特征做网站指纹分类。
```

在攻击者眼里，两个系统最终都输出一条 defended trace：

```text
WFDefProxy FRONT-only:
  data + dummy/chaff

FEC-as-FRONT:
  data + fec_parity + residual_dummy
```

只要统一输入 trace、链路条件和输出格式，就可以比较：

```text
1. WF attack accuracy 是否下降到相近水平？
2. 为达到该防御效果，额外发送了多少字节？
3. FEC-as-FRONT 中多少 padding 是 functional parity？
4. residual dummy 还剩多少？
5. 在 loss 场景下，FEC-as-FRONT 是否改善或保持 FCT/recovery？
```

这就是比较的核心：不是比较“哪个平台更好”，而是比较“传统 dummy padding”和“functional padding”的安全-性能-开销 tradeoff。

## 不建议强行套叠两个系统

不推荐：

```text
FeRN UDP/FEC over WFDefProxy TCP
```

原因：

- TCP 会重传和排序，隐藏底层丢包。
- FEC 的 recovered packets、decode failures 会失真。
- loss 下 FCT 和 FEC 收益边界会被 TCP 行为污染。
- WFDefProxy padding 和 FeRN shaped parity 混在一起后，难以归因。

也不推荐把结论写成：

```text
FEC-as-FRONT 比 WFDefProxy 更好。
```

推荐做法：

```text
WFDefProxy FRONT-only:
  用 WFDefProxy harness 跑同一批 trace，输出 defended trace 和 overhead。

FEC-as-FRONT:
  用 FeRN/FEC 隧道跑同一批 trace 或 object workload，输出 defended trace、FCT 和 FEC stats。

统一分析:
  把两边输出转换成统一 event 格式，再用同一套 attack 和统计 pipeline 比较。
```

## 推荐 baseline 矩阵

最少应包含：

```text
raw
  无防御、无 FEC。

null
  WFDefProxy 无防御 transport baseline，用于验证 harness。

FRONT-only
  WFDefProxy FRONT，传统 dummy/chaff padding baseline。

FEC-only
  FeRN FEC 正常运行，不按 FRONT shape。

FRONT + FEC naive stack
  FRONT dummy padding 和 FEC parity 各发各的，高开销朴素叠加 baseline。

FEC-as-FRONT
  FeRN parity/repair packet 尽量覆盖 FRONT slots。

FEC-as-FRONT + residual dummy
  parity 覆盖不足时再补 dummy，检查能否接近 FRONT-only 防御强度。
```

可选：

```text
obfs4
  加密/混淆连接 baseline，但不是核心对象。
  它没有 FRONT schedule，也没有 FEC repair/parity。
```

## 推荐实验方案

### 1. 离线 trace 安全评估

目标：先证明 FEC-as-FRONT 在 trace 层面有安全意义。

输入：

```text
公开 WF trace 或 CW trace
统一格式: time_ms,direction,size,kind
```

流程：

```text
1. raw trace
2. FRONT-only simulator 或 WFDefProxy FRONT harness
3. FEC-only simulator
4. FEC-as-FRONT causal simulator
5. FEC-as-FRONT + residual dummy
6. 输出 defended trace
7. 用统一 WF attack pipeline 评估 accuracy/precision
```

回答：

```text
FRONT slot coverage 有多少？
functional padding ratio 有多少？
residual dummy ratio 有多少？
WF attack accuracy 是否下降？
FEC-as-FRONT 是否接近 FRONT-only 防御效果？
```

### 2. A-B 真实链路 FCT 与开销评估

目标：验证真实传输中 shaped parity 是否破坏或改善性能。

输入：

```text
固定大小 object: 64K, 1M, 8M, 32M
或按 trace event 重放的数据流
```

链路条件：

```text
clean
1% loss
3% loss
不同 utilization，例如 0/85/90
固定 RTT/带宽/queue
```

流程：

```text
1. raw/direct baseline
2. FEC-only
3. FRONT-only
4. FRONT + FEC naive stack
5. FEC-as-FRONT
6. FEC-as-FRONT + residual dummy
7. 每个配置重复多次
8. 记录 client JSONL、server JSONL、FERN_STATS、pcap 或 packet event
```

回答：

```text
FCT p50/p95/p99 如何变化？
tx bytes/app byte 如何变化？
recovered packets 有多少？
decode failures 是否上升？
functional padding 是否减少额外 dummy？
FEC shaping 是否破坏原本 FEC 收益边界？
```

### 3. 统一输出格式

无论来自 WFDefProxy 还是 FeRN，都转成同一种事件格式：

```text
time_ms,direction,size,kind,source,run_id,flow_id
```

建议 `kind` 至少包含：

```text
data
dummy
fec_original
fec_parity
fec_group_final
residual_dummy
control
```

统一格式后，attack pipeline 和统计脚本不需要关心数据来自哪个系统。

## 关键公平性要求

对比时必须保持：

- 输入 trace 相同
- object size/workload 相同
- loss、RTT、带宽、queue 相同
- FRONT target schedule 或 Rayleigh-like 参数相同
- 每个配置重复多次
- 随机种子记录到 metadata
- `FEC-as-FRONT` 不延迟真实 data packet
- `shape_policy=off` 下 FeRN 行为必须和原有 fixed FEC 一致
- 对 WFDefProxy FRONT-only 和 FEC-as-FRONT 使用同一套 attack pipeline

## 主要指标

安全侧：

```text
WF attack accuracy/precision
FRONT slot coverage
functional padding ratio
residual dummy ratio
```

开销侧：

```text
data overhead vs raw
extra overhead vs FRONT
tx bytes/app byte
wire_bytes_a_to_b
wire_bytes_b_to_a
```

性能侧：

```text
FCT p50/p95/p99
throughput
deadline_met
CPU/内存
```

FEC 侧：

```text
recovered packets
recovered bytes
decode failures
decode failure bytes
fec parity packets
fec padding packets
fec slot budget target parity
fec slot budget actual parity
fec slot budget residual dummy
```

## 结论表达建议

推荐把最终结论分成三档：

```text
强结论:
  FEC-as-FRONT 在相近 WF 防御效果下，减少额外 dummy，
  并在 lossy 场景下保持或改善 FCT/recovery。

中等结论:
  FEC parity 可以覆盖部分 FRONT slots，但仍需要 residual dummy；
  方案优于 FRONT + FEC naive stack，但不是零额外。

负结论:
  当前 block FEC parity 在因果上难以覆盖 FRONT slots；
  需要 streaming/sliding FEC 或重新设计 scheduler。
```

避免：

```text
FEC-as-FRONT 优于 WFDefProxy。
```

推荐：

```text
FEC-as-FRONT 相比 WFDefProxy FRONT-only，
在相同或相近 WF 防御效果下减少了无功能 dummy padding，
并在 lossy 场景下保留或改善了 FEC 恢复收益。
```
