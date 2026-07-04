# WFDefProxy 单链路性能与防御效果测试方案

## 目标

本方案用于在不接入 Tor 公网的情况下，把 WFDefProxy 当作 A 到 B 的传输通道，评估不同网站指纹防御算法对真实 CW trace 的影响。

测试目标包括：

- 防御算法带来的传输开销
- padding 后的链路流量形态变化
- WF attack 在 defended trace 上的分类效果
- 不同 transport 的带宽、时延、吞吐、CPU 和内存开销

推荐表述为：

```text
在无 Tor 的真实 TCP 链路上评估 WFDefProxy transport 对真实 CW trace 的防御效果和传输开销。
```

## 可行性结论

可行。不需要 Tor client、Tor bridge、公网 Tor relay 或 consensus/bootstrap。

但底层连接仍然必须是双向 TCP。即使业务数据只从 A 发到 B，WFDefProxy transport 也需要双向连接来完成：

- 握手
- 密钥协商
- 控制信号
- dummy/padding 包
- transport 状态同步

B 端可以不做业务处理，只需要把收到的数据读出后丢弃或写入文件。

## 不建议直接使用 obfs4proxy 二进制

当前 `obfs4proxy/obfs4proxy` 是 Tor managed pluggable transport，默认依赖 Tor 提供的 managed transport 环境变量。

因此它不适合作为普通的 A 到 B 传输工具直接运行。

推荐新增一个专门的测试工具，例如：

```text
cmd/wfdef-bench
```

这个工具直接调用仓库中的 transport factory，而不是通过 Tor 启动。

## obfs4 与 Tor 依赖

如果直接运行现有 `obfs4proxy/obfs4proxy` 二进制，需要手动搭 Tor，因为它不是普通文件传输程序，而是由 Tor 管理启动的 pluggable transport。

如果只是在新测试工具中直接调用 `transports/obfs4` 的 Go API，则不需要 Tor。此时 obfs4 可以作为一个加密/混淆连接 baseline，用于测量普通传输层开销。

### 为什么使用 TCP

WFDefProxy/obfs4 继承的是 Tor pluggable transport 模型。Tor client 和 bridge/relay 之间的 OR 连接本来就是可靠、有序、双向 byte stream，因此 obfs4/WFDefProxy 也围绕 TCP stream 设计。

典型 Tor PT 路径是：

```text
Tor client
  -> PT client, obfs4/WFDefProxy
  -> TCP
  -> PT server, obfs4/WFDefProxy
  -> Tor bridge ORPort
```

选择 TCP 的原因包括：

- Tor OR 连接本身是 TCP stream。
- obfs4 的目标是隐藏 Tor 连接特征，而不是提供 UDP 隧道。
- TCP 更容易穿过 NAT、防火墙和普通网络环境。
- Tor managed pluggable transport 接口主要面向 stream transport。
- obfs4 的握手、ntor、framing、加密逻辑都围绕双向 stream 实现。

### 为什么现有 obfs4proxy 二进制需要 Tor 管理

这不是说 obfs4 算法必须连接公网 Tor，而是当前 `obfs4proxy/obfs4proxy` 二进制的运行方式依赖 Tor managed transport 环境。

Tor 会通过 `torrc` 启动它：

```text
ClientTransportPlugin front exec /path/to/obfs4proxy
ServerTransportPlugin front exec /path/to/obfs4proxy
```

并设置一组环境变量，例如：

```text
TOR_PT_CLIENT_TRANSPORTS
TOR_PT_SERVER_TRANSPORTS
TOR_PT_STATE_LOCATION
TOR_PT_MANAGED_TRANSPORT_VER
TOR_PT_SERVER_BINDADDR
TOR_PT_ORPORT
TOR_PT_EXTENDED_SERVER_PORT
```

如果直接执行：

```bash
./obfs4proxy
```

它不知道：

- 当前应该作为 client 还是 server。
- 启用哪个 transport。
- 监听哪个地址。
- state directory 在哪里。
- server 侧应该连接哪个 ORPort。
- client 侧应该给 Tor 暴露哪个 SOCKS listener。

因此直接运行现有二进制会失败，通常表现为必须作为 managed transport 运行。

准确说法是：

```text
obfs4/WFDefProxy 的算法不必须使用真实 Tor 网络；
现有 obfs4proxy 二进制必须由 Tor managed transport 环境启动；
如果写独立 harness 调用库，就可以完全绕开 Tor。
```

可选路线：

```text
1. 直接使用现有 obfs4proxy 二进制
   需要 Tor 启动和管理。可以是公网 Tor，也可以是私有 Tor 测试网。

2. 写 harness 调用 transport API
   不需要 Tor。测试工具自己负责 listen/dial、state/cert、client/server role、ACK 和 metrics。

3. 修改 obfs4proxy 支持 standalone 模式
   也不需要 Tor，但工程量比 harness 大，且容易偏离原项目设计。
```

但 obfs4 不是 FRONT，也不是 FEC。它不能单独回答 FEC-as-FRONT 的核心问题。

obfs4 harness 可以覆盖的指标主要是：

```text
FCT p50/p95/p99
tx bytes/app byte
吞吐
CPU/内存
基础传输稳定性
```

obfs4 不能单独覆盖：

```text
WF attack accuracy/precision
FRONT slot coverage
residual dummy ratio
functional padding ratio
recovered packets
decode failures
FEC-as-FRONT 是否优于 FRONT-only + FEC naive stack
```

原因是 obfs4 不会生成 FRONT 的 Rayleigh/front-loaded padding schedule，也没有 FEC repair/parity packet。它不能测量 parity 是否因果覆盖 FRONT padding slot，也不能测 residual dummy 或 functional padding。

因此 obfs4 最多作为辅助 baseline，不应作为主实验对象。

## 推荐架构

```text
A 端
真实 CW trace replayer
  -> WFDefProxy client transport
  -> TCP 网络
  -> WFDefProxy server transport
  -> B 端读取并丢弃或写文件
```

命令形式可以设计为：

```bash
# B 端
wfdef-bench recv --transport front --listen :34000 --out /dev/null

# A 端
wfdef-bench send --transport front --addr B_IP:34000 --trace cw_trace.csv
```

如果只测单向开销，A 按 trace 向 B 发送，B 只读出并丢弃即可。

如果要评估 WF 防御效果，推荐重放双向 trace：

```text
client -> server 事件由 A 写入
server -> client 事件由 B 写入
A 和 B 收到的数据都读出后丢弃
```

B 不需要处理网页内容，但应按 trace 产生反向流量。这样攻击者在 A-B 链路上看到的 defended trace 更接近真实网站指纹流量。

## Trace 重放要求

CW 是真实采集的网站指纹 trace，不能简单把 trace 文件当连续 byte stream 发送。

不推荐：

```bash
cat trace.bin | wfdef-bench send
```

推荐按事件重放：

```text
timestamp, direction, size
```

如果只做单向 A 到 B，可以使用：

```text
timestamp, size
```

重放器需要尽量保持原始时间间隔和每个事件的数据大小。这样 FRONT、Tamaraw、RegulaTor、Random-WT 的状态机和 padding 行为才会接近真实输入。

## Transport 选择

第一轮建议测试：

```text
null       无防御 baseline
front      FRONT
tamaraw    Tamaraw
regulator  RegulaTor
randomwt   Random-WT
```

`wfgan` / Surakav 暂不建议放入第一轮，因为它还依赖 Python gRPC 生成服务，运行变量更多。当前代码中的 gRPC 地址是 `localhost:9999`，服务端脚本是：

```text
transports/wfgan/grpc/py/server.py
```

## 测量指标

建议至少记录：

```text
application_bytes      原始 CW 数据量
wire_bytes_a_to_b      A 到 B 实际线上字节数
wire_bytes_b_to_a      B 到 A 控制包、反向数据和 dummy 字节数
duration               传输耗时
throughput             有效吞吐
bandwidth_overhead     wire_bytes / application_bytes
latency_overhead       重放完成时间增加比例
attack_accuracy        WF 分类准确率
cpu/memory             A、B 两端资源开销
```

其中 `null` transport 应作为 baseline，用于确认重放和采集流程本身不会引入异常。

结合 `/data/fuyuhan/fec-tunnel/idea.md` 中的 FEC-as-FRONT 目标，完整实验指标还应包括：

```text
WF attack accuracy/precision
FRONT slot coverage
residual dummy ratio
functional padding ratio
data overhead vs raw
extra overhead vs FRONT
FCT p50/p95/p99
recovered packets
decode failures
tx bytes/app byte
```

这些指标不能只靠 obfs4 覆盖，需要把离线 trace simulator 和 A-B 真实链路 harness 结合起来。

## 抓包与攻击评估

推荐在 A-B 链路上抓包或统计 socket 字节。

流程：

```text
1. 用 null transport 重放原始 CW trace，确认采集到的链路 trace 接近输入 trace
2. 分别测试 front / tamaraw / regulator / randomwt
3. 每个 trace 重复多次，因为 padding 和采样存在随机性
4. 抓取 defended pcap 或直接记录 defended packet event
5. 从 defended trace 提取 WF attack 特征
6. 比较分类准确率、带宽膨胀、时延、吞吐、CPU 和内存
```

针对 FEC-as-FRONT，建议分层组织实验对象：

```text
raw                         原始传输，无防御、无 FEC
null                        WFDefProxy 无防御传输 baseline
obfs4                       加密/混淆连接 baseline，可选
FRONT-only                  只做 FRONT padding
FEC-only                    只做 FEC repair/parity
FRONT + FEC naive stack     FRONT padding 和 FEC 朴素叠加
FEC-as-FRONT                用 FEC repair/parity 覆盖 FRONT slot
FEC-as-FRONT + residual     parity 覆盖不足时补 residual dummy
```

核心判断不是 obfs4 是否有效，而是：

```text
FEC repair 包能不能覆盖 FRONT padding slot？
覆盖不了的 residual dummy 有多少？
functional padding 是否降低 WF attack accuracy？
FEC shaping 是否破坏 FCT/recovery/decode failure？
FEC-as-FRONT 是否优于 FRONT-only + FEC naive stack？
```

如果目标是模拟真实攻击者，应以攻击者在 A-B 链路上能观察到的数据为准，包括：

- 包方向
- 包大小
- 包时间戳
- burst 结构
- dummy/padding 后的额外流量

## 实现注意事项

不要只对 transport connection 调普通 `Write` 来发送全部数据。这个仓库中多个 defense 的核心逻辑在 `ReadFrom` 中实现。

测试工具内部应使用 `io.Copy` 或显式调用对应 transport connection 的 `ReadFrom`，让防御逻辑实际生效。

抽象结构：

```go
// B side
sf, _ := transport.ServerFactory(stateDir, serverArgs)
rawConn, _ := listener.Accept()
ptConn, _ := sf.WrapConn(rawConn)
io.Copy(io.Discard, ptConn)

// A side
cf, _ := transport.ClientFactory(stateDir)
ptConn, _ := cf.Dial("tcp", "B_IP:34000", net.Dial, clientArgs)
io.Copy(ptConn, traceReplayReader)
```

实际实现时还需要为不同 transport 准备 server/client 参数。服务端第一次启动时需要生成 cert/state，客户端需要使用对应 cert 和防御参数。

## 结论范围

这种方案可以评估：

```text
WFDefProxy 防御算法本身的开销
padding 后的流量形态变化
真实 TCP A-B 链路上的 defended trace
WF attack 在 defended trace 上的分类准确率变化
```

不能直接代表：

```text
完整 Tor Browser 浏览场景
Tor cell 调度
Tor relay 拥塞
Tor circuit 行为
公网 Tor bootstrap
真实网页加载行为
```

因此报告中应避免把结论直接表述为完整 Tor 场景下的防御效果。更严谨的表述是：本实验测量的是 WFDefProxy transport 在无 Tor 的真实 TCP 链路上对真实 CW trace 的防御效果和传输开销。
