# obfs4 / WFDefProxy / FRONT / FEC 对话记录

日期：2026-07-04

## 1. obfs4 是什么

obfs4 不是典型的 Website Fingerprinting 防御算法。它更准确地说是 Tor 的一种 pluggable transport / 流量混淆传输层，目标是让 Tor bridge 连接不像 Tor，抵抗 DPI、协议识别和主动探测。

obfs4 主要做：

- 握手
- 认证
- 加密
- 分帧
- 协议混淆
- 抗主动探测

它不以改变网站访问 trace 的包时序、方向、长度分布为核心目标，所以不能等同于 FRONT、Tamaraw、RegulaTor 这类 WF defense。

## 2. WFDefProxy 是什么

WFDefProxy 是基于 obfs4proxy 框架扩展出来的 WF 防御承载平台。它复用 obfs4/defconn 风格的握手、加密和分帧能力，然后把不同 WF 防御算法实现成不同 transport。

仓库中的 transport 注册点在：

- `wfdef/transports/base/base.go`
- `wfdef/transports/transports.go`

每个 transport 需要实现：

- `Name()`
- `ClientFactory()`
- `ServerFactory()`

WFDefProxy 中注册了：

- `obfs4`
- `wfgan`
- `tamaraw`
- `front`
- `randomwt`
- `regulator`
- `null`
- `defconn`

因此，WFDefProxy 不是单个防御算法，而是一个在线 pluggable transport 平台；真正用于 WF 防御的是挂在它上面的具体 transport，例如 FRONT、Tamaraw、RegulaTor、Random-WT、Surakav/WFGAN。

## 3. 整体链路结构

client/server 在这里指 WFDefProxy / obfs4proxy 这对 pluggable transport 端点，不是网站的客户端/服务器，也不是 Tor 网络里的入口/出口节点。

整体结构：

```text
用户机器 Client Side                                      Bridge / Server Side
────────────────────                                      ───────────────────

Browser / App
    │
    │  应用流量，例如网页访问
    ▼
Local Tor Client
    │
    │  Tor 自己的 OR/TLS/cell 字节流
    │  已经是 Tor 加密后的数据，不是 HTTP 明文
    ▼
WFDefProxy Client Transport
obfs4proxy + frontConn
    │
    │  FRONT / defconn 处理：
    │  - 切成 payload packet
    │  - 补 padding
    │  - 插入 dummy packet
    │  - 发送 SignalStart / SignalStop
    │  - defconn 加密和封帧
    ▼
════════════════════════════════════════════════════════════
        外层 TCP 链路，攻击者能观察到这里的 defended trace
        看到的是加密 frame + padding + dummy 的时间/大小形态
════════════════════════════════════════════════════════════
    ▼
WFDefProxy Server Transport
obfs4proxy + frontConn
    │
    │  解 defconn/FRONT 外层：
    │  - 解密 frame
    │  - payload 还原给 Tor
    │  - dummy 丢弃
    │  - signal 用来控制 server 侧 padding 状态
    ▼
Bridge Tor ORPort
    │
    │  Tor 协议数据继续进入 Tor 网络
    ▼
Tor Network
    │
    ▼
Exit / Onion Service / Website
```

双向流量：

```text
上行，请求方向：

Local Tor
  -> WFDefProxy client ReadFrom()
  -> FRONT padding / dummy / signal
  -> defconn 加密封帧
  -> TCP wire
  -> WFDefProxy server Read()
  -> 丢弃 dummy，取出 payload
  -> Bridge Tor ORPort
  -> Tor network


下行，响应方向：

Tor network
  -> Bridge Tor ORPort
  -> WFDefProxy server ReadFrom()
  -> FRONT padding / dummy
  -> defconn 加密封帧
  -> TCP wire
  -> WFDefProxy client Read()
  -> 丢弃 dummy，取出 payload
  -> Local Tor
  -> Browser / App
```

WFDefProxy 不替代 Tor，也不解密 Tor 内层内容。它只包在 Local Tor 和 Bridge Tor 之间，把这段 bridge 连接的外层流量形态改掉。

## 4. 为什么说 WFDefProxy 从 Tor 读取原始数据

这里的“原始数据”不是 HTTP 明文，而是还没有经过 WFDefProxy/FRONT 防御处理的 Tor 字节流。

浏览器先把请求交给本地 Tor。本地 Tor 已经把它变成 Tor 的 OR/TLS/cell 字节流。WFDefProxy 读到的是本地 Tor 发给 bridge 的 Tor 协议字节流，而不是网站明文。

server 端解密的是 WFDefProxy/defconn 这一层的外层加密和封装，不是解密 Tor 流量本身。解完以后得到的是 Tor client 原本要发给 bridge 的 OR 字节流，然后转交给 bridge 上的 Tor 进程。bridge Tor 再继续把它转进 Tor 网络。

## 5. obfs4proxy 的 copyLoop

`wfdef/obfs4proxy/obfs4proxy.go` 中的 `copyLoop` 是核心转发逻辑：

```go
io.Copy(b, a)
io.Copy(a, b)
```

其中：

- `a` 是 SOCKS/ORPort 一侧的 Tor 连接
- `b` 是 pluggable transport 连接，例如 `frontConn`

在 client 侧：

```text
a = 本地 Tor 连接到 obfs4proxy client 的 SOCKS 连接
b = frontConn，也就是连向 bridge 侧 WFDefProxy server 的 transport 连接
```

所以：

```text
io.Copy(b, a)
```

会触发 `frontConn.ReadFrom(a)`：

```text
从本地 Tor 读 OR 字节流
  -> FRONT 切包 / padding / dummy / signal
  -> defconn 加密封帧
  -> 发给 bridge 侧 WFDefProxy server
```

而：

```text
io.Copy(a, b)
```

会触发 `frontConn.Read()`：

```text
从 bridge 侧 WFDefProxy server 收加密 frame
  -> defconn 解密
  -> front.readPackets 丢弃 dummy，只取 payload
  -> 写回本地 Tor
```

server 侧也有对称的 copyLoop：

```text
a = bridge Tor 的 ORPort 连接
b = 来自 client 侧的 frontConn
```

## 6. frontConn 如何基于 defconn 扩展 FRONT

`frontConn` 定义在 `wfdef/transports/front/front.go`：

```go
type frontConn struct {
    *defconn.DefConn
    wMin    float32
    wMax    float32
    nServer int
    nClient int

    paddingChan chan bool
}
```

`DefConn` 已经有：

- 底层 TCP 连接 `Conn`
- `Encoder` / `Decoder`
- `SendChan`
- `ErrChan`
- `CloseChan`
- 接收 buffer
- 状态机 `ConnState`
- `MakePacket()`
- `Send()`
- 握手、加密、分帧等基础能力

`frontConn` 额外加了 FRONT 需要的参数：

- `wMin/wMax` 控制 Weibull 时间分布窗口
- `nClient/nServer` 控制最多发多少 dummy 包
- `paddingChan` 用来通知 padding 协程开始或停止

所以它不是重写整条协议，而是在 defconn 连接上增加 FRONT padding 调度：

```text
raw TCP + defconn 握手/加密/分帧
  -> frontConn 增加 FRONT padding 调度
```

## 7. ReadFrom 是发送方向核心

`frontConn.ReadFrom` 负责：

```text
从 Tor 读原始 Tor 字节流
  -> 判断是否启动防御
  -> 切成固定大小 payload 包
  -> 按 FRONT 时间表插入 dummy 包
  -> 交给 defconn.Send 加密发送
```

它启动几个协程：

- `go conn.Send()`：从 `SendChan` 取 `PacketInfo`，调用 `DefConn.MakePacket()` 加密、封帧、写到底层 TCP。
- padding factory：监听 `paddingChan`，收到 `true` 时采样 FRONT 的 dummy 时间表，收到 `false` 时清空未发送 dummy。
- padding sender：按采样时间点发送 `PacketTypeDummy`。
- ticker：周期性检查真实流量，如果流量不足，就停止防御并发 `SignalStop`。

FRONT 采样逻辑：

```text
w_tmp = Uniform(wMin, wMax)
n_tmp = Uniform(1, N)
t_i   = Weibull(k=2, lambda=sqrt(2) * w_tmp)
```

采样后得到一串 dummy 发送时间，排序后放进队列。padding sender 到点就发：

```go
conn.SendChan <- defconn.PacketInfo{
    PktType: defconn.PacketTypeDummy,
    Data: []byte{},
    PadLen: defconn.MaxPacketPaddingLength,
}
```

真实数据会被切成最多 `MaxPacketPayloadLength` 一块。仓库中该值是 536。最后一块不足 536 时会补 padding。

```go
conn.SendChan <- defconn.PacketInfo{
    PktType: defconn.PacketTypePayload,
    Data: payload[:rdLen],
    PadLen: uint16(defconn.MaxPacketPaddingLength - rdLen),
}
```

dummy 包没有真实数据，全部是 padding。攻击者在链路上看到的是被补齐、被插入 dummy 后的外层 packet 序列。

## 8. start/stop signal 如何同步两端

client 观察上游 Tor 流量：

```text
client 观察上游 Tor 流量
  -> client 决定 Start/Stop
  -> client 发 SignalStart / SignalStop 给 server
  -> server 根据信号开始/停止自己的 padding
```

client 端看到流量开始后，会从 `Stop/Ready` 切到 `Start`，发送 `PacketTypeSignalStart`，并让本地 padding 协程启动：

```go
conn.SendChan <- defconn.PacketInfo{
    PktType: defconn.PacketTypeSignalStart,
    Data: []byte{},
    PadLen: defconn.MaxPacketPaddingLength,
}
conn.paddingChan <- true
```

server 端不会自己判断网页是否开始加载，而是依赖 client 发来的 signal。

server 的 `readPackets` 收到 `PacketTypeSignalStart` 后：

```go
conn.paddingChan <- true
conn.ConnState.SetState(defconn.StateStart)
```

收到 `PacketTypeSignalStop` 后：

```go
conn.paddingChan <- false
conn.ConnState.SetState(defconn.StateStop)
```

## 9. Read 是接收方向核心

`frontConn.Read` 很短：

```go
func (conn *frontConn) Read(b []byte) (n int, err error) {
    return conn.DefConn.MyRead(b, conn.readPackets)
}
```

意思是：复用 `DefConn.MyRead` 的 buffer 逻辑，但包解析函数换成 FRONT 自己的 `readPackets`。

`readPackets` 做：

```text
从底层 TCP 读加密 frame
  -> Decoder 解密
  -> 解析 pktType / payloadLen / payload
  -> 根据类型处理
```

关键处理：

- `PacketTypePayload`：把 payload 写入 `ReceiveDecodedBuffer`，之后 `Read()` 返回给 Tor。
- `PacketTypeDummy`：什么都不做，直接丢弃。
- `PacketTypeSignalStart`：server 端启动 padding。
- `PacketTypeSignalStop`：server 端停止 padding。
- `PacketTypePrngSeed`：重置长度混淆分布。

因此 dummy 包只存在于 WFDefProxy 两端之间的外层链路上，永远不会交给 Tor。Tor 看到的仍然只是原始 Tor byte stream。

## 10. WFDefProxy 是否有 FEC

当前 WFDefProxy 没有实际 FEC 功能。仓库中没有 FEC encoder/decoder、repair/parity 包实现。FEC 只出现在方案文档里。

文档里明确区分：

- WFDefProxy 本身没有 FEC。
- FRONT-only 产生的是 dummy/chaff padding，不产生 repair/parity packet。

所以 WFDefProxy 当前做的是：

- WF padding
- timing shaping
- dummy insertion
- transport wrapping

不是 FEC。

## 11. FEC 与 TCP 的关系

不是 FEC 埋在 TCP 里。TCP 本身没有应用层 FEC repair/parity。TCP 提供可靠、有序字节流，丢包时靠重传、拥塞控制、排序恢复。

WFDefProxy 建在 TCP stream 上，所以它天然看到的是一个可靠字节流，而不是一组可独立恢复的 datagram。

问题不是“FEC 已经埋进 TCP 不能改”，而是：

```text
WFDefProxy 当前架构 = TCP stream transport
FEC 通常需要 = packet/datagram/block 层面的 source symbols + parity symbols + loss/recovery 语义
```

在 TCP 之上再做 FEC 可以写，但意义会被 TCP 污染：

```text
应用数据
  -> FEC parity
  -> WFDefProxy / TCP
  -> TCP 自己重传丢包
```

这样很难评估 FEC 的真实收益，因为 TCP 已经把丢包恢复掉了；同时 TCP 的队头阻塞、重传时延、拥塞控制会影响 FEC 的时序和 FCT。

对 FEC-as-FRONT 这种想让 parity 包填充 FRONT padding slot 的方案，TCP stream 会让归因变得混乱。

## 12. 更合理的 FEC-as-FRONT 层次

如果要做真正干净的 FEC-as-FRONT，更合理的层次是：

```text
UDP / TUN / QUIC-like packet tunnel
  -> FEC encoder
  -> shaped parity scheduler，把 parity 放进 FRONT-like slots
  -> FEC decoder
```

而不是直接塞进 WFDefProxy 的 TCP stream 里。

三类方案可以区分为：

```text
WFDefProxy FRONT-only:
  real data + dummy padding
  没有 FEC

naive stack:
  real data + dummy padding + FEC parity
  两套开销叠加，归因差

FEC-as-FRONT:
  real data + fec parity as functional padding
  parity 尽量替代 dummy，需要专门的 packet/FEC tunnel 设计
```

结论：

```text
当前 WFDefProxy 没有 FEC；
它是基于 TCP stream 的 WF 防御 transport；
要实现 FEC-as-FRONT，最好不要硬塞进现有 TCP/obfs4proxy 流里，
而是单独在 UDP/TUN/FEC tunnel 层实现，再和 WFDefProxy FRONT-only 做对比。
```

## 13. 没有 Tor network 时是否还能使用 WFDefProxy

可以，但要分两种情况。

### 13.1 没有公网 Tor network，但还有 Tor 进程

可以搭一个本地或私有 Tor bridge 测试环境：

```text
Local Tor client
  -> WFDefProxy client transport
  -> TCP
  -> WFDefProxy server transport
  -> private Tor bridge ORPort
```

这种方式仍然用现有 `obfs4proxy/obfs4proxy` 二进制，因为它是 Tor managed pluggable transport，需要 Tor 通过 `ClientTransportPlugin` / `ServerTransportPlugin` 启动它。

它不一定要连公网 Tor，但需要 Tor 进程提供 managed transport 环境和 ORPort。

### 13.2 完全没有 Tor 进程

也可以使用 WFDefProxy 的算法和 transport 代码，但不能直接把现有 `obfs4proxy/obfs4proxy` 当普通代理程序运行。

原因是这个二进制默认依赖 Tor managed transport 环境变量。没有 Tor 时，更推荐写 standalone harness 直接调用 transport factory。

无 Tor 推荐结构：

```text
A 端 trace/file/application replayer
  -> WFDefProxy client transport, 例如 front
  -> TCP
  -> WFDefProxy server transport, 例如 front
  -> B 端读取、丢弃、写文件或回放响应
```

也就是自己写一个小工具替代 Tor 做 listen/dial、参数配置、连接管理和指标采集。

示意代码：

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

关键注意：不要只调用 `ptConn.Write(...)` 一次把数据写进去。这个仓库里 FRONT/Tamaraw/RegulaTor 等防御的主要逻辑在 `ReadFrom`，所以测试工具应使用 `io.Copy(ptConn, reader)` 或显式触发 `ReadFrom`，否则 padding/state machine 可能不生效。

结论：

```text
要跑原版 obfs4proxy 二进制：需要 Tor 管理它。
要测试 WFDefProxy 防御算法：不需要 Tor，但要写 standalone harness 调用 transports/front 等 Go API。
```

## 14. 这里的 Tor 进程是什么

Tor 进程指运行中的 `tor` 程序本身，也就是 Tor daemon / Tor client / Tor bridge 进程，不是浏览器，也不是 WFDefProxy。

正常 Tor Browser 场景里有几个组件：

```text
Tor Browser
  -> tor 进程
  -> obfs4proxy / WFDefProxy 进程
  -> bridge
  -> Tor network
```

其中：

```text
tor 进程 = Tor 协议实现
obfs4proxy/WFDefProxy = Tor 调用的 pluggable transport 辅助进程
```

`tor` 进程负责：

- 建立 Tor circuit
- 和 bridge/relay 说 Tor OR 协议
- 处理 SOCKS 代理入口，例如本地 `127.0.0.1:9050`
- 读取 `torrc`
- 启动和管理 pluggable transport，例如 `obfs4proxy`
- 给 `obfs4proxy` 提供 managed transport 环境变量
- 在 bridge 侧提供 ORPort / ExtORPort

WFDefProxy 本身不做这些 Tor 协议事情。它只是被 `tor` 进程启动后，夹在 Tor client 和 Tor bridge 之间，负责改外层传输形态。

client 侧 `torrc` 示例：

```text
UseBridges 1
Bridge front 1.2.3.4:34000 cert=... w-min=1.0 w-max=13.0 n-server=3000 n-client=3000
ClientTransportPlugin front exec /path/to/obfs4proxy
```

server / bridge 侧 `torrc` 示例：

```text
BridgeRelay 1
ORPort auto
ExtORPort auto
ServerTransportListenAddr front 0.0.0.0:34000
ServerTransportPlugin front exec /path/to/obfs4proxy
```

所以“没有 Tor 进程”就是指不运行 `tor` 程序，只想直接运行 WFDefProxy transport。这时现有 `obfs4proxy` 二进制一般不能直接用，因为它期待由 `tor` 进程启动和配置。需要写 standalone harness 直接调用 `transports/front` 等 Go API。

## 15. 一般如何与 WFDefProxy 对比

不应该笼统写“某算法 vs WFDefProxy”，因为 WFDefProxy 是平台，不是单个防御算法。

更准确的写法：

```text
FEC-as-FRONT
vs
WFDefProxy-FRONT-only
```

或者：

```text
FEC-as-FRONT
vs
WFDefProxy-null / WFDefProxy-FRONT / WFDefProxy-Tamaraw / WFDefProxy-RegulaTor
```

对比层次通常分三类。

### 15.1 算法层对比

比较 WF 防御算法本身：

```text
FRONT vs Tamaraw vs RegulaTor vs WTF-PAD vs Random-WT
```

这种对比很多时候不跑真实 Tor 网络，而是用已有 trace 数据集：

```text
原始网站访问 trace
  -> 离线 simulator 或在线 replayer
  -> defended trace
  -> WF attack classifier
  -> 比较 attack accuracy / overhead
```

常见指标：

- WF attack accuracy 是否下降
- precision / recall / F1
- bandwidth overhead
- latency / page load time / FCT
- 防御参数敏感性
- 是否需要延迟真实包
- 是否适合在线部署

### 15.2 系统实现层对比

比较某个防御在真实传输栈里能不能跑、开销如何。WFDefProxy 属于这一层。

典型结构：

```text
Tor client
  -> WFDefProxy transport
  -> bridge
  -> Tor network 或 private Tor testbed
```

但不一定要公网 Tor。可以是本地 Tor client + 本地/私有 bridge。

比较指标：

- 实际带宽开销
- 实际延迟 / 页面加载时间
- 连接稳定性
- CPU / 内存
- 实现复杂度
- 是否兼容 Tor pluggable transport
- defended trace 是否真的符合算法预期

### 15.3 无 Tor harness 对比

如果只是想比较 WFDefProxy transport 对 trace 的影响，也可以完全不跑 Tor：

```text
trace replayer
  -> WFDefProxy client transport
  -> TCP
  -> WFDefProxy server transport
  -> receiver
```

这种方式适合比较：

- FRONT/Tamaraw/RegulaTor 产生的 defended trace
- padding 数量
- timing shape
- transport 开销
- FCT / 吞吐
- 和其他系统如 FeRN/FEC-as-FRONT 的 A-B 链路效果

但它不是完整 Tor 场景，结论应表述为“在真实 TCP 链路或 trace replay 下的 transport-level 结果”，不要直接说等价于公网 Tor 上的完整效果。

## 16. 对 `/data/fuyuhan/fec-tunnel/idea.md` 更适合在哪一层对比

FEC-as-FRONT 的核心主张是：

```text
FRONT 需要 dummy/chaff 做混淆；
FEC 需要 repair/parity 做恢复；
能不能让 FEC parity 承担 FRONT padding 的形状？
```

因此第一阶段最好不要一开始放到真实 Tor 网络下对比。更合适的是分两层做主实验：

### 16.1 主层面：客户端出口隧道 / transport 层

公平对比对象应该是“攻击者观察客户端出口隧道外层包序列”的场景：

```text
Client workload / trace replayer
  -> tunnel transport
  -> lossy network emulator
  -> receiver
```

建议主实验 baselines：

```text
raw
  无防御、无 FEC

FRONT-only
  real data + dummy padding

FEC-only
  real data + FEC parity，但不按 FRONT shape

FRONT + FEC naive stack
  FRONT dummy 和 FEC parity 各发各的

FEC-as-FRONT
  尽量用 FEC parity 填 FRONT slots

FEC-as-FRONT + residual dummy
  parity 不够覆盖时，再补少量 dummy
```

### 16.2 安全评估层面：trace / attacker-view 层

把每种方案输出成攻击者看到的 defended trace：

```text
time, direction, size, kind
```

然后跑 WF attack：

```text
raw trace
  -> defense simulator / live tunnel trace
  -> defended trace
  -> CUMUL / k-FP / DF
  -> attack accuracy / precision / recall
```

比较：

- WF attack accuracy 是否下降
- FRONT slot coverage
- functional padding ratio，也就是多少 padding 由 parity 承担
- residual dummy ratio
- bandwidth overhead
- defended trace 是否接近 FRONT-only

### 16.3 系统性能层面：FeRN live tunnel

在 FeRN 里做真实传输实验，比较：

- FCT p50/p95/p99
- recovered packets
- decode failures
- tx bytes/app byte
- clean / 1% loss / 3% loss 下是否仍然有 FEC 收益
- shaping parity 是否破坏原有 FEC 行为

这层主要回答：FEC-as-FRONT 不只是 trace 上好看，真实 FEC tunnel 里也能跑。

### 16.4 不建议第一阶段用真实 Tor 网络

原因：

```text
Tor network
  -> 路径变化大
  -> 延迟和拥塞不可控
  -> Tor 自身 cell/circuit 行为会干扰归因
  -> WFDefProxy 是 TCP stream PT
  -> FeRN/FEC 更像 UDP/TUN packet tunnel
```

直接放进 Tor 网络，会很难说清楚结果来自 FEC-as-FRONT，还是来自 Tor 路径波动、TCP 重传、bridge 性能或网页动态内容。

poster 阶段主张可以写成：

```text
在客户端出口隧道场景下，
FEC-as-FRONT 用 FEC repair/parity 替代部分 FRONT dummy，
在相近 WF 防御效果下减少无功能 padding，
并在 lossy link 下保留 FEC 恢复收益。
```

后续如果要做完整论文，再加一层真实浏览器 / Tor / private Tor testbed end-to-end validation。但那应该是补充验证，不是第一阶段核心对比。

## 17. FEC-as-FRONT 与 WFDefProxy 的多方向对比

如果需要从性能、逻辑、优劣等方向比较，建议分四层。

### 17.1 逻辑 / 机制对比

| 维度 | WFDefProxy-FRONT | FEC-as-FRONT |
|---|---|---|
| 核心思想 | 用 dummy/chaff 改变 trace | 用 FEC parity 承担 padding 功能 |
| padding 是否有功能 | 没有，只混淆 | 有，parity 可用于恢复 |
| 传输模型 | TCP stream / Tor PT | 更适合 UDP/TUN packet tunnel |
| 是否依赖 Tor | 原二进制依赖 Tor 管理；harness 可不依赖 | 第一阶段不建议依赖 Tor |
| 防御触发 | 根据流量状态机 start/stop | 根据 FRONT slot + parity ready time |
| 关键风险 | 带宽开销大，dummy 无功能 | parity 因果覆盖率不足，shaping 可能损害 FEC |

### 17.2 WF 防御效果对比

输入同一批公开 WF trace，输出 defended trace，然后跑同一套 WF attack。

对比对象：

```text
raw
WFDefProxy-null
WFDefProxy-FRONT-only
FEC-only
FRONT + FEC naive stack
FEC-as-FRONT
FEC-as-FRONT + residual dummy
```

指标：

```text
WF attack accuracy / precision / recall
bandwidth overhead
packet count overhead
trace shape distance
FRONT slot coverage
functional padding ratio
residual dummy ratio
```

最关键的指标：

```text
functional padding ratio =
  FEC parity 覆盖的 FRONT padding / 总 padding 需求
```

这能直接体现 FEC-as-FRONT 相对 WFDefProxy-FRONT 的优势。

### 17.3 系统性能对比

在 live tunnel 或 network emulator 下跑：

```text
Client workload / trace replayer
  -> defense/tunnel
  -> loss/RTT/bandwidth emulator
  -> receiver
```

网络条件建议：

```text
clean
1% loss
3% loss
5% loss
不同 RTT
不同链路利用率，例如 0%、85%、90%
```

指标：

```text
FCT p50/p95/p99
goodput / throughput
tx bytes/app byte
CPU / memory
recovered packets
decode failures
retransmission / queueing delay
```

FEC-as-FRONT 的优势主要应出现在 lossy link：

```text
clean:
  FEC-as-FRONT 可能未必优于 FRONT-only，因为 FEC 没有恢复收益

1%-3% loss:
  FEC-as-FRONT 应该尝试证明：
  在相近 WF 防御效果下，比 FRONT-only 有更好的 FCT 或恢复能力；
  比 FRONT + FEC naive stack 更低 overhead。
```

### 17.4 部署 / 工程优劣对比

| 维度 | WFDefProxy | FEC-as-FRONT |
|---|---|---|
| Tor 兼容性 | 强，继承 pluggable transport | 弱，除非后续做 Tor/bridge 集成 |
| 实现成熟度 | 已有 FRONT/Tamaraw/RegulaTor | 需要实现 scheduler 和实验验证 |
| 网络适用场景 | 主要针对 WF 防御 | 适合有丢包、需要 FEC 的隧道场景 |
| 开销解释性 | dummy overhead 明确 | parity 既是 overhead 又有恢复价值 |
| 实验可归因性 | TCP/Tor 下会受 stream 行为影响 | UDP/TUN 下更容易归因 |
| 风险 | dummy 流量浪费 | parity 不一定能及时覆盖 FRONT slots |

推荐实验叙事：

```text
问题：
WFDefProxy-FRONT 用 dummy padding 防御 WF，但 dummy 没有传输功能。

想法：
在 lossy tunnel 中，FEC 本来就需要发送 parity。
如果把 parity 调度成 FRONT-like shape，就能让一部分 padding 变成 functional padding。

要证明：
1. 安全上，FEC-as-FRONT 的 defended trace 接近 FRONT-only，能降低 WF attack accuracy。
2. 开销上，FEC-as-FRONT 比 FRONT + FEC naive stack 少发包。
3. 性能上，在 lossy link 下，FEC-as-FRONT 保留 FEC recovery/FCT 收益。
4. 局限上，如果 block FEC parity 因果覆盖率低，则需要 sliding/streaming FEC。
```

## 18. 当前目标下 WFDefProxy 是否需要搭 Tor

如果目标是比较：

```text
安全性
padding 数量 / 带宽开销
时延 / FCT / 性能
```

并且 FEC-as-FRONT 本身就是没有 Tor 的 tunnel / FeRN 方案，那么 WFDefProxy 也最好不要搭 Tor。用 standalone harness 调 `transports/front` 就够，而且更公平。

原因：如果一边是无 Tor 的 FEC tunnel，另一边是 Tor + WFDefProxy，结果会混入 Tor circuit、bridge、relay、TCP 行为、网页加载波动，归因会很差。

推荐主对比结构：

```text
同一批输入 trace / workload
  -> WFDefProxy-FRONT harness
  -> defended trace + FCT + overhead

同一批输入 trace / workload
  -> FEC-as-FRONT tunnel
  -> defended trace + FCT + overhead
```

WFDefProxy 侧结构：

```text
trace replayer
  -> WFDefProxy client transport, front
  -> TCP
  -> WFDefProxy server transport, front
  -> receiver / discard / file sink
```

直接调用 Go transport API，而不是运行 `obfs4proxy` 二进制，也不让 Tor 管理它。harness 里要用 `io.Copy(ptConn, traceReplayReader)` 或显式触发 `ReadFrom`，因为 FRONT 的 padding/state machine 主要在 `ReadFrom` 里。

主 baseline：

```text
raw
WFDefProxy-null
WFDefProxy-FRONT-only
FEC-only
FRONT + FEC naive stack
FEC-as-FRONT
FEC-as-FRONT + residual dummy
```

核心指标：

```text
安全性:
  WF attack accuracy / precision / recall / F1

padding / 开销:
  total bytes
  tx bytes / app byte
  dummy bytes
  parity bytes
  residual dummy bytes
  functional padding ratio
  FRONT slot coverage

性能:
  FCT p50 / p95 / p99
  throughput / goodput
  CPU / memory
  recovered packets
  decode failures
```

最能体现 FEC-as-FRONT 优势的指标：

```text
functional padding ratio =
  FEC parity 覆盖的 FRONT padding slot / FRONT 需要的 padding slot

residual dummy ratio =
  parity 覆盖不了、仍需 dummy 的比例
```

什么时候需要搭 Tor：只有当要回答“这个方案能否作为 Tor pluggable transport 真实部署”时，才做补充实验：

```text
Tor client
  -> WFDefProxy-FRONT
  -> private bridge
  -> Tor 或 private Tor testbed
```

主实验可以表述为：

```text
We compare FEC-as-FRONT against WFDefProxy-FRONT in a controlled no-Tor transport-level harness.
```

局限说明：

```text
该实验评估的是客户端出口隧道 / transport-level attacker view，
不是完整公网 Tor end-to-end 部署效果。
```

结论：

```text
主对比用 harness，不搭 Tor；
Tor 只作为后续部署性补充验证。
```
