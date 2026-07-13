# WFDefProxy FRONT 论文式真实测量信道架构

## 结论

当前“发送端、FRONT bridge、本机 Tor bridge 都在同一台机器”的方案只能用于功能验证，不能复现论文里的真实实现评估。

论文式实验需要把信道改成：

```text
当前机器 A：client collector / crawler / Tor client / FRONT client PT
远程机器 B：private Tor bridge / cooperating proxy / FRONT server PT
B 后续连接：真实公网 Tor 网络
```

也就是说，当前机器不再同时充当接收端。当前机器只作为 **发送端和数据采集客户端**；接收端必须是一台远程私有 bridge 服务器。

## 论文里的真实实验信道

论文的实验部署可以概括为：

```text
client collection server
  -> Tor Browser / Tor client
  -> WFDefProxy client pluggable transport
  -> Internet path between client and private bridge
  -> WFDefProxy server pluggable transport
  -> private Tor bridge / cooperating proxy
  -> public Tor network
  -> target website
```

论文方法中的关键点：

```text
使用远程服务器部署 WFDefProxy，作为私有 Tor bridge / cooperating proxy
客户端在另一台服务器上运行
多个 client 容器并行采集
每次访问启动新的 Tor Browser 副本，避免缓存影响
页面加载完成后额外等待一段时间再关闭
每次页面加载设置最大超时时间
bridge 保持私有，不接受普通用户流量
dummy packets 只在 client 和私有 bridge 之间流动，不进入公网 Tor 网络
```

这和我们之前的单机 smoke test 的本质区别是：

```text
论文测量的是 client 到远程 private bridge 之间的真实网络路径；
单机 smoke test 测量的是 127.0.0.1 loopback，本身没有真实网络拥塞、跨机 RTT、队列、丢包和 TCP 行为。
```

## 目标架构

### 机器 A：发送端 / 客户端采集机

当前机器 `/home/fuyuhan/WFDefProxy` 应作为机器 A：

```text
crawler 或 Tor Browser
Tor client
WFDefProxy FRONT client PT
trace manifest writer
可选：客户端侧 tcpdump
```

客户端 SOCKS 端口：

```text
127.0.0.1:19050
```

客户端连接的 bridge line 应指向远程机器 B：

```text
Bridge front <BRIDGE_PUBLIC_IP>:34000 <BRIDGE_FINGERPRINT> cert=<CERT> w-min=1.0 w-max=13.0 n-server=3000 n-client=3000
```

### 机器 B：接收端 / 私有 Tor bridge

机器 B 是真正的接收端：

```text
public IP
Tor bridge
WFDefProxy FRONT server PT
ServerTransportListenAddr front 0.0.0.0:34000
ORPort auto
ExtORPort auto
BridgeRelay 1
PublishServerDescriptor 0
```

它的职责是：

```text
接收机器 A 的 FRONT defended traffic
由 WFDefProxy server PT 解封装和解密
交给本机 Tor bridge
由 Tor bridge 继续接入真实公网 Tor 网络
记录 server-side WFDefProxy 日志
可选：在 34000 端口抓包
```

机器 B 必须是私有 bridge：

```text
PublishServerDescriptor 0
只把 bridge line 发给机器 A
不要公开到 BridgeDB
防火墙只允许机器 A 访问 34000 更好
```

## 信道图

```text
机器 A：当前发送端
------------------------------------------------------------
crawler / Tor Browser
  -> 127.0.0.1:19050
  -> Tor client
  -> WFDefProxy FRONT client PT
  -> TCP connection to <BRIDGE_PUBLIC_IP>:34000

                  Internet path to be measured
================== A <-> B client-bridge link ==================

机器 B：远程接收端 / private bridge
------------------------------------------------------------
<BRIDGE_PUBLIC_IP>:34000
  -> WFDefProxy FRONT server PT
  -> Tor bridge ORPort / ExtORPort
  -> public Tor relays
  -> Tor exit
  -> target website
```

## 主要测量点

### 1. A-B 外层 PT 链路

这是最重要的测量点，也是更接近 WF 攻击者观察点的 trace：

```text
机器 A <-> 机器 B
TCP port 34000
direction
timestamp
packet size
TCP payload size
```

机器 A 抓包示例：

```bash
tcpdump -i <client_iface> -w results/<run_id>/<trace_id>_client_to_bridge.pcap host <BRIDGE_PUBLIC_IP> and port 34000
```

机器 B 抓包示例：

```bash
tcpdump -i <bridge_iface> -w results/<run_id>/<trace_id>_bridge_port34000.pcap port 34000
```

正式结果必须优先使用这个观察点构造 attack trace：

```text
trace_id, site_id, time_ms, direction, size
```

### 2. WFDefProxy FRONT 日志

客户端日志：

```text
机器 A: run-realworld/log-front-client/pt_state/obfs4proxy.log
```

服务端日志：

```text
机器 B: run-realworld/log-front-server/pt_state/obfs4proxy.log
```

这些日志用于解释 FRONT 内部行为：

```text
[TRACE_LOG] timestamp payload_bytes padding_bytes
StateStop / StateReady / StateStart
SigStart / SigStop
Dummy
Sampled w / n
```

可计算：

```text
payload bytes
padding bytes
dummy count
padding ratio
FRONT budget refresh
状态机启动/停止次数
```

### 3. 客户端 manifest

机器 B 不知道访问的是哪个网站；网站标签必须由机器 A 记录：

```text
trace_id
site_id
url
experiment_group
start_time_utc
end_time_utc
load_success
timeout
browser_profile_id
bridge_ip
front_params
```

## 当前单机方案的定位

原来的本机方案：

```text
curl / crawler
  -> Tor client SOCKS 127.0.0.1:19050
  -> WFDefProxy FRONT client PT
  -> 127.0.0.1:34000
  -> WFDefProxy FRONT server PT
  -> 本机 Tor bridge
  -> public Tor network
```

只保留为：

```text
Phase 0: 功能预检 / smoke test
```

它可以验证：

```text
WFDefProxy 二进制能启动
FRONT client/server PT 握手成功
Tor client 能通过 bridge bootstrap 到 100%
SOCKS 请求能通过公网 Tor exit 出去
```

它不能用于论文式真实评估：

```text
不能测真实 client-bridge 网络路径
不能观察跨机 RTT 和拥塞
不能评估不同带宽条件对 FRONT overhead 的影响
不能作为正式 WF attack dataset 的主要来源
```

## 实验组

最小论文式复现实验组：

```text
front
  WFDefProxy FRONT private bridge

null
  WFDefProxy null private bridge，作为 PT/bridge baseline

direct-tor
  普通 Tor Browser，不走 WFDefProxy bridge，用于参考普通 Tor 性能
```

FRONT 参数第一轮：

```text
w-min=1
w-max=13
n-client=3000
n-server=3000
```

后续参数矩阵：

```text
Wmax = 6, 10, 14, 18, 22, 26, 30
N = 2000, 10000, 20000
受限带宽场景：1 Mbps
```

## 数据指标

每条 trace：

```text
site_id
trace_id
success
load_time_ms
wire_bytes_c2s
wire_bytes_s2c
wire_packets_c2s
wire_packets_s2c
front_payload_bytes
front_padding_bytes
front_dummy_events
front_signal_events
```

聚合指标：

```text
data_overhead = dummy_data / real_data
time_overhead = extra_loading_time / undefended_loading_time
bandwidth_overhead = front_wire_bytes / null_wire_bytes
attack_accuracy
macro_f1
top_k_accuracy
```

论文里尤其强调：实现实验必须能看到 simulation 看不到的因素，例如：

```text
packet dependency
congestion
limited bandwidth
real Tor path variability
```

因此正式信道必须跨机器。

## 实施前置条件

需要准备远程机器 B：

```text
公网 IP
Linux
可运行 Tor
可运行 /home/fuyuhan/WFDefProxy/wfdef/obfs4proxy/obfs4proxy 或同版本二进制
开放 TCP 34000 给机器 A
能访问公网 Tor 网络
```

需要从机器 B 回传给机器 A：

```text
bridge public IP
bridge fingerprint
front cert
front params
```

这些信息用于生成机器 A 的 client torrc。
