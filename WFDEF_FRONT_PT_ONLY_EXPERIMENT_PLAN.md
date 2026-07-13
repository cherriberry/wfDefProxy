# WFDefProxy FRONT 无公网 Tor 对比实验方案

## 目标

本方案用于在不连接公网 Tor 的情况下，把 WFDefProxy + FRONT 作为传统 dummy-padding baseline，测量 FRONT 防御算法的安全性和开销，并用于和 FeRN/FEC-as-FRONT 对比。

核心目标：

```text
raw/null trace
WFDefProxy FRONT-only defended trace
带宽开销
延迟/完成时间开销
dummy/cover traffic 开销
WF attack accuracy/F1
```

本实验不启动 Tor，不运行公网 bridge，不连接公网 Tor relay。实验直接调用 WFDefProxy 的 transport factory，通过本地或两机 TCP 链路重放网站指纹 trace。

## 实验架构

```text
公开 WF trace
  -> wfdef-bench send
  -> WFDefProxy FRONT client transport
  -> TCP A-B link
  -> WFDefProxy FRONT server transport
  -> wfdef-bench recv
  -> wire_events.csv / app_events.csv / summary.json
```

这个架构使用 `transports/front`，不经过 Tor 的 managed pluggable transport 环境，也不依赖 `obfs4proxy/obfs4proxy` 二进制。

## 对比组

第一阶段最小公平组：

```text
null
  无防御 baseline，用来确认 replay 和采集流程。

front
  WFDefProxy FRONT-only，传统 dummy/chaff padding baseline。
```

后续和 FEC-as-FRONT 汇总时，建议统一放入以下对比组：

```text
raw/null
WFDefProxy FRONT-only
FeRN FEC-only
FRONT + FEC naive stack
FeRN FEC-as-FRONT
FeRN FEC-as-FRONT + residual dummy
```

注意：这里比较的是 `WFDefProxy FRONT-only` 和 `FeRN FEC-as-FRONT`，不是比较 WFDefProxy 平台和 FeRN 平台本身。

## FRONT 参数

第一轮建议使用接近 README/默认实验的 FRONT 参数：

```text
w-min=1
w-max=13
n-client=3000
n-server=3000
```

如果要和 `/data/fuyuhan/fec-tunnel` 中已有 FRONT 论文参数对齐，应同时跑对应 FT-1/FT-2 参数，或在报告中明确说明参数差异。

## 运行方式

### FRONT 接收端

在 B 端启动：

```bash
./wfdef-bench recv \
  --transport front \
  --listen 127.0.0.1:34000 \
  --out run-harness/results/front_recv_exp \
  --state-dir run-harness/state/front/server-exp \
  --w-min 1 \
  --w-max 13 \
  --n-client 3000 \
  --n-server 3000
```

该命令会生成客户端连接所需的参数文件：

```text
run-harness/results/front_recv_exp/client_args.json
```

### FRONT 发送端

在 A 端启动：

```bash
./wfdef-bench send \
  --transport front \
  --addr 127.0.0.1:34000 \
  --trace <TRACE.jsonl-or-csv> \
  --client-args run-harness/results/front_recv_exp/client_args.json \
  --out run-harness/results/front_send_exp \
  --state-dir run-harness/state/front/client-exp
```

两机实验时，把 `127.0.0.1:34000` 替换为 B 端 IP 和监听端口，并确保防火墙允许该端口。

### null baseline

同一批 trace 需要再跑一遍 `null`：

```bash
./wfdef-bench recv \
  --transport null \
  --listen 127.0.0.1:34001 \
  --out run-harness/results/null_recv_exp \
  --state-dir run-harness/state/null/server-exp
```

```bash
./wfdef-bench send \
  --transport null \
  --addr 127.0.0.1:34001 \
  --trace <TRACE.jsonl-or-csv> \
  --client-args run-harness/results/null_recv_exp/client_args.json \
  --out run-harness/results/null_send_exp \
  --state-dir run-harness/state/null/client-exp
```

## 输出文件

每组实验会生成：

```text
summary.json
  总字节数、耗时、吞吐、wire/app byte ratio 等汇总指标。

wire_events.csv
  WFDefProxy 链路上的可观察 TCP read/write 事件。

app_events.csv
  原始 trace replay 到 transport 的应用层事件。

wfdef.log
  FRONT 状态机、dummy 包、signal 包和调试日志。
```

## 开销指标

建议从 `summary.json`、`wire_events.csv` 和 `app_events.csv` 计算：

```text
wire_per_app_byte  = wire_bytes / app_bytes
bandwidth_overhead = front_wire_bytes / null_wire_bytes
dummy_overhead     = (front_wire_bytes - null_wire_bytes) / app_bytes
latency_overhead   = front_duration_ms / null_duration_ms
packet_count_ratio = front_wire_events / null_wire_events
goodput            = app_bytes / duration
wire_throughput    = wire_bytes / duration
```

如果按方向统计，还应拆分：

```text
wire_bytes_c2s
wire_bytes_s2c
wire_packets_c2s
wire_packets_s2c
```

这样可以和 FEC-as-FRONT 的 sender-side/on-path trace 口径对齐。

## 安全性评估

把 `wire_events.csv` 转换为 WF attack 输入格式：

```text
trace_id, site_id, time_ms, direction, size
```

然后使用同一套 attack pipeline 分别评估：

```text
null/raw traces
WFDefProxy FRONT-only traces
FEC-as-FRONT traces
```

建议报告：

```text
closed-world accuracy
macro F1
top-k accuracy
confusion matrix
accuracy drop vs raw/null
```

攻击评估必须固定：

```text
同一批 trace
同一 train/test split
同一随机种子
同一 attack model
同一方向编码
同一时间单位
同一观察点：sender-side/on-path outer traffic
```

## 与 FEC-as-FRONT 对齐

FEC-as-FRONT 的核心主张是用 FeRN 的 repair/parity 包覆盖 FRONT 原本的 dummy slot。因此和 WFDefProxy FRONT-only 对比时，应统一以下指标：

```text
WF attack accuracy / macro F1
bandwidth overhead
extra overhead vs FRONT-only
FRONT slot coverage
functional padding ratio
residual dummy ratio
FCT p50 / p95 / p99
recovered packets
decode failures
tx bytes / app byte
```

其中 WFDefProxy FRONT-only 没有 FEC，因此：

```text
functional padding ratio = 0
recovered packets        = 0
decode failures          = N/A
```

它的作用是提供传统 dummy-padding 的安全性和开销 baseline。

## 实验阶段

### 阶段 1：smoke

使用 5 到 10 条 trace 跑 `null` 和 `front`。

验收标准：

```text
connection_success = true
app_bytes > 0
wire_bytes > app_bytes
front 的 wfdef.log 中出现 dummy / signal / FRONT 状态变化
```

### 阶段 2：小规模矩阵

每类网站抽取固定数量 trace，跑完整 `null` 和 `front`，并导出 attack 输入。

验收标准：

```text
每个 site/class 都有样本
null 和 front 的 trace_id/label 能对应
front 输出能被 attack loader 消费
```

### 阶段 3：全量或正式批次

使用完整公开 WF trace，FRONT 至少重复 3 到 5 次，因为 FRONT 的 dummy schedule 有随机性。

建议输出：

```text
per-run summary
per-trace summary
aggregate metrics
attack-ready dataset
manifest
```

### 阶段 4：和 FEC-as-FRONT 汇总

生成统一结果表：

```text
method, params, attack_acc, macro_f1, bandwidth_overhead,
latency_overhead, wire_per_app_byte, fct_p95,
functional_padding_ratio, residual_dummy_ratio
```

建议图表：

```text
attack accuracy vs bandwidth overhead
FCT p95 vs loss rate
functional padding ratio vs FRONT slot coverage
extra overhead vs FRONT-only
```

## 限制

当前 `wfdef-bench send --help` 显示第一版主要支持 `c2s` 单向 replay：

```text
-replay-direction string
  trace direction to replay; first version supports c2s
```

因此本方案第一阶段适合做 FRONT-only 的单向安全/开销 baseline。严格的网站指纹实验最好后续扩展到双向 trace replay，或者使用私有 Tor 测试网验证端到端集成。

但对于当前目标，即在不使用公网 Tor 的情况下得到 WFDefProxy FRONT-only 对比基线，本方案已经足够启动第一轮实验。
