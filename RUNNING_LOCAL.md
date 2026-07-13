# WFDefProxy FRONT 本机运行说明

这份说明对应当前路径：

```text
/home/fuyuhan/WFDefProxy/wfdef
```

当前已验证目标：

```text
WFDefProxy FRONT server transport 可以由 Tor 调起
WFDefProxy FRONT client transport 可以连接本地 bridge
Tor client bootstrap 可以到 100%
通过 127.0.0.1:19050 SOCKS 访问 Tor check 返回 IsTor:true
```

## 1. 当前环境

系统 PATH 中没有 `tor`，当前用户也没有免密 `sudo`。本机 smoke test 使用仓库内本地解包的 Tor：

```text
.local/tor/usr/bin/tor
```

运行它需要指定本地 `libevent`：

```bash
env LD_LIBRARY_PATH=/home/fuyuhan/WFDefProxy/wfdef/.local/tor/usr/lib/x86_64-linux-gnu \
  /home/fuyuhan/WFDefProxy/wfdef/.local/tor/usr/bin/tor --version
```

本地 Tor 版本：

```text
Tor 0.4.8.10
```

注意：Tor directory authorities 当前会提示 `0.4.8.10` 已过时。它足够用于 smoke test；正式实验建议换成更新版本。

## 2. WFDefProxy 二进制

当前已有可运行二进制：

```text
obfs4proxy/obfs4proxy
```

验证：

```bash
cd /home/fuyuhan/WFDefProxy/wfdef
./obfs4proxy/obfs4proxy -version
```

期望输出：

```text
obfs4proxy-0.0.12-dev
```

## 3. FRONT 配置文件

当前可用配置：

```text
run-local/torrc-front-server
run-local/torrc-front-client.template
run-local/torrc-front-client
```

服务端监听：

```text
127.0.0.1:34000
```

客户端 SOCKS：

```text
127.0.0.1:19050
```

客户端 ControlPort：

```text
127.0.0.1:19051
```

FRONT 参数：

```text
w-min=1
w-max=13
n-client=3000
n-server=3000
```

## 4. 启动 FRONT 服务端

终端 1：

```bash
cd /home/fuyuhan/WFDefProxy/wfdef
env LD_LIBRARY_PATH=/home/fuyuhan/WFDefProxy/wfdef/.local/tor/usr/lib/x86_64-linux-gnu \
  /home/fuyuhan/WFDefProxy/wfdef/.local/tor/usr/bin/tor -f run-local/torrc-front-server
```

成功时应看到：

```text
Registered server transport 'front' at '127.0.0.1:34000'
Bootstrapped 100% (done): Done
```

服务端会生成：

```text
run-local/log-front-server/pt_state/defconn_bridgeline.txt
run-local/log-front-server/fingerprint
run-local/log-front-server/pt_state/obfs4proxy.log
```

README 中写的是 `front_bridgeline.txt`，但当前 FRONT 基于 `defconn`，实际生成的是：

```text
defconn_bridgeline.txt
```

## 5. 生成客户端配置

如果删除了 `run-local/log-front-server` 或重新生成了 bridge state，需要重新生成：

```text
run-local/torrc-front-client
```

步骤：

1. 从 `run-local/log-front-server/fingerprint` 读取 fingerprint。
2. 从 `run-local/log-front-server/pt_state/defconn_bridgeline.txt` 读取 `cert=... w-min=...` 参数。
3. 写入客户端 bridge 行：

```text
Bridge front 127.0.0.1:34000 <FINGERPRINT> cert=... w-min=1.0 w-max=13.0 n-server=3000 n-client=3000
```

当前已生成的 `run-local/torrc-front-client` 可直接使用。

## 6. 启动 FRONT 客户端

终端 2：

```bash
cd /home/fuyuhan/WFDefProxy/wfdef
env LD_LIBRARY_PATH=/home/fuyuhan/WFDefProxy/wfdef/.local/tor/usr/lib/x86_64-linux-gnu \
  /home/fuyuhan/WFDefProxy/wfdef/.local/tor/usr/bin/tor -f run-local/torrc-front-client
```

成功时应看到：

```text
Bootstrapped 1% (conn_pt): Connecting to pluggable transport
Bootstrapped 2% (conn_done_pt): Connected to pluggable transport
Bootstrapped 10% (conn_done): Connected to a relay
Bootstrapped 15% (handshake_done): Handshake with a relay done
Bootstrapped 100% (done): Done
```

## 7. 端到端验证

客户端启动后运行：

```bash
curl --max-time 30 --socks5-hostname 127.0.0.1:19050 https://check.torproject.org/api/ip
```

本机已验证返回：

```text
{"IsTor":true,"IP":"192.42.116.97"}
```

返回 IP 会随 Tor circuit 改变，不应固定依赖。

## 8. 日志位置

服务端 WFDefProxy 日志：

```text
run-local/log-front-server/pt_state/obfs4proxy.log
```

客户端 WFDefProxy 日志：

```text
run-local/log-front-client/pt_state/obfs4proxy.log
```

FRONT 相关日志包括：

```text
[TRACE_LOG] timestamp payload_bytes padding_bytes
[State] StateStop -> StateStart
[Init] Sampled w: ...
Dummy
SigStart
SigStop
```

## 9. 停止

前台运行时在客户端和服务端终端按 `Ctrl-C`。

服务端第一次 `Ctrl-C` 可能进入 30 秒优雅退出窗口；如果需要立即退出，再按一次 `Ctrl-C`。

检查是否有残留：

```bash
pgrep -af tor
pgrep -af obfs4proxy
```

## 10. 后续实验

可连接公网 Tor 的 FRONT 实验方案见：

```text
/home/fuyuhan/WFDefProxy/WFDEF_FRONT_TOR_EXPERIMENT_PLAN.md
```

无公网 Tor 的 PT-only 对比方案见：

```text
/home/fuyuhan/WFDefProxy/WFDEF_FRONT_PT_ONLY_EXPERIMENT_PLAN.md
```


你现在仍然能运行之前的单机功能验证代码。对应配置还在：

  /home/fuyuhan/WFDefProxy/wfdef/run-local/

  启动方式仍是：

  cd /home/fuyuhan/WFDefProxy/wfdef

  env LD_LIBRARY_PATH=/home/fuyuhan/WFDefProxy/wfdef/.local/tor/usr/lib/x86_64-linux-gnu \
    /home/fuyuhan/WFDefProxy/wfdef/.local/tor/usr/bin/tor -f run-local/torrc-front-server

  另一个终端启动客户端：

  cd /home/fuyuhan/WFDefProxy/wfdef

  env LD_LIBRARY_PATH=/home/fuyuhan/WFDefProxy/wfdef/.local/tor/usr/lib/x86_64-linux-gnu \
    /home/fuyuhan/WFDefProxy/wfdef/.local/tor/usr/bin/tor -f run-local/torrc-front-client

  验证：

  curl --max-time 30 --socks5-hostname 127.0.0.1:19050 https://check.torproject.org/api/ip

  这个是 Phase 0 smoke test，用来确认 WFDefProxy + FRONT + Tor 能跑，不建议作为正式论文数据。

  发送端和接收端也可以是两台虚拟机，而且这是推荐做法。结构是：

  VM A：发送端
    crawler / Tor Browser
    Tor client
    WFDefProxy FRONT client PT

  VM B：接收端
    WFDefProxy FRONT server PT
    private Tor bridge
    接入真实公网 Tor

  VM B 需要有一个 VM A 能访问到的 IP。可以是公网 IP，也可以是同一云内网/VPC IP；只要 VM A 能连到 VM B 的 34000 端口即可。正式实验最好让 VM A 和 VM B 不在同一台宿主机、或者至少经过真实/可控的虚拟网络路径，否则网络
  条件还是太“干净”。

  两机模板我已经放在：

  /home/fuyuhan/WFDefProxy/wfdef/run-realworld/

  核心区别：

  run-local      单机功能验证，client 连 127.0.0.1:34000
  run-realworld  两机实验模板，client 连 <BRIDGE_PUBLIC_IP>:34000