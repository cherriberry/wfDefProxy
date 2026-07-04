# WFDefProxy 本机运行说明

这份说明按本机路径 `/data/fuyuhan/WFDefProxy/wfdef` 编写。所有构建缓存、Tor 状态和配置都放在该目录下。

## 1. 构建

服务器已有 Go：`/usr/local/go/bin/go`。不要依赖 `PATH` 里的 `go`，直接运行：

```bash
cd /data/fuyuhan/WFDefProxy/wfdef
mkdir -p .go-cache/gopath .go-cache/build .go-cache/pkg/mod
GOPATH=/data/fuyuhan/WFDefProxy/wfdef/.go-cache/gopath \
GOCACHE=/data/fuyuhan/WFDefProxy/wfdef/.go-cache/build \
GOMODCACHE=/data/fuyuhan/WFDefProxy/wfdef/.go-cache/pkg/mod \
GOTOOLCHAIN=local \
GOPROXY=https://goproxy.cn,direct \
/usr/local/go/bin/go build -o obfs4proxy/obfs4proxy ./obfs4proxy
```

构建成功后应存在：

```bash
/data/fuyuhan/WFDefProxy/wfdef/obfs4proxy/obfs4proxy
```

## 2. 启动 FRONT 服务端

先启动 bridge 端 Tor：

```bash
cd /data/fuyuhan/WFDefProxy/wfdef
tor -f run-local/torrc-front-server
```

第一次启动后，插件会在下面生成桥接参数：

```bash
run-local/log-front-server/pt_state/defconn_bridgeline.txt
```

注意：README 里写的是 `front_bridgeline.txt`，但当前代码对 FRONT/Tamaraw/RegulaTor/WFGAN 这类基于 `defconn` 的 transport 实际生成 `defconn_bridgeline.txt`。

服务端启动成功时，Tor 日志里应看到类似：

```text
Registered server transport 'front' at '127.0.0.1:34000'
```

## 3. 生成并启动 FRONT 客户端

打开另一个终端，把 `defconn_bridgeline.txt` 最后一行里的 `cert=... w-min=...` 等参数复制到 `run-local/torrc-front-client.template` 的 `Bridge front 127.0.0.1:34000 ...` 后面，生成：

```bash
run-local/torrc-front-client
```

本仓库已根据当前服务端状态生成了一份可直接使用的示例：

```bash
run-local/torrc-front-client
```

如果服务端状态目录被删除或重新生成了 cert，需要重新生成客户端配置。当前可用格式如下：

```text
Bridge front 127.0.0.1:34000 <FINGERPRINT> cert=... w-min=... w-max=... n-server=... n-client=...
```

然后启动客户端 Tor：

```bash
cd /data/fuyuhan/WFDefProxy/wfdef
tor -f run-local/torrc-front-client
```

客户端 SOCKS 代理监听：

```text
127.0.0.1:19050
```

可以用支持 SOCKS5 的程序走这个端口，例如：

```bash
curl --socks5-hostname 127.0.0.1:19050 https://check.torproject.org/api/ip
```

客户端和本地 bridge 的 WFDefProxy/PT 链路成功时，客户端 Tor 日志会出现：

```text
Bootstrapped 1% (conn_pt): Connecting to pluggable transport
Bootstrapped 2% (conn_done_pt): Connected to pluggable transport
Bootstrapped 10% (conn_done): Connected to a relay
Bootstrapped 15% (handshake_done): Handshake with a relay done
```

当前服务器实测可以到这一步，说明 `obfs4proxy` 二进制、FRONT transport、服务端监听、客户端 PT 握手都能跑起来。

## 4. 当前服务器的公网 Tor 限制

这台服务器当前对公网 Tor bootstrap 不稳定。实测直连 HTTPS 到 `check.torproject.org` 超时，服务端 Tor 连接公网 relay 时出现 `CONNECTRESET`，服务端 bootstrap 停在 30%。因此客户端通过本地未发布 bridge 获取 consensus 时会反复看到：

```text
Received http status code 404 ("Not found") from server 127.0.0.1:34000 while fetching consensus directory.
```

这不是 WFDefProxy 构建失败，也不是 FRONT PT 握手失败。要完整访问公网 Tor，需要给服务端 Tor 配置一个可用出口代理，或把 bridge 放到可正常访问 Tor 网络的环境里。Tor 支持的代理配置项包括：

```text
Socks5Proxy 127.0.0.1:<proxy-port>
HTTPSProxy 127.0.0.1:<proxy-port>
```

把可用代理配置加到 `run-local/torrc-front-server`，再重启服务端和客户端即可继续 bootstrap。

## 5. 停止

前台运行时按 `Ctrl-C` 停止两个 `tor` 进程即可。若需要检查残留：

```bash
pgrep -af 'tor -f /data/fuyuhan/WFDefProxy/wfdef/run-local'
pgrep -af '/data/fuyuhan/WFDefProxy/wfdef/obfs4proxy/obfs4proxy'
```

## 6. 其他 transport 的配置参数

把 `front` 换成对应 transport，并替换参数即可：

```text
tamaraw:   rho-client=12 rho-server=4 nseg=200
regulator: r=277 d=0.94 t=3.55 n=3550 u=3.95 c=1.77
randomwt:  n-client-real=4 n-server-real=45 n-client-fake=8 n-server-fake=90 p-fake=0.4
wfgan:     tol=0.4 p=0.5
```

`randomwt` 会生成 `randomwt_bridgeline.txt`。FRONT/Tamaraw/RegulaTor/WFGAN 当前生成 `defconn_bridgeline.txt`。

`wfgan` 还会在运行时连接本仓库里的 Python gRPC 生成服务，地址在代码中是 `localhost:9999`，服务端脚本是 `transports/wfgan/grpc/py/server.py`。只验证 Tor pluggable transport 主流程时，优先使用 FRONT/Tamaraw/RegulaTor/Random-WT。
