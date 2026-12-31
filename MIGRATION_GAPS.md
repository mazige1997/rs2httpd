# Rust 迁移状态

本文记录 `rust/` 项目相对原 C 项目的迁移状态。**所有 44 个 C 源文件（含 3 个 vendor 库）均已有对应 Rust 实现**，逐文件对照如下；仅剩少量行为细节仍在继续对齐（见文末）。

## 模块对照（全部完成）

| C 源码 | Rust 实现 | 说明 |
|---|---|---|
| rtp2httpd.c | main.rs | CLI 解析、启动、worker 入口 |
| configuration.c | config.rs | 全部 INI 选项、校验、reload + 快照回滚 |
| utils.c | utils.rs | logger/json/host/ifname/接口绑定/worker id |
| platform_compat.h | platform.rs | sendfile/bind-to-device/组播加入/keepalive/PDEATHSIG |
| status.c | status.rs + status_api.rs | 共享内存、日志环形缓冲、SSE、5 个控制 API、IP 封禁 |
| http.c / http_headers.c | http.rs | picohttpparser 等价解析、ETag/CORS/cookie/编码 |
| http_chunked_decoder.c | http_chunked.rs | chunked 解码 |
| buffer_pool.c | buffer_pool.rs | 池段扩缩容、memfd 快照、View 引用 |
| send_queue.c | send_queue.rs | iovec 批量发送、sendfile、EAGAIN/ENOBUFS |
| connection.c | connection.rs | 状态机、背压水位、路由、token/Host 校验 |
| service.c | service.rs | udpxy/rtp/rtsp/http URL、query merge、seek 解析 |
| url_template.c | url_template.rs | 模板占位符/epoch 计算 |
| timezone.c | timezone.rs + timeutil.rs | TZ 环境解析、gmtime 等价 |
| m3u.c | m3u.rs | 解析/生成/catchup/外部 M3U 重试 |
| epg.c | epg.rs | XMLTV 拉取/解析/合并/gzip 缓存/ETag |
| rtp.c | rtp_payload.rs | RTP 解析、ZX 头跳过、FEC 类型判定 |
| rtp_reorder.c | rtp_reorder.rs | 重排窗口/强制刷新/FEC 触发 |
| rs_fec.c | rs_fec.rs | GF256 RS 编解码矩阵求逆 |
| rtp_fec.c | rtp_fec.rs | FEC 组生命周期/恢复 |
| multicast.c | multicast.rs | 共享订阅/批量缓冲/IGMP 重加入/超时 |
| rtsp.c | rtsp.rs | 握手状态机、Basic/Digest、redirect、seek、TEARDOWN |
| stun.c | stun.rs | STUN NAT 探测 |
| fcc.c / fcc_telecom.c / fcc_huawei.c | fcc.rs + fcc_impl.rs | Telecom/Huawei 协议、unicast→multicast 切换 |
| http_proxy.c + http_proxy_rewrite.c | http_proxy.rs | 反向代理、重定向、M3U/HLS 改写、背压 |
| http_fetch.c | http_fetch.rs | curl/wget/uclient-fetch、fd 或内存交付、重试 |
| resolver.c | service.rs / http_proxy.rs / stun.rs | C 的线程池异步 DNS 用 tokio 异步 lookup_host 等价 |
| upstream_connect.c | http_proxy.rs connect_upstream | 逐地址尝试、连接前绑接口（与 C 一致） |
| stream.c | stream.rs + stream_impl.rs | 上下文/元数据/FCC+RTSP+代理会话编排 |
| snapshot.c | snapshot.rs | I 帧捕获 + ffmpeg 转码 |
| access_log.c | access_log.rs | 格式化/轮转/reopen |
| supervisor.c | supervisor.rs | fork worker/限速重启/SIGHUP 回滚 reload |
| worker.c | worker.rs | 连接注册表、写通知、tick、M3U/EPG 定时 |
| pid_file.c / unix_socket.c | pid_file.rs / unix_socket.rs | PID 文件、unix 监听 |
| embedded_web.c + embedded_web_data.h | embedded_web.rs + embedded_web_data.rs | **真实 Web UI 资源**（脚本从 C 头提取 gzip 数据） |
| vendor/picohttpparser | http.rs 内置等价解析器 | 行为对齐 |
| vendor/md5 | md-5 crate | |
| vendor/hashmap | std HashMap | |
| poller_epoll.c / poller_kqueue.c | tokio runtime | 架构性等价替换（fork + tokio） |

## 剩余行为差距（正在继续对齐）

1. **Unix socket 流媒体**：`handle_unix_client` 目前是单请求-响应的简化实现；C 版把 unix fd 当普通连接进入完整状态机（支持流媒体/SSE）。
2. **RTSP Digest 认证细节**：qop=auth-int、nonce 重协商等 RFC 边缘行为与 C 版未逐条比对。
3. **FCC Huawei 分支**：地址/端口重定向的部分边界处理沿用 Telecom 流程，真实设备行为待验证。
4. **HTTP proxy 上游响应 framing**：Content-Length 透传已实现，chunked 上游响应的逐块转发策略与 C 版实现待逐条比对。

## 构建验证

CI（GitHub Actions）覆盖：Linux x86_64 gnu/musl、ARM64 gnu/musl、ARM32（armv7）gnu/musl、macOS ARM64/Intel、Windows MSVC。本地开发用 Windows GNU 工具链做语法检查。
