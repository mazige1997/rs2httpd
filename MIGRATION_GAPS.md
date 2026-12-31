# Rust 迁移未完成项

本文记录当前 `rust/` 项目尚未实现或尚未达到原 C 项目等价行为的功能。Rust 版本目前是迁移中的实现，不可视为原版完整替代品。

## 配置、进程与平台

- 完整 INI 配置项、配置校验、CLI 开关、优先级及运行时配置重载。
- Supervisor、worker 管理、崩溃恢复、信号处理、PID 文件及 worker 间共享状态。
- Unix domain socket 监听、多个 bind 地址、完整 IPv6/接口绑定和平台差异处理。
- 原版资源/连接限制、缓冲池配置、流控参数、FCC 端口范围及对应运维选项。

## HTTP 服务与控制 API

- 完整 HTTP 解析与兼容性：持续连接、请求流水线、HEAD 行为、错误响应、缓存/ETag、CORS、Cookie/token 认证及访问日志。
- 状态 API 的真实运行数据、连接/worker/缓冲池统计、日志环形缓冲和增量日志。
- `/api/disconnect`、`/api/log-level`、`/api/clear-logs`、`/api/reload-config`、`/api/restart-workers` 等控制接口。
- SSE 状态推送、心跳、客户端断开处理及状态页面实际嵌入资源。
- Web 应用 manifest、应用路径前缀、播放器运行配置和完整静态资源嵌入/缓存头。

## 服务目录、M3U 与 EPG

- M3U 属性的完整解析与生成，包括频道 ID/名称/Logo/分组、重复 URL、多 URL、外部 M3U、更新周期和相对路径处理。
- catchup/回看参数、URL 模板、时区/时间转换及完整的 playseek/r2h 参数映射。
- EPG/XMLTV 拉取、解析、合并、缓存、压缩输出与节目查询。
- `/playlist.m3u` 目前仅按基本 `#EXTINF`/URL 配对输出；`/api/services`/频道路由仅为基础行为。

## RTP、组播与 FEC

- 多播源共享订阅、同一 worker 内共享 socket/接收缓冲、重新加入、接口选择、IGMP/IPv6 组播及源故障恢复。
- 独立 FEC 端口接入、FEC group 生命周期/过期/淘汰策略与完整恢复触发时机。
- RTP 重排在 FEC 下的窗口保留、克隆窗口/共享缓存、快照路径以及全部包边界行为的一致性。
- 慢客户端背压、发送队列水位、丢弃统计、队列限制和高吞吐资源复用。

## RTSP

- UDP 接收端地址/端口协商的完整兼容、媒体源 IP 校验、RTCP/NAT/STUN 及多 profile Transport 协商。
- SDP 多媒体轨道/会话级控制 URL 的完整解析、重定向后会话与 URL 更新、服务端特殊行为兼容。
- Basic/Digest 认证的完整 RFC 行为（含挑战参数差异、nonce 更新、更多 qop/算法）及凭据 URL 处理。
- RTSP seek/时移、duration 查询的完整语义、元数据探测、播放状态/错误状态/API 暴露。
- keepalive 协商、重连、超时、TEARDOWN 生命周期与各种 EOF/异常响应边界行为尚未全面对齐。

## FCC

- Telecom/ZTE/Fiberhome 与 Huawei 的完整请求/响应字段、端口重定向、不同地址更新、服务端 IP 校验和 NAT 流程。
- 本地出口 IP/接口选择；当前 Huawei 迁移路径使用简化地址处理，无法覆盖一般网络环境。
- 独立 signal/media socket 生命周期、端口范围分配、UDP hole punching、unicast RTP 接入与包源验证。
- 按同步通知和终止序列执行 unicast 到 multicast 的无缝切换、过渡缓冲/乱序处理、FCC FEC 与最终收尾。
- FCC 超时、重试、重定向次数、错误码和 fallback 行为的完整一致性与真实设备验证。

## HTTP 代理

- 上游 HTTPS/TLS、完整响应 framing（chunked 解码/编码、Content-Length、无长度 EOF）、多跳重定向和超时策略。
- 按原版重写 M3U/HLS/HTML 内容、Location/URL 处理、时间参数时区规则及跨域/转发头语义。
- 请求/响应流式背压、较大请求体流式转发、hop-by-hop 细节和所有 HTTP 方法的边界行为。
- 上游 DNS 异步解析、IPv6/接口选择、User-Agent 配置和错误映射。

## 其他功能

- 访问日志格式、日志轮转/配置、快照/FFmpeg 调用、RTSP STUN、Unix socket、连接 IP 封禁等。
- Web UI 完整状态页/播放器与服务端协议交互；目前页面是占位响应，不是原版 React 应用。
- 全部原项目 E2E 场景及 Linux、macOS、FreeBSD 构建/运行验证。

## 验证限制

当前环境的 Rust 测试构建受 MSVC 工具链限制：缺少 `link.exe`，`cargo test` 无法完成编译。格式检查可运行，但不能替代单元测试、端到端测试和平台验证。
