# XrayR Rust 单节点服务端

SSPanel 单节点，支持 VLESS TCP + REALITY + xtls-rprx-vision，或 Trojan + WebSocket。Trojan 由 CDN 终止 TLS，回源为明文 WS。仅允许可信 CDN 访问源站端口，并由 CDN 覆盖 X-Forwarded-For，服务端将使用首个地址统计在线设备。仅在可信链路上使用明文回源。

Trojan 使用 NodeType Trojan，EnableVless、EnableREALITY、EnableProxyProtocol、DisableCustomConfig 均为 false，CertMode 为 none。面板 custom_config 提供 offset_port_node、network（ws）、path 和可选 host。用户 uuid 原文作为密码。支持 TCP 和单目标 UDP。容器入口和配置挂载不变。

参考 a8866051/xrayr-compat 提交 eaa86bb2b1baf272996cb6dcfa62beda716c2dd0。服务端全部使用 Rust，原 Go 镜像和 Go 客户端仅用于互操作测试。采用 MPL-2.0。

镜像沿用 /usr/local/bin/XrayR --config /etc/XrayR/config.yml 入口。保留原配置挂载和 host 网络。请保留旧镜像用于回滚。切换时原连接会断开。example.yml 里的密钥公开，仅用于隔离测试。开启 PROXY 时应仅允许可信前置代理连接。请使用可信 HTTPS 面板。

支持旧式及 custom_config 节点端口、定时同步用户和端口、共享限速、规则匹配、在线 IP 和流量上报、Linux 旧版面板心跳、TCP、单目标 XUDP、普通 TLS ClientHello 回落和 SIGTERM 最终上报。删除用户后拒绝新会话。未确认的流量仅保存在内存中，响应丢失可能导致重复入账。重放检查限于进程内最近五分钟、最多 65536 条认证记录。

## 兼容范围

仅针对上述单节点配置。没有实现所有 XrayR 面板与全部内核功能。REALITY 使用独立的 TLS 实现，目标交互和握手特征与 Go 版本有差异。UDP 每会话仅保存最近一个目标。未实现跨连接 UDP 会话迁移、通用多路复用、用户自定义 DNS、路由、分布式限额、多节点和完整的半关闭策略。部分配置字段会被忽略。每条连接一个线程，最多同时接收 1024 条连接。仅在回环地址监听时，转发也限制为回环地址。尚未进行独立安全审计和生产性能基准。

## 复现

将参考仓库检出至 XRAYR_COMPAT 指定目录。使用 Rust 1.100.1、Go 1.27.4 和 C 工具链。测试使用模拟面板和回环站点。

    cargo test --locked --release
    XRAYR_COMPAT=/path/to/reference sh interop/run.sh

CI 在 Linux AMD64 与 ARM64 上以 host 网络和只读挂载进行测试。用固定摘要的 Go 镜像完成 HTTPS 请求，停止后复用同一配置文件、面板与端口运行 Rust。两种指纹来自同一版本的原版客户端。CI 不连接生产节点。
