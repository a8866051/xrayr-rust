# XrayR Rust 互操作开发版

参考 a8866051/xrayr-compat 提交 eaa86bb2b1baf272996cb6dcfa62beda716c2dd0。以 Rust 实现单节点 SSPanel、VLESS、REALITY 和 Vision 的部分功能。Go 仅用于互操作测试。采用 MPL-2.0。

当前处于开发验证阶段。请勿用于生产。默认入口为 /usr/local/bin/XrayR --config /etc/XrayR/config.yml。example.yml 中所有密钥仅供本地测试。PROXY 模式要求可信前置代理。请限制监听端口的来源。配置检查只校验部分字段。

支持用户定时同步、共享限速、在线 IP 与流量上报、TCP、单目标 XUDP、未通过认证的普通 TLS ClientHello 回落和 SIGTERM 最终上报。删除用户后停止接收其新会话。未确认流量仅保存在内存中，响应丢失可能导致重复入账。

尚未覆盖完整的 REALITY 目标交互、重放处理、多目标 UDP、规则、端口热更新和全部 XrayR 配置。当前每条连接一个线程，最多同时接收 1024 条连接。仅在回环地址监听时，转发也限制为回环地址。未完成安全审计和性能基准。

## 本地验证

将参考仓库检出至 XRAYR_COMPAT 指定目录，使用 Rust 1.100.1、Go 1.27.4 和 C 工具链。测试仅使用模拟面板和回环站点。

    cargo test --locked --release
    XRAYR_COMPAT=/path/to/reference sh interop/run.sh

两种指纹都来自同一版 Go 客户端。工作流在 Linux 原生架构上本地构建测试容器，使用 host 网络和只读配置挂载，不发布镜像。
