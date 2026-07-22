# MCP OAuth Callback Safety Auditor

## 解决的痛点
远程 MCP/OAuth 配置如果使用通配回调、0.0.0.0、明文 HTTP 或过宽 scope，会削弱原本用于隔离授权的安全边界。

## 为什么现在值得做
MCP OAuth、零接触授权和安全远程 MCP 正在成为热点，发布前需要轻量本地审计。

## 安装与运行
无需第三方依赖。

```bash
python mcp_oauth_callback_safety_auditor.py --help
python mcp_oauth_callback_safety_auditor.py --json examples/risky-client.json
```

## 示例
```bash
python mcp_oauth_callback_safety_auditor.py examples/risky-client.json
# safe=False high=2 medium=2
```

## 自检
```bash
python test_mcp_oauth_callback_safety_auditor.py
```

## 路线图
- 直接拉取 OAuth 元数据 URL
- 增加 allowlist 策略
- 输出 SARIF 供 CI 使用

## 许可证
MIT
