# agentDAC 设备类型模板

这一目录是 agentDAC 内置 5 类设备模板的 JSON 导出，供社区分享与二次修改。

## 用法

1. 管理后台 → 设备列表 → **模板管理**
2. **导入模板**：选择本目录下的 JSON 文件
3. **逐条人工审阅**：确认每条命令的用途、风险级别、参数规则
4. 确认后生效——之后「添加设备」的类型下拉里就能选它

## 为什么要人工审阅

模板里登记的是**允许 AI 在这台设备上执行的命令清单**。导入外部模板前，
请务必逐条看懂每条命令会做什么——你要把设备的钥匙交给这些命令。

## 文件清单

| 文件 | 说明 |
|---|---|
| `linux.json` | Linux 主机 · 通用 SSH（状态/日志/磁盘/服务） |
| `mikrotik.json` | MikroTik RouterOS（RouterOS 命令族） |
| `openwrt.json` | OpenWrt / ImmortalWrt（BusyBox 兼容命令族） |
| `unraid.json` | Unraid NAS（`local-ssh` 直连通道） |
| `custom.json` | 自定义 · 从零开始（装完钥匙自己加操作） |

## 分享你的模板

在 UI 里导出（模板管理 → 导出）即可得到同格式 JSON；欢迎提 PR 把你的模板
贡献到这里，或开 Issue 讨论。内置 id（linux/mikrotik/openwrt/unraid/custom）
不可被导入覆盖，自定义模板请换一个 `template_id`。
