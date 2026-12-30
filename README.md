# agentDAC · 智能体设备门禁

[![CI](https://github.com/suosuosi/agentDAC/actions/workflows/ci.yml/badge.svg)](https://github.com/suosuosi/agentDAC/actions/workflows/ci.yml)

> **让 AI 替你干活，但开不开门——你说了算。**

你让 AI 帮忙管服务器：查状态、改配置、重启服务，确实好用。可一旦把权限直接交给它，它做什么你管不住——手一抖就是大事故。agentDAC 在 AI 和你的设备中间加了一道门：**AI 每次想动手，都得先找你要手机上的 6 位验证码**；你批了，它才能进一个限时窗口，而且只能执行你划定的命令范围。整个过程 AI 拿不到设备的任何密码和私钥——它手里只有一张你签发的通行证，每一步操作都记录在案、随时可查。

```
你的 AI ── 通行证 + 手机验证码 ──▶ agentDAC 网关 ── 网关自持密钥 ──▶ 你的设备
                                        ▲
                        你（管理后台 / 手机验证码）—— 唯一能开门的人
```

## 核心特性

- 🔐 **AI 零凭据**：agent 只持有一张 Bearer 通行证；设备 SSH 密钥由网关自持，AI 永远摸不到
- 📱 **服务端强制人审**：敏感设备的每次开窗都需要主人的手机 6 位码（TOTP），连错 5 次锁 10 分钟
- 🚪 **三道门独立组合**（每台设备独立设置）：

  | 门 | 开时 | 关时 |
  |---|---|---|
  | 🔐 验证码 | 开窗需手机码 | 免码开窗 |
  | ⏱ 有效期 | 窗口 N 分钟到期自动关（防失控刹车，验证码关闭时仍生效） | 不限 |
  | ⌨️ 命令 | 白名单=仅登记操作 / 黑名单=自由命令+拦截规则 / 不限 | — |

- 🛡️ **自保护清单**：任何触及网关自身（容器名/数据路径/运行时 ID）的命令直接拒绝——AI 不能重建自己的看守
- 🧯 **fail-safe closed**：会话只在内存，网关重启 = 全部窗口立即失效
- 📋 **全量人话审计**：每一步留痕；分类筛选（agent 操作 / 系统事件）、一键清理（保留 1/3/7 天）
- 🔑 **无侵入装钥匙**：一次性密码引导（密码只在内存用一次，不落盘不进审计）或手动贴公钥；TOFU 主机指纹钉扎
- 📐 **设备模板**：内置 5 类（Linux / MikroTik / OpenWrt / Unraid / 自定义），JSON 导出导入、导入需人工逐条审阅
- 🧪 **91 项测试**：含「渲染页禁嵌套 form」「弹窗 id↔JS 引用配对」「全生命周期无 500」等结构守卫——事故倒逼出来的回归网

## 快速开始

```bash
git clone https://github.com/<you>/agentdac.git && cd agentdac
docker build -t agentdac .
docker run -d --name agentdac \
  -p 8929:8929 -e TZ=Asia/Shanghai \
  --user 99:100 --restart unless-stopped \
  agentdac
```

数据全部存于容器内层（`/data` 配置审计 · `/keys` 私钥区 · `/pub` 公钥区），升级用
`deploy-agentdac.sh` 会全量打捞旧容器三区再重建，零丢失。**升级前请先在「系统维护」做分项备份。**

### 初始化（5 分钟）

1. 打开 `http://<主机>:8929/ui` → 设置管理密码
2. **添加设备**：选模板 → 填地址 → 用一次性密码一键装钥匙（或手动贴公钥）
3. **绑定验证码**：安全设置弹窗扫码（任意 TOTP App），输 6 位码确认
4. **三道门**：每台设备独立设置验证码 / 有效期 / 命令模式
5. **创建 agent**：agent 管理页 → 生成通行证（只显示一次）→ 把交接说明发给你的 AI

### AI 接入（标准 HTTP，无 SDK）

**MCP（任意支持 Streamable HTTP 的客户端）：**

```json
{"mcpServers": {"agentdac": {
  "url": "http://<主机>:8929/mcp",
  "headers": {"Authorization": "Bearer <通行证>"}}}}
```

**REST：**

```bash
H="Authorization: Bearer <通行证>"
curl -H "$H" http://<主机>:8929/v1/ops                                   # 看自己被允许的操作
curl -X POST -H "$H" -H "X-TOTP: 6位码" -H "Content-Type: application/json" \
     -d '{"device":"nas","type":"write"}' http://<主机>:8929/v1/session  # 主人给码 → 开窗
curl -X POST -H "$H" -H "Content-Type: application/json" \
     -d '{"session_id":"...","op":"nas_df","params":{}}' http://<主机>:8929/v1/exec
```

## 安全模型与已知边界

- 设备凭据（SSH 私钥、TOTP 种子、管理员密钥）只在容器内层 `/keys`，agent 的 API 域不可达
- 引导装钥的一次性密码：只在内存使用一次，不落盘、不写审计、用完即清
- 自保护清单拒绝一切触及网关自身的操作（含容器生命周期）——网关的管理只能由人做
- 操作窗口只在内存：重启即清，不给 AI 留持久通道
- **诚实边界**：自托管方案防不了拥有宿主 root 的人；审计日志随容器走（重建前先备份）；网关本身应只绑定内网

## 开发

```bash
pip install -r requirements.txt -r requirements-dev.txt
pytest        # 91 项：API / MCP / UI / 三道门 / 结构守卫（需 node）...
```

部署脚本（构建→打捞旧容器数据→create→注入→start→健康检查）见 `deploy-agentdac.sh`，按头部变量适配你的环境。

## License

[Apache-2.0](LICENSE) · 安全问题请走 [SECURITY.md](SECURITY.md) 的私下报告渠道，不要开公开 issue。
