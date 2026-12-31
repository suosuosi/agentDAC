# agentDAC · 智能体设备门禁

> 让 AI 替你干活，但开不开门——你说了算。
>
> 给 AI 助手加一道"服务端强制人审"的门：它想动你的设备，先找你要手机验证码。

![CI](https://github.com/suosuosi/agentDAC/actions/workflows/ci.yml/badge.svg) ![version](https://img.shields.io/badge/version-v3.2.2-2f6bff) ![license](https://img.shields.io/badge/license-Apache--2.0-blue) ![python](https://img.shields.io/badge/Python-3.12+-3776AB) ![docker](https://img.shields.io/badge/Docker-ready-2496ED) ![mcp](https://img.shields.io/badge/MCP-%2Fmcp-8A2BE2) ![author](https://img.shields.io/badge/author-suosuosi-orange)

---

## 🚪 它是什么

你让 AI 帮忙管服务器：查状态、改配置、重启服务，确实好用。可一旦把权限直接交给它，它做什么你管不住——手一抖就是大事故。

agentDAC 在 AI 和你的设备中间加了一道门。AI 每次想动手，都得先向你要手机上的 6 位验证码；你批了，它才能进一个限时窗口，且只能执行你划定的命令。全程它拿不到设备的任何密码和私钥——手里只有一张你签发的通行证，每一步都记录在案、随时可查。

**一条链路看明白：**

```
你的 AI ── 通行证 + 手机验证码 ──▶ agentDAC 网关 ── 网关自持密钥 ──▶ 你的设备
                                        ▲
                        你（管理后台 / 手机验证码）—— 唯一能开门的人
```

三道门，每台设备独立设置、任意组合：

| 门 | 开时 | 关时 |
|------|------|------|
| 🔐 **验证码** | 开窗要手机码 | 免码开窗 |
| ⏱ **有效期** | 窗口到期自动关（验证码关了它也生效，防失控刹车） | 不限 |
| ⌨️ **命令** | 白名单 = 只准跑登记过的操作 / 黑名单 = 自由命令 + 拦截清单 / 不限 | — |

---

## ✨ 核心亮点

### 1. 🔐 AI 零凭据

设备密码、SSH 私钥、验证码种子，全部锁在网关容器深处，agent 的接口域根本摸不到。
私钥区还支持 AES-256-GCM 落盘加密（`AGENTDAC_SECRETS_PASSPHRASE`），磁盘上躺的永远是密文。
AI 手里只有一张 Bearer 通行证——你签发、你吊销，范围你划。

### 2. 📱 人审是服务端强制的

不是"提示 AI 先问问主人"这种君子协定，而是网关在门口查票：没有你手机上的 6 位码，
窗口开不出来，命令一条也进不去。验证码连错 5 次，锁 10 分钟。

### 3. ⏱ 限时窗口，防失控刹车

就算你关了验证码图省事，有效期这扇门还在：免码开窗，到点自动锁门。
想让它多干一会儿？设备列表里点一下⏱，人工续期。

### 4. 🛡️ AI 动不了网关自己

自保护清单盯着每一条渲染后的命令：触及网关容器、数据路径、运行时 ID 的，直接拒绝。
AI 不能重建自己的看守——网关的生命周期只能由人来管。

### 5. 📋 全量审计，人话记录

开窗、执行、拦截、续期，每一步留痕——**自保护拦截也留痕**（被拒的命令恰恰最该记录）。
操作记录页分类筛选（agent 操作 / 系统事件）、关键词搜索、一键清理（保留 1 / 3 / 7 天）。

### 6. 🔑 装钥匙不用碰命令行

添加设备后引导装公钥：输一次 SSH 密码，网关自动完成安装并回连验证——
密码只在内存用一次，不落盘、不进审计、用完即清。RouterOS 也给了 WinBox 手动通道。

### 7. 🧰 接入零门槛

标准 HTTP，无 SDK。任意支持 MCP 的 AI 客户端填一行配置即可自动发现工具；
纯 REST 也行。AI 该干什么、不该干什么，工具说明里写得明明白白。

### 8. 🧪 事故倒逼出来的测试网

104 项测试，不只是跑通功能：渲染后的页面禁止嵌套表单、弹窗必须有入口、
全生命周期无 500——每一条守卫背后都是一次真实事故。

---

## 🚀 快速开始

### 方式一：直接拉镜像（推荐，不需要源码）

镜像发布在 GitHub 容器仓库（多架构 amd64 / arm64）：

```bash
docker pull ghcr.io/suosuosi/agentdac:latest
docker run -d --name agentdac \
  -p 8929:8929 -e TZ=Asia/Shanghai \
  -e AGENTDAC_SECRETS_PASSPHRASE=换成你的口令 \
  --restart unless-stopped \
  ghcr.io/suosuosi/agentdac:latest
```

> 口令说明见下方「数据与加密」；也可以先不设（明文落盘 + 管理台横幅提醒），之后再加。

### 方式二：Unraid 用户（模板一键装）

**A. 应用商店方式**：`Apps` → `Settings` → `Template Repositories` 填入：

```
https://raw.githubusercontent.com/suosuosi/agentDAC/main/unraid/agentdac.xml
```

然后 Apps 里搜索 **agentdac** 安装。

**B. 手动方式**（任意 Unraid 版本都可行）：

```bash
wget -O /boot/config/plugins/dockerMan/templates-user/agentdac.xml \
  https://raw.githubusercontent.com/suosuosi/agentDAC/main/unraid/agentdac.xml
```

然后 `Docker` 页 → `Add Container` → 模板下拉选 **agentdac**。

> ⚠️ **Unraid 更新容器前必读**：数据全在容器内层，`更新` 会重建容器 = 数据全丢。
> 先到 管理台 → 系统维护 导出分项备份（含私钥的备份强制口令加密），更新后再导入恢复。

### 方式三：源码构建

```bash
git clone https://github.com/suosuosi/agentDAC.git && cd agentDAC
docker build -t agentdac .
docker run -d --name agentdac \
  -p 8929:8929 -e TZ=Asia/Shanghai \
  --restart unless-stopped \
  agentdac
```

**初始化五步**（全程网页点选）：

1. 打开 `http://<主机>:8929/ui` → 设管理密码
2. 添加设备 → 选模板 → 一次性密码自动装钥匙
3. 安全设置弹窗扫码，输 6 位码绑定验证码
4. 按设备敏感程度调三道门
5. agent 管理页生成通行证（只显示一次）→ 把交接说明发给你的 AI

**接入示例：**

```json
{"mcpServers": {"agentdac": {
  "url": "http://<主机>:8929/mcp",
  "headers": {"Authorization": "Bearer <通行证>"}}}}
```

```bash
H="Authorization: Bearer <通行证>"
curl -H "$H" http://<主机>:8929/v1/ops                                   # 看允许的操作
curl -X POST -H "$H" -H "X-TOTP: 6位码" -H "Content-Type: application/json" \
     -d '{"device":"nas","type":"write"}' http://<主机>:8929/v1/session  # 主人给码 → 开窗
curl -X POST -H "$H" -H "Content-Type: application/json" \
     -d '{"session_id":"...","op":"nas_df","params":{}}' http://<主机>:8929/v1/exec
```

### 数据与加密

数据全在容器内层（配置审计 / 私钥 / 公钥三区）。`deploy-agentdac.sh` 升级时自动打捞三区，零丢失；
用其他方式（含 Unraid 更新）重建容器前，先到 系统维护 导出分项备份。

设置 `AGENTDAC_SECRETS_PASSPHRASE` 后，私钥区（设备私钥/验证码种子/管理密钥）自动全区 AES-256-GCM 密文落盘；
不设则明文落盘 + 管理台横幅提醒。**口令丢了 = 私钥区解不开，请像对待保险柜钥匙一样保管它。**

---

## 📦 设备模板

内置 5 类设备模板（Linux / MikroTik / OpenWrt / Unraid / 自定义），[templates/](templates/) 目录下有对应的
JSON 文件。别人的模板拿到手也别急着用：导入必须经「模板管理 → 导入 → 逐条人工审阅」确认后才生效——
毕竟你要把设备的钥匙交给它登记的命令。

---

## ⚠️ 安全边界（诚实版）

- agentDAC 的威胁模型是**管住 AI**，不是对抗宿主：能登 Docker 宿主机的人拥有一切，网关只应绑内网。
- 私钥区落盘加密防的是磁盘/镜像/备份被拖走后直接读出私钥；口令以环境变量进容器，防不了能 `docker inspect` 的人——纵深防御的一层，不是绝对防线。
- 审计日志随容器走，重建前先到「系统维护」做分项备份（私钥备份强制口令加密）。
- 验证码是核心防线，全关三道门 = 直通，只对玩具设备使用。
- 一次性密码引导：密码只用一次、不落盘；但别把它走不可信的网络路径。

---

## 💬 交流

如果你也让 AI 碰你的服务器，欢迎提 [Issues](https://github.com/suosuosi/agentDAC/issues) 交流用法与想法。

<!-- 截图占位：以后想放界面截图，把图放进 docs/ 目录，然后取消下面注释
## 🖼️ 界面预览

| 管理后台 | 三道门设置 |
|---|---|
| ![dashboard](docs/screenshots/dashboard.png) | ![gates](docs/screenshots/gates.png) |
-->

---

## 📄 License

[Apache-2.0](LICENSE)。安全问题请走 [SECURITY.md](SECURITY.md) 的私下报告渠道，别开公开 issue。
