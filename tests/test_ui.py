"""管理面 UI v3 测试：首设密码 → 登录 → 三页导航 → 设备/助手/维护全流程。"""
import hashlib
import json
import re
from pathlib import Path

from fastapi.testclient import TestClient

from app.main import create_app

TOKEN = "bootstrap-token"


def make_client(tmp_path):
    import app.drivers as drivers_mod

    class FakeExecDriver:
        def __init__(self, device, params):
            pass

        def exec(self, command, timeout=10, max_bytes=256 * 1024):
            return {"rc": 0, "output": "OUT", "stderr_tail": ""}
    drivers_mod.DRIVER_CLASSES["fake-exec"] = FakeExecDriver
    config = {
        "listen": "0.0.0.0:8929",
        "clients": [{"name": "default",
                     "token_sha256": hashlib.sha256(TOKEN.encode()).hexdigest(),
                     "devices": ["*"], "allowed_ops": ["*"], "enabled": True}],
        "ops": [],
        "devices": [{"name": "fake1", "host": "127.0.0.1", "driver": "fake-exec",
                     "params": {"broker_key": "/k"}}],
    }
    data = tmp_path / "data"
    data.mkdir()
    (data / "config.json").write_text(json.dumps(config), encoding="utf-8")
    app = create_app(str(data), enable_reaper=False)
    return TestClient(app)


def login(c):
    c.post("/ui/setup", data={"password": "aVeryGoodPass123",
                              "confirm": "aVeryGoodPass123"})
    return c.post("/ui/login", data={"password": "aVeryGoodPass123"},
                  follow_redirects=False)


def csrf_of(page: str) -> str:
    m = re.search(r'name="csrf" value="([0-9a-f]{32})"', page)
    assert m, "页面应包含 CSRF"
    return m.group(1)


def test_setup_login_dashboard_flow(tmp_path):
    c = make_client(tmp_path)
    # 未设 admin → /ui 重定向 setup
    r = c.get("/ui", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/ui/setup"
    r = c.post("/ui/setup", data={"password": "short", "confirm": "short"})
    assert "至少 8 位" in r.text
    r = c.post("/ui/setup", data={"password": "aVeryGoodPass123",
                                  "confirm": "aVeryGoodPass123"},
               follow_redirects=False)
    assert r.status_code == 303
    r = c.post("/ui/login", data={"password": "wrongpass123"})
    assert "认证失败" in r.text
    r = login(c)
    assert r.status_code == 303
    r = c.get("/ui")
    assert r.status_code == 200 and "总览" in r.text


def test_legacy_routes_redirect(tmp_path):
    """v3 导航收敛：旧页面路由 → /ui/devices。"""
    c = make_client(tmp_path)
    login(c)
    assert c.get("/ui/assistants").status_code == 200          # 已成独立实页
    for p in ("/ui/advanced", "/ui/permissions", "/ui/totp"):
        r = c.get(p, follow_redirects=False)
        assert r.status_code == 303, p


def test_create_assistant_token_and_handoff(tmp_path):
    c = make_client(tmp_path)
    login(c)
    csrf = csrf_of(c.get("/ui/devices").text)
    r = c.post("/ui/assistants", data={"csrf": csrf, "do": "create",
                                       "name": "lead", "devices": "*"})
    assert r.status_code == 200
    assert "只显示这一次" in r.text, "token 必须一次性显示"
    m = re.search(r'class="token-box">(\S+)</div>', r.text)
    assert m, "token 横幅存在"
    new_token = m.group(1)
    # 新 token 立即可用（API 域）
    r2 = c.get("/v1/status", headers={"Authorization": f"Bearer {new_token}"})
    assert r2.status_code == 200
    # 交接说明含 v3 语义
    assert "设备范围: 全部设备" in r.text
    assert "/mcp" in r.text and "0.0.0.0" not in r.text, "MCP 配置应出现且不含监听占位地址"
    # 接入方式页（占位 token）
    r3 = c.get("/ui/assistants/handoff?name=lead")
    assert r3.status_code == 200 and "只在创建时显示一次" in r3.text


def test_device_add_and_three_gates_flow(tmp_path):
    from urllib.parse import unquote
    c = make_client(tmp_path)
    login(c)
    csrf = csrf_of(c.get("/ui/devices").text)
    # ① 添加设备 → 跳安装引导
    r = c.post("/ui/devices/add", data={"csrf": csrf, "template": "linux",
                                        "display": "测试主机", "name": "",
                                        "host": "192.168.1.50", "port": "22",
                                        "user": ""}, follow_redirects=False)
    assert r.status_code == 303
    loc = r.headers["location"]
    assert "m=install" in loc, "添加后应进入公钥安装引导"
    dev_name = re.search(r"dev=([\w-]+)", loc).group(1)
    # ② 安装引导弹窗渲染（公钥 + 手动指引 + 自动安装表单）
    page = c.get(loc).text
    assert "安装设备公钥" in page and "agentdac-" in page
    assert "一次性 SSH 密码" in page
    # ③ 安全设置：开验证码（首次自动生成种子）→ bind 引导
    r = c.post("/ui/devices/security", data={"csrf": csrf, "name": dev_name,
                                             "totp_required": "on",
                                             "time_on": "on", "time_minutes": "5"},
               follow_redirects=False)
    assert r.status_code == 303 and "bind=1" in r.headers["location"]
    # 二维码可用
    assert c.get("/ui/totp/qr").status_code == 200
    # 确认绑定（读种子算当前码）
    import os
    import time as _t
    from pathlib import Path as _P
    import pyotp
    secret = (_P(os.environ["AGENTDAC_KEYS_DIR"]) / "totp.secret").read_text().strip()
    code = pyotp.HOTP(secret).at(int(_t.time() // 30))
    r = c.post("/ui/totp/confirm", data={"csrf": csrf, "code": code, "dev": dev_name},
               follow_redirects=False)
    assert r.status_code == 303 and "绑定完成" in unquote(r.headers["location"])
    # ④ 命令控制：黑名单模式（自动挂 raw op）
    r = c.post("/ui/devices/cmd", data={"csrf": csrf, "name": dev_name,
                                        "mode": "blacklist",
                                        "blacklist_text": "rm -rf\nmkfs"},
               follow_redirects=False)
    assert r.status_code == 303 and "黑名单模式" in unquote(r.headers["location"])
    state = c.app.state.broker
    assert state.cfg.device(dev_name).cmd_mode == "blacklist"
    assert any(o.raw for o in state.catalog.by_device(dev_name)), "raw op 应自动登记"
    # ⑤ 编辑 / 删除
    r = c.post("/ui/devices/edit", data={"csrf": csrf, "name": dev_name,
                                         "host": "192.168.1.60", "port": "22",
                                         "user": "root"}, follow_redirects=False)
    assert r.status_code == 303
    assert c.app.state.broker.cfg.device(dev_name).host == "192.168.1.60"
    r = c.post("/ui/devices/del", data={"csrf": csrf, "name": dev_name},
               follow_redirects=False)
    assert r.status_code == 303
    assert c.app.state.broker.cfg.device(dev_name) is None


def test_csrf_required(tmp_path):
    c = make_client(tmp_path)
    login(c)
    csrf = csrf_of(c.get("/ui/devices").text)
    r = c.post("/ui/assistants", data={"csrf": "wrong", "do": "create",
                                       "name": "x", "devices": "*"})
    assert r.status_code == 403


def test_login_lockout(tmp_path):
    c = make_client(tmp_path)
    c.post("/ui/setup", data={"password": "aVeryGoodPass123",
                              "confirm": "aVeryGoodPass123"})
    for _ in range(5):
        c.post("/ui/login", data={"password": "wrongpass123"})
    r = c.post("/ui/login", data={"password": "aVeryGoodPass123"})
    assert "已锁定" in r.text


def test_all_admin_routes_exist(tmp_path):
    """回归：三页导航 + 兼容重定向都必须可达。"""
    c = make_client(tmp_path)
    login(c)
    for p in ("/ui", "/ui/devices", "/ui/logs"):
        r = c.get(p, follow_redirects=False)
        assert r.status_code == 200, f"{p} 应存在且可访问，got {r.status_code}"
    for p in ("/ui/assistants", "/ui/maintenance"):
        assert c.get(p).status_code == 200, f"{p} 应存在"
    assert c.get("/ui/advanced", follow_redirects=False).status_code == 303


def test_full_lifecycle_no_500(tmp_path):
    """回归：把后台每个动作按真实顺序点一遍，任何一步都不得 500。"""
    c = make_client(tmp_path)
    assert login(c).status_code == 303
    csrf = csrf_of(c.get("/ui/devices").text)
    # ① 添加设备
    r = c.post("/ui/devices/add", data={"csrf": csrf, "template": "linux",
                                        "display": "测试主机", "name": "",
                                        "host": "192.168.1.50", "port": "22",
                                        "user": ""}, follow_redirects=False)
    assert r.status_code == 303
    dev_name = re.search(r"dev=([\w-]+)", r.headers["location"]).group(1)
    # ② 安装失败路径（无真实设备）→ 303 + 错误回显，不 500
    r = c.post("/ui/devices/install", data={"csrf": csrf, "name": dev_name,
                                            "password": "whatever"},
               follow_redirects=False)
    assert r.status_code == 303
    # ③ 安全设置（验证码开 → bind 引导）+ 关闭（免码直通）
    r = c.post("/ui/devices/security", data={"csrf": csrf, "name": dev_name,
                                             "totp_required": "on",
                                             "time_on": "on", "time_minutes": "5"},
               follow_redirects=False)
    assert r.status_code == 303
    r = c.post("/ui/devices/security", data={"csrf": csrf, "name": dev_name,
                                             "totp_required": "off",
                                             "time_on": "off", "time_minutes": "5"},
               follow_redirects=False)
    assert r.status_code == 303
    # ④ 命令三态切换
    for mode, text in (("blacklist", "rm -rf"), ("off", ""), ("whitelist", "")):
        r = c.post("/ui/devices/cmd", data={"csrf": csrf, "name": dev_name,
                                            "mode": mode,
                                            "blacklist_text": text},
                   follow_redirects=False)
        assert r.status_code == 303
    # ⑤ 操作管理（v3.1 模板不再预置：白名单初始为空 → 手工添加 → 启停 → 清除预置 → 删除）
    page = c.get("/ui/devices").text
    assert not re.search(r'"[\w-]+_uname"', page), "模板不应再预置操作"
    r = c.post("/ui/ops/add", data={"csrf": csrf, "device": dev_name,
                                    "label": "查看硬盘温度", "desc": "smart 温度",
                                    "template": "smartctl -H /dev/sda",
                                    "risk": "read", "params_text": ""})
    assert r.status_code in (200, 303)
    page = c.get("/ui/devices").text
    m2 = re.search(r'"([\w-]+_custom_[0-9a-f]+)"', page)
    assert m2, "自定义操作应存在"
    r = c.post("/ui/ops/toggle", data={"csrf": csrf, "name": m2.group(1)})
    assert r.status_code in (200, 303)
    # 清除预置操作：不误删自定义与 raw 自由命令
    r = c.post("/ui/ops/clear_builtin", data={"csrf": csrf, "device": dev_name},
               follow_redirects=False)
    assert r.status_code == 303
    page = c.get("/ui/devices").text
    assert re.search(r'"[\w-]+_custom_[0-9a-f]+"', page), "清除预置不得删自定义操作"
    assert any(o.raw for o in c.app.state.broker.catalog.by_device(dev_name)), \
        "清除预置不得删 raw 自由命令"
    r = c.post("/ui/ops/del", data={"csrf": csrf, "name": m2.group(1)})
    assert r.status_code in (200, 303)
    # ⑥ 建 AI 助手 + token 横幅
    r = c.post("/ui/assistants", data={"csrf": csrf, "do": "create",
                                       "name": "my-ai", "devices": "*"})
    assert r.status_code == 200
    assert "只显示这一次" in r.text
    # ⑦ 助手停用 / 重置 / 删除
    for do in ("toggle", "reset", "del"):
        r = c.post("/ui/assistants", data={"csrf": csrf, "do": do, "name": "my-ai"})
        assert r.status_code in (200, 303)
    # ⑧ 测试连接（无真实设备 → 失败但不得 500）
    r = c.post("/ui/devices/test", data={"csrf": csrf, "name": dev_name})
    assert r.status_code in (200, 303)
    # ⑨ 三页 + 旧路由重定向全览无 500
    for p in ("/ui", "/ui/devices", "/ui/logs"):
        assert c.get(p).status_code == 200, f"{p} 不应 500"
    # ⑩ 导出备份（分项：无内容被拒 + 含私钥口令短被拒 + 正常生成）
    from urllib.parse import unquote
    r = c.post("/ui/export", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and "至少勾选" in unquote(r.headers["location"])
    r = c.post("/ui/export", data={"csrf": csrf, "inc_keys": "on",
                                   "passphrase": "short", "confirm": "short"},
               follow_redirects=False)
    assert r.status_code == 303 and "至少 8 位" in unquote(r.headers["location"])
    r = c.post("/ui/export", data={"csrf": csrf, "inc_cfg": "on", "inc_audit": "on",
                                   "inc_pub": "on", "inc_keys": "on",
                                   "passphrase": "aGoodPass123", "confirm": "aGoodPass123"},
               follow_redirects=False)
    assert r.status_code == 303 and "备份已生成" in unquote(r.headers["location"])
    # ⑪ 恢复出厂 → 回到 setup 模式
    r = c.post("/ui/factory_reset", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/ui/setup"
    assert c.get("/ui/setup").status_code == 200


def test_seed_tar_migration_and_sticky_bit_survival(tmp_path, monkeypatch):
    """v2.2.2 回归：种子包解包 + 粘滞位删除失败不得崩溃（v3 继承）。"""
    import shutil as sh
    import tarfile
    from pathlib import Path as P

    c = make_client(tmp_path)
    login(c)
    sk = tmp_path / "keys"
    assert sk.exists()

    with tarfile.open(tmp_path / "seed.src.tar", "w") as t:
        for f in sk.iterdir():
            t.add(f, arcname=f.name)
    seed_tar = P("/tmp/agentdac-seed.tar")
    sh.copy(tmp_path / "seed.src.tar", seed_tar)
    seed_tar.chmod(0o444)

    orig_unlink = P.unlink

    def guarded(self, *a, **k):
        if self == seed_tar:
            raise PermissionError(1, "Operation not permitted")
        return orig_unlink(self, *a, **k)
    monkeypatch.setattr(P, "unlink", guarded)

    app2 = create_app(str(tmp_path / "data"), enable_reaper=False)
    assert (sk / ".seed-consumed").exists()
    with TestClient(app2) as c2:
        assert c2.get("/ui").status_code in (200, 303)
    monkeypatch.undo()


def test_rendered_js_syntax_valid(tmp_path, monkeypatch):
    """回归：设备/agent/维护三页渲染后的 JS 必须能通过 node 语法检查
    （防模板改动引入悬空逗号/残留引用导致整块脚本报废——全部按钮无响应类事故）。"""
    import re as _re
    import shutil
    import subprocess
    c = make_client(tmp_path)
    login(c)
    node = shutil.which("node")
    if not node:
        import pytest
        pytest.skip("无 node，跳过 JS 语法校验")
    for page in ("/ui/devices", "/ui/assistants", "/ui/maintenance"):
        html = c.get(page).text
        js = "\n".join(_re.findall(r"<script>(.*?)</script>", html, _re.S))
        f = tmp_path / "page.js"
        f.write_text(js, encoding="utf-8")
        r = subprocess.run([node, "--check", str(f)], capture_output=True, text=True)
        assert r.returncode == 0, f"{page} 渲染后 JS 语法错误：\n{r.stderr[:500]}"


def test_pubkey_auto_derive(tmp_path):
    """公钥自愈回归：私钥在而公钥缺 → 启动自动从私钥派生（容器重建丢公钥区场景）。"""
    import subprocess
    c = make_client(tmp_path)
    login(c)
    page = c.get("/ui/devices").text
    import re as _re
    csrf = _re.search(r'name="csrf" value="([0-9a-f]{32})"', page).group(1)
    r = c.post("/ui/devices/add", data={"csrf": csrf, "template": "linux",
                                        "display": "自愈测试机", "host": "1.2.3.4",
                                        "port": "22", "user": "root"},
               follow_redirects=False)
    assert r.status_code == 200 or r.status_code == 303
    # 找到设备名并删掉它的公钥 → 重新 create_app → 公钥应自动回来
    cfg = json.loads((tmp_path / "data" / "config.json").read_text())
    dev = [d for d in cfg["devices"] if d.get("display") == "自愈测试机"][0]
    from app.ui import _pub_path  # noqa: F401
    import os
    keys_dir = Path(os.environ["AGENTDAC_KEYS_DIR"])
    priv = keys_dir / "devices" / dev["name"] / "broker_key"
    pubf = Path(os.environ["AGENTDAC_PUB_DIR"]) / "devices" / dev["name"] / "broker_key.pub"
    assert priv.exists()
    assert pubf.exists()
    pubf.unlink()
    assert not pubf.exists()
    from app.main import create_app as _ca
    app2 = _ca(str(tmp_path / "data"), enable_reaper=False)
    assert pubf.exists(), "公钥应自动从私钥派生"
    assert pubf.read_text().startswith("ssh-")


def test_pub_download(tmp_path):
    """公钥文件下载（RouterOS/WinBox 导入场景）。"""
    c = make_client(tmp_path)
    login(c)
    c.post("/ui/setup", data={"password": "aGoodPass123", "confirm": "aGoodPass123"},
           follow_redirects=False)
    c.post("/ui/login", data={"password": "aGoodPass123"}, follow_redirects=False)
    page = c.get("/ui/devices").text
    import re as _re
    csrf = _re.search(r'name="csrf" value="([0-9a-f]{32})"', page).group(1)
    c.post("/ui/devices/add", data={"csrf": csrf, "template": "linux",
                                    "display": "下载测试", "host": "1.2.3.4",
                                    "port": "22", "user": "root"}, follow_redirects=False)
    cfg = json.loads((tmp_path / "data" / "config.json").read_text())
    name = cfg["devices"][-1]["name"]
    r = c.get(f"/ui/pub/download?name={name}")
    assert r.status_code == 200
    assert r.text.startswith("ssh-")
    assert "attachment" in r.headers.get("content-disposition", "")
    r404 = c.get("/ui/pub/download?name=nope")
    assert r404.status_code == 404


def test_logs_category_filter_and_prune(tmp_path):
    """操作记录：分类筛选（agent 操作 / 系统事件）+ 一键清理（保留 1/3/7 天）。"""
    import datetime as _dt
    c = make_client(tmp_path)
    login(c)
    state = c.app.state.broker
    state.audit.append({"event": "exec", "client": "default", "device": "fake1",
                        "op": "probe-op-x", "rc": 0})
    state.audit.append({"event": "device_added", "device": "fake1"})
    state.audit.append({"event": "session_open", "client": "default", "device": "fake1"})
    # 把 exec 那条改成 10 天前（造旧数据）
    import time as _t
    month = _dt.datetime.now().astimezone().strftime("%Y-%m")
    p = tmp_path / "data" / f"audit-{month}.jsonl"
    lines = p.read_text().splitlines()
    idx = next(i for i, l in enumerate(lines) if "probe-op-x" in l)
    old = json.loads(lines[idx])
    old["ts"] = (_dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(days=10)).isoformat()
    lines[idx] = json.dumps(old, ensure_ascii=False)
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    csrf = csrf_of(c.get("/ui/logs").text)
    # 分类筛选：agent 域不含 device_added；系统域不含 session_open
    # （注意页面上 session_open 渲染为「开窗」，device_added 渲染为字面事件名）
    page_agent = c.get("/ui/logs", params={"cat": "agent"}).text
    assert "开窗" in page_agent and "device_added" not in page_agent
    page_sys = c.get("/ui/logs", params={"cat": "sys"}).text
    assert "device_added" in page_sys and "开窗" not in page_sys
    page_all = c.get("/ui/logs").text
    assert "开窗" in page_all and "device_added" in page_all
    # 一键清理：10 天前的 exec 被删，其余保留，清理动作自身留痕
    r = c.post("/ui/audit/prune", data={"csrf": csrf, "keep_days": 1},
               follow_redirects=False)
    assert r.status_code == 303
    content = p.read_text()
    assert "probe-op-x" not in content, "10 天前的日志应被清理"
    assert "session_open" in content and "device_added" in content, "近期日志应保留"
    assert "audit_pruned" in content, "清理动作自身应留痕"
    # 非法保留期拒绝
    r = c.post("/ui/audit/prune", data={"csrf": csrf, "keep_days": 99},
               follow_redirects=False)
    from urllib.parse import unquote as _uq
    assert r.status_code == 303 and "保留期" in _uq(r.headers["location"])
    assert "probe-op-x" not in p.read_text()


def test_no_nested_forms_and_form_targets(tmp_path):
    """回归（README §8 首条事故根因，曾三次复发）：渲染后的管理页静态 HTML
    ① 不得出现嵌套 <form>——浏览器把内层 </form> 当作外层表单的闭合点，
       控件归属错乱 → 黑名单面板「添加」实际提交了「保存命令控制」、保存无反应；
    ② 所有 button[form=X] 的目标表单 id 必须存在。
    JS 模板字符串里的 form 不属静态解析范围（剔除 <script> 块后再扫描）。"""
    c = make_client(tmp_path)
    login(c)
    for page in ("/ui/devices", "/ui/assistants", "/ui/maintenance",
                 "/ui/templates", "/ui/logs"):
        raw = c.get(page).text
        html = re.sub(r"<script>.*?</script>", "", raw, flags=re.S)
        depth = 0
        for m in re.finditer(r"<form\b|</form", html, re.I):
            if m.group(0).lower().startswith("<form"):
                depth += 1
                assert depth == 1, f"{page} 出现嵌套 form（偏移 {m.start()}）"
            else:
                depth -= 1
                assert depth >= 0, f"{page} 出现多余 </form>（偏移 {m.start()}）"
        assert depth == 0, f"{page} form 标签不配对"
        for bid in re.findall(r'<button[^>]*\bform="([\w-]+)"', html):
            assert f'id="{bid}"' in html, f"{page} 按钮 form={bid} 目标表单不存在"
        # 弹窗 id ↔ JS 引用必须配对（dlg-sheet 孤儿事故：const 拿错 id 得 null，
        # 弹窗既打不开、关闭按钮也报错；无入口的弹窗任何点击类测试都发现不了）。
        # 注意：dialog 标记在静态 HTML，getElementById 引用在 script 里——各取其源
        dialog_ids = set(re.findall(r'<dialog id="([\w-]+)"', html))
        for did in dialog_ids:
            assert f"getElementById('{did}')" in raw, \
                f"{page} 弹窗 {did} 无 JS 引用（疑似丢失打开入口）"
        for ref in set(re.findall(r"getElementById\('(dlg-[\w-]+)'\)", raw)):
            assert f'id="{ref}"' in raw, f"{page} JS 引用的弹窗 {ref} 不存在"


def test_clear_builtin_removes_only_template_ops(tmp_path):
    """清除预置操作：只删模板预置（名字无 _custom_ 且非 raw），保留自定义与自由命令。"""
    c = make_client(tmp_path)
    login(c)
    csrf = csrf_of(c.get("/ui/devices").text)
    cfgp = tmp_path / "data" / "config.json"
    raw = json.loads(cfgp.read_text())
    raw["ops"] = [
        {"name": "fake1_uname", "device": "fake1", "template": "uname -a",
         "risk": "read", "label": "系统信息"},
        {"name": "fake1_custom_ab12cd", "device": "fake1", "template": "echo hi",
         "risk": "read", "label": "自定义"},
        {"name": "fake1_raw_exec", "device": "fake1", "template": "{cmd}",
         "raw": True, "risk": "write", "params": {"cmd": ""}},
    ]
    cfgp.write_text(json.dumps(raw))
    c.app.state.broker.load()   # 热载构造的历史存量

    r = c.post("/ui/ops/clear_builtin", data={"csrf": csrf, "device": "fake1"},
               follow_redirects=False)
    assert r.status_code == 303
    names = {o["name"] for o in json.loads(cfgp.read_text())["ops"]}
    assert "fake1_uname" not in names, "模板预置应被清除"
    assert "fake1_custom_ab12cd" in names, "自定义操作必须保留"
    assert "fake1_raw_exec" in names, "raw 自由命令必须保留"


def test_sessions_endpoint_and_page_injection(tmp_path):
    """/ui/devices/sessions 轮询端点（倒计时数据源）：未登录 401、
    登录后返回活跃窗口；设备页静态注入 WINS JSON。"""
    import time as _t
    c = make_client(tmp_path)
    assert login(c).status_code == 303
    # 未登录的新会话 → 401 JSON（不是重定向页面）
    anon = TestClient(c.app)
    assert anon.get("/ui/devices/sessions").status_code == 401
    # 空窗口
    assert c.get("/ui/devices/sessions").json()["sessions"] == []
    # 续期弹窗流程为 fake1 开一个 5 分钟窗口 → 端点与页面注入均可见
    csrf = csrf_of(c.get("/ui/devices").text)
    r = c.post("/ui/devices/renew", data={"csrf": csrf, "name": "fake1",
                                          "client": "default", "stype": "read"},
               follow_redirects=False)
    assert r.status_code == 303
    j = c.get("/ui/devices/sessions").json()
    active = [s for s in j["sessions"] if s["device"] == "fake1"]
    assert len(active) == 1 and active[0]["client"] == "default"
    assert active[0]["expires"] is not None and active[0]["expires"] > _t.time()
    page = c.get("/ui/devices").text
    assert 'id="win-fake1"' in page, "有效期列应有倒计时挂载点"
    assert '"expires"' in page, "设备页应注入活跃窗口 JSON（WINS）"
    # 续期弹窗 agent 下拉必须有选项（回归：devices_page 曾漏传 clients → 空下拉，
    # 表单提交永远报「未知 agent」，续期功能整体不可用）
    m = re.search(r'id="rn-client">(.*?)</select>', page, re.S)
    assert m and "<option" in m.group(1), "续期弹窗 agent 下拉不能为空"


def test_secrets_encryption_banner_and_keygen(tmp_path, monkeypatch):
    """v3.2 私钥区落盘加密：未设口令→总览横幅警告；设了→横幅消失 + 新钥匙密文落盘。"""
    from app.security import is_encrypted
    c = make_client(tmp_path)
    login(c)
    # 未设口令：总览应有明文警告横幅
    page = c.get("/ui").text
    assert "私钥区未加密" in page and "AGENTDAC_SECRETS_PASSPHRASE" in page
    # 设口令 → 横幅消失，维护页显示已开启
    monkeypatch.setenv("AGENTDAC_SECRETS_PASSPHRASE", "ui-test-pass-1")
    page2 = c.get("/ui").text
    assert "私钥区未加密" not in page2
    maint = c.get("/ui/maintenance").text
    assert "已开启" in maint
    # 添加设备：broker_key 必须密文落盘，公钥区仍是明文
    csrf = csrf_of(c.get("/ui/devices").text)
    r = c.post("/ui/devices/add", data={"csrf": csrf, "template": "linux",
                                        "display": "加密主机", "name": "",
                                        "host": "192.168.1.60", "port": "22",
                                        "user": ""}, follow_redirects=False)
    assert r.status_code == 303
    dev_name = re.search(r"dev=([\w-]+)", r.headers["location"]).group(1)
    from app.ui import _secrets_dir, _pub_path
    keyp = _secrets_dir() / "devices" / dev_name / "broker_key"
    assert keyp.exists() and is_encrypted(keyp.read_bytes()), "设口令后新钥匙必须密文落盘"
    pubf = _pub_path(keyp)
    assert pubf.exists() and pubf.read_text().startswith("ssh-ed25519"), "公钥区保持明文"


def test_backup_export_keys_are_plaintext_inside_encrypted_archive(tmp_path, monkeypatch):
    """设口令环境导出含私钥备份：tar 内必须是明文（备份自身口令加密统一保护）。"""
    import io
    import tarfile
    from app.security import is_encrypted
    c = make_client(tmp_path)
    login(c)
    monkeypatch.setenv("AGENTDAC_SECRETS_PASSPHRASE", "ui-test-pass-2")
    csrf = csrf_of(c.get("/ui/maintenance").text)
    r = c.post("/ui/export", data={"csrf": csrf, "inc_keys": "on",
                                   "passphrase": "backup-pass-9",
                                   "confirm": "backup-pass-9"},
               follow_redirects=False)
    assert r.status_code == 303
    exports = sorted((_p for _p in (c.app.state.broker.data / "exports").glob("*.enc")),
                     key=lambda p: p.name)
    assert exports, "应生成 .enc 备份"
    from app.security import decrypt_blob
    blob = decrypt_blob(exports[-1].read_bytes(), "backup-pass-9")
    with tarfile.open(fileobj=io.BytesIO(blob)) as t:
        names = t.getnames()
        key_members = [n for n in names if n.startswith("keys/") and n != "keys/"]
        assert key_members, "备份应含私钥区文件"
        for n in key_members:
            inner = t.extractfile(n).read()
            assert not is_encrypted(inner), f"备份内 {n} 必须是明文（由备份口令统一加密）"


def test_backup_import_roundtrip_multipart(tmp_path, monkeypatch):
    """回归（v3.2.1 真实事故）：ui.py 未导入 UploadFile，悬空注解被 FastAPI 静默降级——
    文件上传端点永远收到 None 报「未选择文件」。此测试用真实 multipart 锁死
    导出→下载→全新实例导入 的全链路。"""
    from app.security import is_encrypted
    c1 = make_client(tmp_path)
    login(c1)
    csrf = csrf_of(c1.get("/ui/maintenance").text)
    r = c1.post("/ui/export", data={"csrf": csrf, "inc_keys": "on",
                                    "passphrase": "round-trip-1",
                                    "confirm": "round-trip-1"},
                follow_redirects=False)
    assert r.status_code == 303
    enc = sorted((tmp_path / "data" / "exports").glob("*.enc"))[-1].read_bytes()
    assert is_encrypted(enc)
    # 全新实例（独立三区）导入该备份
    monkeypatch.setenv("AGENTDAC_KEYS_DIR", str(tmp_path / "keys2"))
    monkeypatch.setenv("AGENTDAC_PUB_DIR", str(tmp_path / "pub2"))
    (tmp_path / "inst2").mkdir()
    c2 = make_client(tmp_path / "inst2")
    login(c2)
    csrf2 = csrf_of(c2.get("/ui/maintenance").text)
    r2 = c2.post("/ui/import",
                 data={"csrf": csrf2, "passphrase": "round-trip-1"},
                 files={"import_file": ("agentdac-backup.enc", enc,
                                        "application/octet-stream")},
                 follow_redirects=False)
    assert r2.status_code == 303
    # 导入成功 → 重定向带成功消息（导入会恢复源实例 admin_secret，旧会话失效，
    # 跟随重定向会落到登录页——这是正确的安全行为，故断言 303 位置而非渲染页）
    from urllib.parse import unquote
    assert "err=" not in r2.headers["location"], r2.headers["location"]
    assert "备份导入完成" in unquote(r2.headers["location"])
    assert (tmp_path / "keys2" / "admin_secret").exists()


def test_template_import_multipart(tmp_path):
    """回归（v3.2.1 同根因）：模板导入上传通道同样受悬空注解影响——用真实 multipart 锁死。"""
    c = make_client(tmp_path)
    login(c)
    tpl = {"template_id": "my-nas", "name": "我的 NAS", "icon": "💾",
           "desc": "社区分享模板", "family": "unraid",
           "ops": [{"op": "status", "label": "状态", "template": "uname -a",
                    "risk": "read"}]}
    csrf = csrf_of(c.get("/ui/devices").text)
    r = c.post("/ui/templates/import",
               data={"csrf": csrf},
               files={"import_file": ("my-nas.json",
                                      json.dumps(tpl, ensure_ascii=False).encode(),
                                      "application/json")},
               follow_redirects=False)
    assert r.status_code == 200, "合法模板上传应直达逐条审阅页"
    assert "逐条审阅" in r.text and "我的 NAS" in r.text


def test_all_route_annotations_resolve(tmp_path):
    """结构守卫（v3.2.1）：全路由注解必须可解析。
    `from __future__ import annotations` 下，未导入的名字（如 UploadFile）不会在
    定义时报错，而是被 FastAPI 静默降级为普通参数——端点照常注册、照常 200，
    只是文件永远为 None。这类静默断肢必须在此被拦截。"""
    import typing
    app = make_client(tmp_path).app
    bad = []
    for route in app.routes:
        endpoint = getattr(route, "endpoint", None)
        if endpoint is None:
            continue
        try:
            hints = typing.get_type_hints(endpoint)
        except Exception as e:
            bad.append(f"{getattr(route, 'path', '?')}: {type(e).__name__}: {str(e)[:80]}")
            continue
        # 注解解析成 None（悬空名字被吞掉的另一形态）同样视为事故
        for pname, ann in hints.items():
            if ann is type(None) and pname not in ("return",):
                bad.append(f"{getattr(route, 'path', '?')}.{pname}: 注解解析为 NoneType")
    assert not bad, f"存在悬空/异常注解: {bad}"
