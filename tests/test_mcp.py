"""MCP /mcp 端点测试：initialize / tools/list（动态+scope）/ tools/call 三道门。"""
import hashlib
import json

import pyotp
import pytest
from fastapi.testclient import TestClient

import app.drivers as drivers_mod
from app.main import create_app

SECRET = pyotp.random_base32()
TOKEN = "mcp-token-1"


class FakeExecDriver:
    def __init__(self, device, params):
        pass

    def exec(self, command, timeout=10, max_bytes=256 * 1024):
        return {"rc": 0, "output": f"OUT:{command}", "stderr_tail": ""}


@pytest.fixture
def client(tmp_path):
    yield make_client(tmp_path)


def make_client(tmp_path):
    drivers_mod.DRIVER_CLASSES["fake-exec"] = FakeExecDriver
    devices = [
        # 全关设备：验证码关 + 有效期关（None）→ 免码免窗直操
        {"name": "fake1", "host": "127.0.0.1", "driver": "fake-exec",
         "params": {"broker_key": "/k"}, "totp_required": False,
         "time_minutes": None},
        {"name": "fake2", "host": "127.0.0.1", "driver": "fake-exec",
         "params": {"broker_key": "/k"}, "totp_required": False,
         "cmd_mode": "blacklist", "blacklist": ["rm -rf"]},
        # 仅有效期设备：验证码关 + 有效期开 → 免码开窗、到点关（MCP 曾绕过此门）
        {"name": "fake3", "host": "127.0.0.1", "driver": "fake-exec",
         "params": {"broker_key": "/k"}, "totp_required": False,
         "time_minutes": 5},
    ]
    clients = [{"name": "mcp-agent",
                "token_sha256": hashlib.sha256(TOKEN.encode()).hexdigest(),
                "devices": ["fake1", "fake3"],
                "allowed_ops": ["fake1/*", "fake3/*"], "enabled": True}]
    ops = [
        {"name": "fake1_echo", "device": "fake1", "template": "echo {msg}",
         "risk": "read", "label": "回声", "desc": "输出一句话",
         "params": {"msg": "^[A-Za-z0-9 ]+$"}},
        {"name": "fake1_write", "device": "fake1", "template": "touch {p}",
         "risk": "write", "params": {"p": "^[A-Za-z0-9/._-]+$"}},
        {"name": "fake3_echo", "device": "fake3", "template": "echo {msg}",
         "risk": "read", "label": "回声", "params": {"msg": "^[A-Za-z0-9 ]+$"}},
        {"name": "fake2_raw", "device": "fake2", "template": "{cmd}",
         "raw": True, "risk": "write", "params": {"cmd": ""}},
    ]
    config = {
        "listen": "0.0.0.0:8929",
        "totp": {"enabled": True, "window": 30, "lockout": {"fails": 5, "seconds": 600}},
        "quotas": {"sessions_per_day": 20},
        "clients": clients, "ops": ops, "devices": devices,
    }
    data = tmp_path / "data"
    data.mkdir()
    (data / "totp.secret").write_text(SECRET + "\n", encoding="utf-8")
    (data / "config.json").write_text(json.dumps(config), encoding="utf-8")
    app = create_app(str(data), enable_reaper=False)
    return TestClient(app)


def bearer(tok=TOKEN):
    return {"Authorization": f"Bearer {tok}"}


def rpc(client, method, params=None, id_=1, headers=None, token=TOKEN):
    h = headers if headers is not None else bearer(token)
    r = client.post("/mcp", headers={**h, "Content-Type": "application/json"},
                    json={"jsonrpc": "2.0", "id": id_, "method": method,
                          "params": params or {}})
    return r


def call_tool(client, name, args, id_=99):
    r = rpc(client, "tools/call", {"name": name, "arguments": args}, id_=id_)
    assert r.status_code == 200
    return r.json()["result"]


def test_unauthorized(client):
    r = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1,
                                  "method": "tools/list"})
    assert r.status_code == 401


def test_get_not_supported(client):
    r = client.get("/mcp", headers=bearer())
    assert r.status_code == 405


def test_initialize_with_instructions(client):
    r = rpc(client, "initialize", {"capabilities": {}})
    assert r.status_code == 200
    result = r.json()["result"]
    assert result["serverInfo"]["name"] == "agentdac"
    assert "只调用工具列表中的操作" in result["instructions"]
    assert result["protocolVersion"] == "2025-06-18"


def test_tools_list_scoped_and_dynamic(client):
    r = rpc(client, "tools/list")
    names = {t["name"] for t in r.json()["result"]["tools"]}
    # scope 只含 fake1 → fake2 的工具不出现；辅助工具齐备
    assert {"open_session", "close_session", "status", "fake1_echo",
            "fake1_write"} <= names
    assert "fake2_raw" not in names
    # echo 工具 schema 带 label/desc/参数说明
    tools = {t["name"]: t for t in r.json()["result"]["tools"]}
    assert "回声" in tools["fake1_echo"]["description"]
    assert "session_id" not in tools["fake1_echo"]["inputSchema"]["required"]  # 全关设备免窗
    assert "session_id" in tools["fake3_echo"]["inputSchema"]["required"]  # 仅有效期设备必须带窗


def test_tool_echo_and_write(client):
    r = call_tool(client, "fake1_echo", {"msg": "hello mcp"})
    assert not r["isError"]
    payload = json.loads(r["content"][0]["text"])
    assert payload["output"] == "OUT:echo hello mcp"
    r2 = call_tool(client, "fake1_write", {"p": "/tmp/x"})
    assert not r2["isError"]


def test_tool_unknown_and_bad_params(client):
    r = call_tool(client, "nope", {})
    assert r["isError"]
    r2 = call_tool(client, "fake1_echo", {"msg": "bad; cmd"})
    assert r2["isError"] and "参数" in r2["content"][0]["text"]


def test_tool_totp_device_requires_session(tmp_path):
    """开验证码的设备：MCP 工具要求先 open_session（带 6 位码）。"""
    c = make_client(tmp_path)
    # 动态给 fake1 开验证码：直接改配置再热载
    drivers_mod.DRIVER_CLASSES["fake-exec"] = FakeExecDriver
    devices = [{"name": "fake1", "host": "127.0.0.1", "driver": "fake-exec",
                "params": {"broker_key": "/k"}, "totp_required": True}]
    clients = [{"name": "mcp-agent",
                "token_sha256": hashlib.sha256(TOKEN.encode()).hexdigest(),
                "devices": ["fake1"], "allowed_ops": ["*"], "enabled": True}]
    ops = [{"name": "fake1_echo", "device": "fake1", "template": "echo {msg}",
            "risk": "read", "params": {"msg": "^[A-Za-z0-9 ]+$"}}]
    config = {"listen": "0.0.0.0:8929",
              "totp": {"enabled": True, "window": 30,
                       "lockout": {"fails": 5, "seconds": 600}},
              "quotas": {"sessions_per_day": 20},
              "clients": clients, "ops": ops, "devices": devices}
    (c.app.state.broker.data / "config.json").write_text(json.dumps(config))
    c.app.state.broker.load()

    r = call_tool(c, "fake1_echo", {"msg": "x"})
    assert r["isError"] and "open_session" in r["content"][0]["text"]
    # 开窗（带码）
    code = pyotp.HOTP(SECRET).at(int(__import__("time").time() // 30))
    rs = call_tool(c, "open_session", {"device": "fake1", "type": "read",
                                       "totp": code})
    assert not rs["isError"]
    sid = json.loads(rs["content"][0]["text"])["session_id"]
    r2 = call_tool(c, "fake1_echo", {"msg": "y", "session_id": sid})
    assert not r2["isError"]
    payload = json.loads(r2["content"][0]["text"])
    assert payload["output"] == "OUT:echo y"


def test_time_gate_mcp_aligns_with_rest(client):
    """v3.1 回归：验证码关但有效期开的设备，MCP 与 REST 同样要求会话。
    此前 _session_gate 只看 totp_required，MCP 路径绕过了有效期门（无窗直操成功）。"""
    # 未开窗直接调用 → 拒绝并引导免码开窗
    res = call_tool(client, "fake3_echo", {"msg": "hi"})
    assert res["isError"]
    text = res["content"][0]["text"]
    assert "open_session" in text and "免码开窗" in text
    # 免码开窗（无需 totp 参数）→ 带窗口执行成功
    rs = call_tool(client, "open_session", {"device": "fake3", "type": "read"})
    assert not rs["isError"]
    sid = json.loads(rs["content"][0]["text"])["session_id"]
    r2 = call_tool(client, "fake3_echo", {"msg": "hi", "session_id": sid})
    assert not r2["isError"]
    assert json.loads(r2["content"][0]["text"])["output"] == "OUT:echo hi"


def test_status_tool_scoped(client):
    r = call_tool(client, "status", {})
    payload = json.loads(r["content"][0]["text"])
    names = [d["name"] for d in payload["devices"]]
    assert names == ["fake1", "fake3"]
    assert "fake2" not in names, "授权范围外的设备不得出现"

def test_self_protect_audited(client):
    """自保护拦截：MCP 路径同样拒绝且必须落审计（v3.2 补缺口——此前静默返回不留痕）。"""
    r = call_tool(client, "fake1_echo", {"msg": "rebuild agentdac"})
    assert r["isError"] and "自保护拦截" in r["content"][0]["text"]
    lines = client.get("/v1/audit?limit=50", headers=bearer()).json()["lines"]
    assert any(l.get("event") == "exec_denied" and l.get("reason") == "self_protect"
               and l.get("via") == "mcp" for l in lines), "自保护拒绝必须落 exec_denied 审计"
