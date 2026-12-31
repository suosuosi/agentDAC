"""MCP Streamable HTTP 端点（/mcp）：AI 客户端自动发现工具，无需交接说明。

设计：
- 无状态 JSON 模式（POST JSON-RPC；GET 返回 405——符合无服务端流的规范形态）
- 认证：Authorization: Bearer <client token>，与 /v1 同一 client 注册表
- 动态工具：该助手被允许的每个启用操作 = 一个工具（人话说明 + 参数 Schema），
  另加 open_session / close_session / status 三个辅助工具
- 行为纪律经 initialize 的 instructions 字段自动下发
- 设备三道门在工具内执行：验证码开关 → 会话要求；黑名单/白名单模式 → 命令约束
"""
from __future__ import annotations

import json
import time

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response

from .config import verify_token_sha
from .ops import SelfProtectViolation
from .sessions import SessionError

PROTOCOL_VERSION = "2025-06-18"
MCP_SERVER_NAME = "agentdac"


def create_mcp_router(version: str = "3.2.2") -> APIRouter:
    router = APIRouter()

    def _client_from(request: Request):
        state = request.app.state.broker
        auth = request.headers.get("authorization", "")
        token = auth[7:] if auth.startswith("Bearer ") else None
        rec = verify_token_sha(
            [c for c in state.clients.all() if c.get("token_sha256")], token)
        if rec is None or not rec.get("enabled", False):
            return None
        return rec

    def _session_gate(state, client: dict, op, session_id: str):
        """三道门会话校验（与 REST /v1/exec 对齐）：
        验证码或有效期任一开启 → 必须持有效会话。返回 (session, 错误文本)。"""
        device = state.cfg.device(op.device)
        gated = device.totp_required or device.time_minutes is not None
        if not gated:
            return None, None
        need = "write" if op.risk == "write" else "read"
        try:
            session = state.sessions.get_for_client(session_id or "", client["name"])
        except SessionError as e:
            if device.totp_required:
                hint = (f"该设备开启了手机验证码：请向主人索取 6 位验证码后调用 "
                        f"open_session(device=\"{op.device}\", type=\"{need}\", totp=<6位码>)")
            else:
                hint = (f"该设备设置了 {device.time_minutes} 分钟有效期："
                        f"请调用 open_session(device=\"{op.device}\", type=\"{need}\") "
                        "免码开窗，窗口到期自动关闭")
            return None, (f"缺少有效操作窗口。{hint}，"
                          f"取得 session_id 后带上重试。({e.code})")
        if session["device"] != op.device:
            return None, (f"当前会话属于设备 {session['device']}，不能操作 {op.device}。"
                          "请为该设备另开会话。")
        if op.risk == "write" and session["type"] != "write":
            if device.totp_required:
                how = ("请向主人索取验证码后调用 "
                       f"open_session(device=\"{op.device}\", type=\"write\", totp=<6位码>)")
            else:
                how = (f"请调用 open_session(device=\"{op.device}\", type=\"write\") 免码开窗")
            return None, f"写操作需要 write 会话：{how}。"
        return session, None

    def _tools_for(state, client: dict) -> list[dict]:
        import fnmatch
        tools: list[dict] = [
            {"name": "open_session",
             "description": ("在一台设备上打开操作窗口。开启了手机验证码的设备需要向主人"
                             "索取 6 位验证码（totp 参数）；窗口时长由设备设置决定，到期自动失效。"
                             "type=read 只读窗口，type=write 可执行写操作。同一设备同时只有一个窗口。"),
             "inputSchema": {"type": "object",
                             "properties": {"device": {"type": "string",
                                                       "description": "设备名（见 status 工具）"},
                                            "type": {"type": "string",
                                                     "enum": ["read", "write"]},
                                            "totp": {"type": "string",
                                                     "description": "6 位手机验证码（设备要求时必填）"}},
                             "required": ["device", "type"]}},
            {"name": "close_session",
             "description": "主动关闭自己的操作窗口。",
             "inputSchema": {"type": "object",
                             "properties": {"session_id": {"type": "string"}},
                             "required": ["session_id"]}},
            {"name": "status",
             "description": "查看可见设备（含验证码/窗口/命令模式）、自己的活跃窗口与当日配额。",
             "inputSchema": {"type": "object", "properties": {}}},
        ]
        allowed_devices = client.get("devices", ["*"])
        scoped = {d.name: d for d in state.scoped_devices(client)}
        for o in state.catalog.all():
            if not o["enabled"] or o["device"] not in scoped:
                continue
            full = f'{o["device"]}/{o["name"]}'
            patterns = client.get("allowed_ops", ["*"])
            if not any(fnmatch.fnmatch(full, p) or fnmatch.fnmatch(o["name"], p)
                       for p in patterns):
                continue
            dev = scoped[o["device"]]
            desc = f"[{o['risk']}] {o['label']}（设备 {dev.display or dev.name}）"
            if o["desc"]:
                desc += f"：{o['desc']}"
            if o["raw"]:
                desc += "。自由命令：整条命令直接执行，受设备黑名单与保护规则约束。"
            if dev.totp_required or dev.time_minutes is not None:
                desc += ("。先 open_session 开窗（验证码设备需向主人索码，"
                         "仅有效期的设备免码），窗口到期自动关闭。")
            props: dict = {}
            required: list[str] = []
            for pname, pattern in (o["params"] or {}).items():
                if o["raw"] and pname == "cmd":
                    props["cmd"] = {"type": "string",
                                    "description": "完整命令行"}
                else:
                    props[pname] = {"type": "string",
                                    "description": f"须匹配白名单正则: {pattern}"}
                required.append(pname)
            # 三道门：验证码或有效期任一开启 → 执行必须带 session_id（与 REST 对齐）
            if dev.totp_required or dev.time_minutes is not None:
                props["session_id"] = {"type": "string",
                                       "description": "操作窗口 ID（先 open_session 取得）"}
                required.append("session_id")
            tools.append({"name": o["name"], "description": desc,
                          "inputSchema": {"type": "object", "properties": props,
                                          "required": required}})
        return tools

    def _instructions(state) -> str:
        return (
            "你是经由「智能体设备门禁」(agentDAC) 门控操作家庭设备的 AI 助手。"
            "纪律：①只调用工具列表中的操作，不自造命令；②写操作(risk=write)执行前先向主人复述并确认；"
            "③开启了验证码的设备，先向主人要 6 位码调用 open_session，绝不猜码（连错 5 次锁 10 分钟）；"
            "④窗口到期需重新要码；⑤禁止尝试绕过门禁直连设备。"
            "先调用 status 了解可用设备，再按工具说明干活。")

    async def _tool_call(state, client: dict, name: str, args: dict) -> dict:
        args = args or {}

        def ok(payload) -> dict:
            return {"content": [{"type": "text",
                                 "text": json.dumps(payload, ensure_ascii=False,
                                                    default=str)}],
                    "isError": False}

        def err(msg: str) -> dict:
            return {"content": [{"type": "text", "text": msg}], "isError": True}

        if name == "status":
            dev_view = [{"name": d.name, "display": d.display, "enabled": d.enabled,
                         "totp_required": d.totp_required,
                         "window_minutes": d.time_minutes,
                         "cmd_mode": d.cmd_mode}
                        for d in state.scoped_devices(client)]
            sessions = [s for s in state.sessions.all()
                        if s["client"] == client["name"]]
            return ok({"devices": dev_view, "sessions": sessions,
                       "quota_used_today": state.sessions.quota_used_today(
                           client["name"])})

        if name == "open_session":
            device = state.cfg.device(args.get("device", ""))
            if device is None or not device.enabled:
                return err("未知或已停用的设备。先调用 status 查看可用设备。")
            allowed = client.get("devices", ["*"])
            if "*" not in allowed and device.name not in allowed:
                return err("该设备不在你的授权范围内。")
            stype = args.get("type", "")
            if stype not in ("read", "write"):
                return err("type 必须是 read 或 write。")
            if device.totp_required:
                if state.verifier is None:
                    return err("网关尚未绑定验证码：请主人在管理面完成绑定。")
                code = str(args.get("totp") or "")
                if not code:
                    return err("该设备开启了手机验证码：请向主人索取 6 位验证码，"
                               "作为 totp 参数传入。")
                try:
                    state.verifier.verify(code)
                except Exception as e:
                    msg = getattr(e, "code", "验证码无效")
                    if msg == "locked":
                        return err(f"验证码已锁定，请 {state.verifier.retry_after} 秒后再试。")
                    return err(f"验证码不正确（{msg}）：请向主人重新索取，"
                               "连错 5 次会锁 10 分钟。")
            limit = int(state.cfg.quotas.get("sessions_per_day", 20))
            try:
                rec = state.sessions.create(client["name"], device.name, stype,
                                            device.window_ttl(), daily_limit=limit)
            except SessionError as e:
                if e.code == "session_exists":
                    return err("该设备已有活跃窗口：先 close_session 或等它到期。")
                return err("超出每日开窗配额。")
            state.audit.append({"event": "session_open", "client": client["name"],
                                "device": device.name, "type": stype,
                                "via": "mcp", "expires": rec["expires"]})
            return ok({"session_id": rec["session_id"], "device": device.name,
                       "type": rec["type"], "expires": rec["expires"]})

        if name == "close_session":
            sid = args.get("session_id", "")
            try:
                state.sessions.get_for_client(sid, client["name"])
            except SessionError as e:
                # 过期会话在 get 时已清尸——视为关闭成功（v3.2.2，与 /v1 对齐）
                if e.code == "session_expired":
                    return ok({"closed": True, "was_expired": True})
                return err(f"会话无效：{e.code}")
            state.sessions.close(sid)
            state.audit.append({"event": "session_close", "client": client["name"],
                                "session_id": sid, "reason": "manual", "via": "mcp"})
            return ok({"closed": True})

        # ---- per-op 工具 ----
        from .drivers import create_exec_driver
        op = state.catalog.get(name)
        if op is None:
            return err(f"未知工具: {name}")
        if not op.enabled:
            return err("该操作已被主人停用。")
        device = state.cfg.device(op.device)
        if device is None or not device.enabled:
            return err("设备已停用。")
        if op.raw and device.cmd_mode == "whitelist":
            return err("该设备处于白名单模式：自由命令不可用。")
        params = {k: v for k, v in args.items() if k != "session_id"}
        session, gate_err = _session_gate(state, client, op,
                                          str(args.get("session_id") or ""))
        if gate_err:
            return err(gate_err)
        try:
            state.clients.assert_can(client, op.device, op.name)
        except Exception as e:
            return err(f"无权执行：{str(e).split(':')[0]}")
        try:
            command = state.catalog.validate_and_render(op, params)
        except SelfProtectViolation as e:
            # 自保护拦截必须留痕（v3.2：此前静默返回不落审计）
            state.audit.append({"event": "exec_denied", "client": client["name"],
                                "op": op.name, "device": op.device,
                                "reason": "self_protect", "detail": str(e)[:200],
                                "via": "mcp"})
            return err("⛔ 自保护拦截：触及网关自身的命令一律拒绝，不予执行。")
        except ValueError as e:
            return err(f"参数不合法：{e}")
        if device.cmd_mode == "blacklist" and device.blacklist:
            hit = state.catalog.check_blacklist(command, device.blacklist)
            if hit:
                state.audit.append({"event": "exec_denied", "client": client["name"],
                                    "op": op.name, "device": op.device,
                                    "reason": "blacklisted", "rule": hit, "via": "mcp"})
                return err(f"⛔ 命令命中黑名单规则「{hit}」，已拒绝。")
        try:
            driver = create_exec_driver(device)
        except Exception as e:
            return err(f"设备驱动不可用：{e}")
        started = time.monotonic()
        try:
            result = driver.exec(command, timeout=10, max_bytes=256 * 1024)
        except Exception as e:
            state.audit.append({"event": "exec", "client": client["name"],
                                "op": op.name, "device": op.device,
                                "params": params, "error": str(e)[:200], "via": "mcp"})
            return err(f"设备执行失败：{e}")
        duration_ms = int((time.monotonic() - started) * 1000)
        state.audit.append({"event": "exec", "client": client["name"],
                            "session_id": str(args.get("session_id") or "-"),
                            "op": op.name, "device": op.device, "risk": op.risk,
                            "params": params, "rc": result["rc"],
                            "output_bytes": len(result["output"]),
                            "duration_ms": duration_ms, "via": "mcp"})
        return ok({"rc": result["rc"], "output": result["output"],
                   "stderr_tail": result.get("stderr_tail", ""),
                   "duration_ms": duration_ms})

    def _resp(id_, result) -> JSONResponse:
        return JSONResponse({"jsonrpc": "2.0", "id": id_, "result": result})

    def _err_resp(id_, code: int, message: str) -> JSONResponse:
        return JSONResponse({"jsonrpc": "2.0", "id": id_,
                             "error": {"code": code, "message": message}})

    @router.post("/mcp")
    async def mcp_post(request: Request):
        client = _client_from(request)
        if client is None:
            return JSONResponse({"jsonrpc": "2.0", "id": None,
                                 "error": {"code": -32001,
                                           "message": "unauthorized"}},
                                status_code=401)
        state = request.app.state.broker
        try:
            body = await request.json()
        except Exception:
            return _err_resp(None, -32700, "parse error")

        async def handle_one(msg: dict):
            if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
                return _err_resp(msg.get("id") if isinstance(msg, dict) else None,
                                 -32600, "invalid request")
            method = msg.get("method", "")
            id_ = msg.get("id")
            params = msg.get("params") or {}
            is_notification = id_ is None

            if method == "initialize":
                return _resp(id_, {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": MCP_SERVER_NAME, "version": version},
                    "instructions": _instructions(state)})
            if method == "notifications/initialized":
                return Response(status_code=202)
            if method == "ping":
                return _resp(id_, {})
            if method == "tools/list":
                return _resp(id_, {"tools": _tools_for(state, client)})
            if method == "tools/call":
                name = params.get("name", "")
                args = params.get("arguments") or {}
                try:
                    result = await _tool_call(state, client, name, args)
                except Exception as e:  # 工具内未预期异常：以 isError 返回，不 500
                    state.audit.append({"event": "mcp_tool_error",
                                        "client": client["name"],
                                        "tool": name, "error": str(e)[:200]})
                    result = {"content": [{"type": "text",
                                           "text": f"工具执行异常：{e}"}],
                              "isError": True}
                return _resp(id_, result)
            if is_notification:
                return Response(status_code=202)
            return _err_resp(id_, -32601, f"method not found: {method}")

        # 支持单消息与批量（数组）
        if isinstance(body, list):
            outs = []
            for m in body:
                r = await handle_one(m)
                if r.status_code != 202:
                    outs.append(json.loads(bytes(r.body).decode()))
            if not outs:
                return Response(status_code=202)
            return JSONResponse(outs)

        resp = await handle_one(body)
        return resp

    @router.get("/mcp")
    async def mcp_get():
        """无状态模式：不提供服务器→客户端流。"""
        return JSONResponse({"jsonrpc": "2.0", "id": None,
                             "error": {"code": -32001,
                                       "message": "SSE not supported (stateless mode)"}},
                            status_code=405)

    return router
