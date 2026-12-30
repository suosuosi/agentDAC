import json
import pytest

from app.config import load_config, ConfigError


def write(tmp_path, config: dict) -> str:
    p = tmp_path / "config.json"
    p.write_text(json.dumps(config))
    return str(p)


def base_config(driver: str, params: dict) -> dict:
    return {
        "listen": "0.0.0.0:8929",
        "token_sha256": "a" * 64,
        "default_ttl_minutes": 15,
        "devices": [{"name": "dev1", "host": "192.168.1.10", "port": 22,
                     "user": "root", "driver": driver, "ttl_minutes": 15,
                     "params": params}],
    }


def test_valid_cert_config(tmp_path):
    cfg = load_config(write(tmp_path, base_config("cert", {
        "ca_key": "/data/ca/ca_key", "principals": ["root"]})))
    assert cfg.devices["dev1"].driver == "cert"
    # v1 迁移：旧顶层 token → default client
    assert cfg.clients[0]["name"] == "default"
    assert cfg.clients[0]["token_sha256"] == "a" * 64


def test_unknown_driver_loads_but_create_fails(tmp_path):
    """v2：config 不限制驱动名（测试可注册 mock），未知驱动在 create_driver 报错。"""
    cfg = load_config(write(tmp_path, base_config("magic", {})))
    assert cfg.devices["dev1"].driver == "magic"


def test_missing_param(tmp_path):
    with pytest.raises(ConfigError):
        load_config(write(tmp_path, base_config("key-inject", {"broker_key": "/x"})))


def test_bad_token_hash(tmp_path):
    cfg = base_config("cert", {"ca_key": "/x", "principals": ["root"]})
    cfg["token_sha256"] = "short"
    with pytest.raises(ConfigError):
        load_config(write(tmp_path, cfg))


def test_clients_v2_and_bad_hash(tmp_path):
    cfg_dict = {
        "listen": "0.0.0.0:8929",
        "clients": [
            {"name": "vm-agent", "token_sha256": "b" * 64,
             "devices": ["dev1"], "allowed_ops": ["dev1/*"]},
        ],
        "devices": [{"name": "dev1", "host": "192.168.1.10", "user": "root",
                     "driver": "ssh-exec",
                     "params": {"broker_key": "/x"}}],
    }
    cfg = load_config(write(tmp_path, cfg_dict))
    assert cfg.clients[0]["name"] == "vm-agent"
    assert "max_session_ttl" not in cfg.clients[0]  # v3 废弃 client 级窗口时长
    bad = dict(cfg_dict)
    bad["clients"] = [{"name": "x", "token_sha256": "zz"}]
    with pytest.raises(ConfigError):
        load_config(write(tmp_path, bad))


def test_device_three_gates_v3(tmp_path):
    """v3 三道门字段：默认值 + 自定义 + 校验。"""
    # 默认值：验证码开 / 时间 5 分钟 / 白名单
    cfg = load_config(write(tmp_path, base_config("ssh-exec", {"broker_key": "/x"})))
    d = cfg.devices["dev1"]
    assert d.totp_required is True and d.time_minutes == 5 and d.cmd_mode == "whitelist"
    # 自定义
    cfg2_dict = base_config("ssh-exec", {"broker_key": "/x"})
    cfg2_dict["devices"][0].update({"cmd_mode": "blacklist",
                                    "blacklist": [" rm -rf ", "", "mkfs"],
                                    "time_minutes": None, "totp_required": False})
    d2 = load_config(write(tmp_path, cfg2_dict)).devices["dev1"]
    assert d2.cmd_mode == "blacklist" and d2.blacklist == ("rm -rf", "mkfs")
    assert d2.time_minutes is None and d2.window_ttl() is None
    # 非法 cmd_mode
    bad = base_config("ssh-exec", {"broker_key": "/x"})
    bad["devices"][0]["cmd_mode"] = "everything"
    with pytest.raises(ConfigError):
        load_config(write(tmp_path, bad))
    # 非法 time_minutes
    bad2 = base_config("ssh-exec", {"broker_key": "/x"})
    bad2["devices"][0]["time_minutes"] = 0
    with pytest.raises(ConfigError):
        load_config(write(tmp_path, bad2))


def test_missing_file():
    with pytest.raises(ConfigError):
        load_config("/nonexistent/config.json")


def test_listen_host_not_shadowed_by_devices_loop(tmp_path):
    """回归测试（v1.1 评审发现）：devices 循环曾把 listen_host 遮蔽成
    最后一台设备（routeros=192.168.1.1）的地址，导致 uvicorn 绑定路由器 IP。"""
    cfg = load_config(write(tmp_path, {
        "listen": "0.0.0.0:8929",
        "token_sha256": "a" * 64,
        "default_ttl_minutes": 15,
        "devices": [
            {"name": "unraid", "host": "192.168.1.10", "user": "root",
             "driver": "cert",
             "params": {"ca_key": "/x", "principals": ["root"]}},
            {"name": "immortalwrt", "host": "192.168.1.20", "user": "root",
             "driver": "key-inject",
             "params": {"broker_key": "/x", "auth_keys_path": "/y"}},
            {"name": "routeros", "host": "192.168.1.1", "user": "broker",
             "driver": "temp-account",
             "params": {"broker_key": "/x", "temp_group": "full",
                        "temp_user_address": "192.168.1.0/24"}},
        ],
    }))
    assert cfg.listen_host == "0.0.0.0"      # 不被 routeros 的 host 遮蔽
    assert cfg.listen_port == 8929
    assert cfg.devices["routeros"].host == "192.168.1.1"  # 设备自身地址仍正确
