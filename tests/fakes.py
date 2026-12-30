"""驱动测试用的假 SSH 设备（内存态），模拟 Dropbear 文件与 RouterOS CLI 行为。"""
from __future__ import annotations


class FakeStream:
    def __init__(self, text: str = ""):
        self._text = text

    def read(self) -> bytes:
        return self._text.encode("utf-8")


class FakeChannel:
    def __init__(self, rc: int):
        self._rc = rc

    def recv_exit_status(self) -> int:
        return self._rc


class FakeSFTP:
    def __init__(self, files: dict[str, str]):
        self._files = files

    def open(self, path: str, mode: str = "r"):
        parent = self

        class FakeFile:
            def __enter__(self_inner):
                return self_inner

            def __exit__(self_inner, *a):
                return False

            def read(self_inner) -> bytes:
                return parent._files[path].encode("utf-8")

            def write(self_inner, text: str) -> int:
                parent._files[path] = text
                return len(text)

        return FakeFile()

    def close(self):
        pass


class FakeSSHClient:
    """KeyInject 用：内存态 authorized_keys 文件。"""

    def __init__(self, files: dict[str, str]):
        self.files = files
        self.commands: list[str] = []

    def set_missing_host_key_policy(self, policy):
        pass

    def connect(self, **kwargs):
        pass

    def close(self):
        pass

    def open_sftp(self):
        return FakeSFTP(self.files)


class FakeRouterOS:
    """TempAccount 用：内存态用户表 + 文件表，按前缀解析 RouterOS CLI。"""

    def __init__(self, users: dict[str, dict], files: dict[str, str]):
        self.users = users   # name -> {"group":..., "address":..., "keys":[...]}
        self.files = files
        self.commands: list[str] = []

    def set_missing_host_key_policy(self, policy):
        pass

    def connect(self, **kwargs):
        pass

    def close(self):
        pass

    def open_sftp(self):
        return FakeSFTP(self.files)

    def exec_command(self, cmd: str, timeout=None):
        self.commands.append(cmd)
        cmd = cmd.strip()
        rc, out, err = self._handle(cmd)
        o = FakeStream(out)
        o.channel = FakeChannel(rc)
        return FakeStream(""), o, FakeStream(err)

    def _handle(self, cmd: str) -> tuple[int, str, str]:
        if cmd == "/user print terse":
            lines = [f"{i} {name} {u['group']}"
                     for i, (name, u) in enumerate(self.users.items())]
            return 0, "\n".join(lines) + ("\n" if lines else ""), ""
        if cmd.startswith("/user add "):
            fields = dict(kv.split("=", 1) for kv in cmd.split()[2:] if "=" in kv)
            name = fields["name"]
            if name in self.users:
                return 0, "failure: entry already exists\n", ""
            self.users[name] = {"group": fields.get("group", ""),
                                "address": fields.get("address", ""),
                                "password": fields.get("password", ""),
                                "keys": []}
            return 0, "", ""
        if cmd.startswith("/user remove "):
            name = cmd.split()[-1]
            if name not in self.users:
                return 0, "failure: no such item\n", ""
            del self.users[name]
            return 0, "", ""
        if cmd.startswith("/user ssh-keys import"):
            fields = dict(kv.split("=", 1) for kv in cmd.split()[2:] if "=" in kv)
            fname = fields.get("public-key-file", "")
            user = fields.get("user", "")
            if user not in self.users:
                return 0, "failure: no such item\n", ""
            pub = self.files.get(fname, "")
            self.users[user].setdefault("keys", []).append(pub.strip())
            self.files.pop(fname, None)
            return 0, "", ""
        if cmd.startswith("/file remove "):
            name = cmd.split()[-1]
            self.files.pop(name, None)
            return 0, "", ""
        if cmd.startswith("/user set "):
            fields = dict(kv.split("=", 1) for kv in cmd.split()[2:] if "=" in kv)
            name = fields.get("name", "")
            if name not in self.users:
                return 0, "failure: no such item\n", ""
            self.users[name].update({k: v for k, v in fields.items() if k != "name"})
            return 0, "", ""
        return 0, "", ""
