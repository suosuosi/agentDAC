FROM python:3.12-slim

# OCI 标签：ghcr.io 包页自动回链仓库
LABEL org.opencontainers.image.title="agentDAC" \
      org.opencontainers.image.description="Server-side human-in-the-loop device gateway for AI agents (TOTP gate / time window / command policy, zero-credential agents, full audit)" \
      org.opencontainers.image.source=https://github.com/suosuosi/agentDAC \
      org.opencontainers.image.licenses=Apache-2.0

# 证书签发需要 ssh-keygen（openssh-client）；ssh-keygen 要求 uid 有 passwd 条目
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-client \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -u 99 -g 100 -M -d /data -s /usr/sbin/nologin broker \
    && mkdir -p /data /keys /pub && chown 99:100 /data /keys /pub && chmod 700 /data /keys && chmod 755 /pub

WORKDIR /app
COPY requirements.txt .
# PIP_INDEX：构建参数可换源（国内 NAS 构建可传 tsinghua；GitHub Actions 用默认官方源）
ARG PIP_INDEX=https://pypi.org/simple
RUN pip install --no-cache-dir -i "$PIP_INDEX" -r requirements.txt

COPY app ./app
# 构建上下文可能带 600 权限（Unraid shfs），统一放开读权限供运行 uid 使用
RUN chmod -R a+rX /app \
    && printf '%s\n' \
    'import ssl, sys, urllib.request' \
    'ctx = ssl._create_unverified_context()' \
    'ok = False' \
    'for scheme in ("http", "https"):' \
    '    try:' \
    '        r = urllib.request.urlopen(f"{scheme}://127.0.0.1:8929/healthz", timeout=4,' \
    '                                   context=None if scheme == "http" else ctx)' \
    '        ok = ok or r.status == 200' \
    '    except Exception:' \
    '        pass' \
    'sys.exit(0 if ok else 1)' > /app/healthcheck.py

ENV BROKER_DATA=/data
# 无 VOLUME：全容器内层存储（声明卷会让数据脱离容器生命周期，与备份/打捞模型相悖）
EXPOSE 8929

# 健康检查（HTTP/HTTPS 自适应，TLS 自签证书不校验）——Unraid/Portainer 直接显示运行状态
HEALTHCHECK --interval=30s --timeout=6s --start-period=15s --retries=3 \
  CMD ["python", "/app/healthcheck.py"]

# 进程以非 root 运行（uid 99 = Unraid nobody，三区目录属主在镜像内已预建）；
# 部署脚本如显式传 --user 99:100 结果一致
USER 99:100
CMD ["python", "-m", "app.main"]
