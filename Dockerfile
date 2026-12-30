FROM python:3.12-slim

# 证书签发需要 ssh-keygen（openssh-client）；ssh-keygen 要求 uid 有 passwd 条目
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-client \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -u 99 -g 100 -M -d /data -s /usr/sbin/nologin broker \
    && mkdir -p /data /keys /pub && chown 99:100 /data /keys /pub && chmod 700 /data /keys && chmod 755 /pub

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -i https://pypi.tuna.tsinghua.edu.cn/simple -r requirements.txt

COPY app ./app
# 构建上下文可能带 600 权限（Unraid shfs），统一放开读权限供运行 uid 使用
RUN chmod -R a+rX /app

ENV BROKER_DATA=/data
# 无 VOLUME：全容器内层存储（声明卷会让数据脱离容器生命周期，与备份/打捞模型相悖）
EXPOSE 8929

# 进程以非 root 运行：部署时加 --user 99:100（三区目录属主在镜像内已预建）
CMD ["python", "-m", "app.main"]
