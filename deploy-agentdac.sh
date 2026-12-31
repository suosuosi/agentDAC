#!/usr/bin/env bash
# agentDAC 部署/升级脚本（在 Docker 宿主机上执行）
# 流程：构建 → 全量打捞旧容器三区数据（data/keys/pub，升级零丢失）
#      → create → 注入种子包 → start（零竞态）→ 健康检查 → 失败自动输出诊断
#
# 按你的环境修改下面的变量（或在执行时用环境变量覆盖），默认值均为占位。

set -e

SRC="${AGENTDAC_SRC:-/opt/agentdac-src}"         # 构建目录（含 Dockerfile 与 app/）
GW_PORT="${AGENTDAC_GW_PORT:-8929}"              # 网关端口
GW_BIND="${AGENTDAC_GW_BIND:-}"                  # 绑定的内网 IP（留空 = 绑定所有接口）
VER="${AGENTDAC_VERSION:-v3.2.2}"                # 镜像标签
NAME_NEW="${AGENTDAC_CONTAINER:-agentdac}"       # 容器名
# 旧容器名列表：升级时按顺序尝试打捞历史数据（按需增删）
OLD_NAMES="${AGENTDAC_OLD_CONTAINERS:-agentdac agentdoorman}"
PROXY="${AGENTDAC_BUILD_PROXY:-}"                # 构建期代理（可选，如 http://x.x.x.x:7890）
IMG="${AGENTDAC_IMAGE:-}"                        # 预构建镜像（如 ghcr.io/suosuosi/agentdac:latest）——设了跳过本地构建

echo "[1/6] 构建镜像 agentDAC $VER ..."
cd "$SRC"
BUILD_ARGS=()
if [ -n "$PROXY" ]; then
  BUILD_ARGS=(--build-arg "HTTP_PROXY=$PROXY" --build-arg "HTTPS_PROXY=$PROXY")
fi
if [ -n "$IMG" ]; then
  echo "  使用预构建镜像 $IMG"
  docker pull "$IMG"
  docker tag "$IMG" "agentdac:$VER"
elif ! docker build --progress=plain "${BUILD_ARGS[@]}" -t "agentdac:$VER" .; then
  echo "❌ 构建失败——把上面输出贴给 AI"; exit 1
fi

echo "[2/6] 打捞旧容器全部数据（data/keys/pub 三区，升级零丢失）..."
rm -rf /tmp/adac-salvage; mkdir -p /tmp/adac-salvage/data /tmp/adac-salvage/keys /tmp/adac-salvage/pub
for cn in $OLD_NAMES; do
  if docker ps -a --format '{{.Names}}' | grep -qx "$cn"; then
    docker cp "$cn:/data/." /tmp/adac-salvage/data/ 2>/dev/null
    docker cp "$cn:/keys/." /tmp/adac-salvage/keys/ 2>/dev/null
    docker cp "$cn:/pub/." /tmp/adac-salvage/pub/ 2>/dev/null
    # 只有真捞到内容才算命中（空壳失败容器跳过，继续找下一个）
    if [ -n "$(ls -A /tmp/adac-salvage/keys 2>/dev/null)" ] || \
       [ -n "$(ls -A /tmp/adac-salvage/data 2>/dev/null)" ] || \
       [ -n "$(ls -A /tmp/adac-salvage/pub 2>/dev/null)" ]; then
      tar -C /tmp/adac-salvage -czf "$SRC/keys-salvage.tar.gz" data keys pub 2>/dev/null
      echo "  已从 $cn 打捞 $(du -h "$SRC/keys-salvage.tar.gz" | cut -f1)"
      break
    fi
  fi
done
[ -f "$SRC/keys-salvage.tar.gz" ] || echo "  （无旧容器数据可打捞——全新安装）"

echo "[3/6] 重建容器（数据由打捞包自动恢复：密码/设备/agent/钥匙/验证码绑定）..."
# -v：连匿名卷一起删，避免孤儿卷残留旧配置
docker rm -fv $OLD_NAMES 2>/dev/null || true
BIND_OPT=""
[ -n "$GW_BIND" ] && BIND_OPT="${GW_BIND}:"
# AGENTDAC_SECRETS_PASSPHRASE：私钥区落盘加密口令（可选；设了=全区 AES-GCM 密文落盘）
docker create --name "$NAME_NEW" -p "${BIND_OPT}${GW_PORT}:${GW_PORT}" -e TZ=Asia/Shanghai \
  -e AGENTDAC_SECRETS_PASSPHRASE="${AGENTDAC_SECRETS_PASSPHRASE:-}" \
  --user 99:100 --restart unless-stopped \
  "agentdac:$VER" >/dev/null
if [ -f "$SRC/keys-salvage.tar.gz" ]; then
  cp "$SRC/keys-salvage.tar.gz" "$SRC/pre-upgrade-$(date +%Y%m%d-%H%M%S).tar.gz"
  docker cp "$SRC/keys-salvage.tar.gz" "$NAME_NEW":/tmp/agentdac-seed.tar && rm -f "$SRC/keys-salvage.tar.gz"
  echo "  升级前数据留底：$SRC/pre-upgrade-*.tar.gz（万一异常可用它回滚）"
fi
docker start "$NAME_NEW" >/dev/null

echo "[4/6] 体检（最多 30 秒）..."
HEALTH="${GW_BIND:-127.0.0.1}"
ok=""
for i in $(seq 1 15); do
  sleep 2
  if curl -s --max-time 3 "http://$HEALTH:$GW_PORT/healthz" 2>/dev/null | grep -q '"ok":true'; then ok=1; break; fi
done

echo; echo "════════════ 体检结果 ════════════"
if [ -n "$ok" ]; then
  echo "✅ agentDAC $VER 部署成功"
  curl -s --max-time 4 "http://$HEALTH:$GW_PORT/healthz"; echo
  curl -s --max-time 4 -o /dev/null -w "登录页: HTTP %{http_code} → http://$HEALTH:$GW_PORT/ui/login\n" "http://$HEALTH:$GW_PORT/ui/login"
  echo "[5/6] 完成。后台： http://$HEALTH:$GW_PORT/ui"
else
  echo "❌ 部署失败——以下是完整诊断，请全部贴给 AI："
  echo "──── 容器状态 ────"
  docker ps -a --format '{{.Names}} {{.Status}}' | grep -E "$NAME_NEW|$(echo $OLD_NAMES | tr ' ' '|')" || true
  echo "──── 启动日志（最近 80 行）────"
  docker logs --tail 80 "$NAME_NEW" 2>&1
  echo "──── 诊断结束 ────"
  exit 1
fi
