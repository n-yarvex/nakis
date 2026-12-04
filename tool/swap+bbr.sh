#!/usr/bin/env bash
# ============================================================
# 一键脚本：2G Swap 安装 + BBR 内核参数调优
# 用法：sudo bash install.sh
# ============================================================

# ---------- 权限检查 ----------
if [ "$(id -u)" -ne 0 ]; then
    echo "请以 root 权限运行：sudo bash $0" >&2
    exit 1
fi

# ============================================================
# 1. 2G Swap 安装
# ============================================================
SWAP_FILE=/swap

if [ ! -f "$SWAP_FILE" ] && ! swapon --show | grep -q "^${SWAP_FILE} "; then
    echo ">>> 正在创建 2G Swap ..."
    swapoff -a

    # fallocate 在 btrfs/zfs 等文件系统上可能不支持，失败则回退 dd
    if ! fallocate -l 2G "$SWAP_FILE" 2>/dev/null; then
        echo ">>> fallocate 不可用，改用 dd 创建 ..."
        dd if=/dev/zero of="$SWAP_FILE" bs=1M count=2048 status=progress
    fi

    chmod 600 "$SWAP_FILE"
    mkswap "$SWAP_FILE"
    swapon -p 100 "$SWAP_FILE"
else
    echo ">>> Swap 文件已存在或已启用，跳过创建"
fi

if ! grep -q "^${SWAP_FILE}[[:space:]]" /etc/fstab; then
    echo "${SWAP_FILE} swap swap defaults,pri=100 0 0" >> /etc/fstab
    echo ">>> 已写入 /etc/fstab"
else
    echo ">>> /etc/fstab 已存在 swap 条目，跳过"
fi

# ============================================================
# 2. BBR + 内核参数调优
# ============================================================
echo ">>> 写入 sysctl 配置 ..."

# 首次运行时备份原配置
if [ -f /etc/sysctl.conf ] && [ ! -f /etc/sysctl.conf.bak ]; then
    cp /etc/sysctl.conf /etc/sysctl.conf.bak
    echo ">>> 已备份原 /etc/sysctl.conf -> /etc/sysctl.conf.bak"
fi

cat > /etc/sysctl.conf << 'EOF'
fs.file-max                     = 6815744
net.ipv4.tcp_max_syn_backlog    = 8192
net.core.somaxconn              = 8192
net.ipv4.tcp_tw_reuse           = 1
net.ipv4.tcp_abort_on_overflow  = 1
net.core.default_qdisc          = fq
net.ipv4.tcp_congestion_control = bbr
net.ipv4.tcp_no_metrics_save    = 1
net.ipv4.tcp_ecn                = 0
net.ipv4.tcp_frto               = 0
net.ipv4.tcp_mtu_probing        = 0
net.ipv4.tcp_rfc1337            = 1
net.ipv4.tcp_sack               = 1
net.ipv4.tcp_fack               = 1
net.ipv4.tcp_window_scaling     = 1
net.ipv4.tcp_adv_win_scale      = 2
net.ipv4.tcp_moderate_rcvbuf    = 1
net.ipv4.tcp_fin_timeout        = 30
net.ipv4.tcp_rmem               = 4096 87380 67108864
net.ipv4.tcp_wmem               = 4096 65536 67108864
net.core.rmem_max               = 67108864
net.core.wmem_max               = 67108864
net.ipv4.udp_rmem_min           = 8192
net.ipv4.udp_wmem_min           = 8192
net.ipv4.ip_local_port_range    = 1024 65535
net.ipv4.tcp_timestamps         = 1
net.ipv4.conf.all.rp_filter     = 0
net.ipv4.conf.default.rp_filter = 0
net.ipv4.ip_forward             = 1
net.ipv6.conf.all.forwarding    = 1
net.ipv6.conf.default.forwarding= 1
net.ipv4.conf.all.route_localnet= 1
EOF

echo ">>> 应用内核参数 ..."
sysctl -p || true
sysctl --system || true

# ============================================================
# 3. 结果检查
# ============================================================
echo
echo "========== 执行结果 =========="
echo "Swap："
swapon --show
echo
echo "BBR / 拥塞控制："
sysctl net.ipv4.tcp_congestion_control
echo "qdisc："
sysctl net.core.default_qdisc
echo "=============================="