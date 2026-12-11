# Nakis 🍓

> **小窝在这里 →** [Telegram](https://t.me/nakis_proxy)

> **首个支持Nakis协议的客户端 →** [Sakurabox](https://github.com/xingmingname/SakuraBoxForAndroid/releases/tag/v1.0.3-beta.2)

> **singbox模块 →** [sing-nakis](https://github.com/n-yarvex/sing-nakis)

---

### 🧰 服务端一键脚本

```sh
curl -fsSL https://raw.githubusercontent.com/n-yarvex/nakis/main/nakis-install.sh -o nakis-install.sh && bash nakis-install.sh
```

---

### 🚀 三种传输

- `tcp`：原来的单隧道 + 连接池；UDP 自动切到 NUDP。
- `ws`：WebSocket（WSS）承载 tsumux，一条连接跑多路 TCP/UDP。
- `nudp`：原生数据报语义的 tsumux 传输，可选 `tls` 或 `enc`。

安全层 `enc` 只在 `nudp` 下可用；详细字段、帧格式、UDP 映射和版权声明见 [文档](docs/index.html)。

---

## 📚 文档在这里
https://nakis.nyarvex.top/
