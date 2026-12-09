# 程序升级 HTTPS 转发校验

此功能仅用于隔离的 Linux amd64 systemd 测试实例。使用包含此功能的更新器执行升级。配置文件存在即启用。定时任务、控制台发起的升级和 root 手动升级都读取同一份配置。`--check` 仍只检查发布版本。

1. 使用现有 NiuB WAF HTTPS 监听器，例如 `127.0.0.1:443`。启用专用站点 `upgrade-canary.test`，为该站点配置 SAN 包含 `upgrade-canary.test` 的测试证书。将唯一上游设为 `http://127.0.0.1:18081`。升级期间保持站点、证书和源站配置稳定。
2. 在 `127.0.0.1:18081` 提供 `/niubwaf-upgrade-canary.txt`。返回状态 `200`，正文恰好是 `niubwaf-canary-7a09e2` 加一个 LF，`Content-Length` 为 `22`。使用静态文件并关闭压缩。可在专用静态目录中用 `printf '%s\n' niubwaf-canary-7a09e2 > niubwaf-upgrade-canary.txt` 写入，再从该目录运行 `python3 -m http.server 18081 --bind 127.0.0.1` 作为测试源站。
3. 将测试 CA 的 PEM 证书放在 `/etc/niubwaf/program-update-canary-ca.pem`。把下面的 JSON 保存到 `/etc/niubwaf/program-update-canary.conf`。两份文件都必须是 root 持有的普通文件，建议设置为 `0600`。父目录必须由 root 持有，且组和其他用户不可写。路径不允许符号链接。

   ```json
   {
     "host": "upgrade-canary.test",
     "https_port": 443,
     "upstream_port": 18081,
     "token": "niubwaf-canary-7a09e2"
   }
   ```

4. 使用非默认 HTTPS 端口时，让 `https_port` 与 `NIUB_UPDATE_PROXY_HTTPS` 完全对应。例如端口为 `8443` 时，由 root 在 `/etc/niubwaf/program-update.conf` 设置 `NIUB_UPDATE_PROXY_HTTPS=https://127.0.0.1:8443`。手动执行升级时同样须为该进程设置 `NIUB_UPDATE_PROXY_HTTPS`。

升级器在切换前验证当前工作进程。旧工作进程退出且新工作进程通过原有健康检查后，升级器再次验证转发。探针直连 IPv4 环回监听器，以站点域名发送 TLS SNI 和 HTTP Host，对配置的 CA 验证证书和域名，并逐字节比对完整响应。切换前校验失败会终止本次升级。切换后校验到期仍失败会触发现有的二进制回滚。

删除 `/etc/niubwaf/program-update-canary.conf` 即关闭转发校验。