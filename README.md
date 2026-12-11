<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="brand/logo-dark.png">
    <img src="brand/logo-light.png" alt="NiuB WAF" height="88">
  </picture>
</p>

<p align="center">
  <b>NiuB WAF (NiuBWAF)</b> · 开源自托管 Web 应用防火墙<br>
  Go · Coraza v3 + OWASP CRS4 · 单二进制部署
</p>

<p align="center">
  <img alt="Go" src="https://img.shields.io/badge/Go-1.26+-00ADD8?logo=go&logoColor=white">
  <img alt="License" src="https://img.shields.io/badge/License-Apache--2.0-blue.svg">
  <img alt="Engine" src="https://img.shields.io/badge/Engine-Coraza%20v3%20%2B%20CRS4-orange">
  <img alt="Deploy" src="https://img.shields.io/badge/Deploy-single%20static%20binary-green">
</p>

## 简介

NiuB WAF 是一款以反向代理模式部署的**开源自托管 Web 应用防火墙**，用于保护 HTTP/HTTPS 网站和 API。

- **请求检测**：内嵌 OWASP CRS 4.25.2 LTS 和语义分析引擎（SQLi / XSS / RCE / 命令注入 / 扫描器特征）
- **CC 防护**：支持站点默认限额、按路径及方法配置的接口限流，以及 JS 人机验证
- **API 契约**：按站点导入 OpenAPI 3.0 / 3.1，查看接口清单，校验路径、方法、参数和请求体
- **反爬 Bot 防护**：结合 UA、Googlebot/Bingbot 来源验证与短窗口新路径访问行为，可按站点记录、拦截或触发人机验证
- **动态防护**：向页面植入混淆令牌，拦截无令牌的自动化写操作 / 重放 / CSRF
- **IP 治理**：黑白名单、IP 信誉库（攻击自动累积封禁、宽限与赦免）、IP 归属地
- **响应防护**：响应体信息泄露检测（SQL 报错、敏感路径回显等）
- **运营能力**：自定义规则引擎、告警通知、攻击日志检索与流式 CSV 导出、流量分析（客户端画像 / 地域与来源洞察）、安全态势（防护模块命中与攻击类型趋势）、实时安全大屏（全球攻击轨迹地图）、Prometheus `/metrics`
- **控制台权限与审计**：管理员、操作员和只读账号，支持带游标的 NDJSON 审计采集
- **多站点**：SNI 证书路由、多上游负载均衡与健康检查、故障自动切换
- **接入验收与请求诊断**：从实际入口验证 WAF 拦截和正常回源，按请求 ID 查询响应来源、处置结果及有效的请求体上限。[操作步骤](DEPLOY.md#接入验收与请求诊断)
- **工程特性**：纯 Go SQLite（CGO_ENABLED=0）、单一静态二进制、systemd / Docker 双部署、SQLite 自动备份、强制改密门禁、管理台 HTTPS-only

## Linux 一键安装

适用于 Linux x86_64 和 systemd。服务器有 `curl` 和 `sudo` 时，执行一行即可安装并启动：

```bash
curl -fsSL https://raw.githubusercontent.com/IT-luo/NiuBWAF/main/install.sh | sudo bash
```

国内也可使用 Gitee，版本信息、校验清单和安装包均从 Gitee 获取：

```bash
curl -fsSL https://gitee.com/dklwj/NiuBWAF/raw/main/install.sh | sudo bash -s -- --source gitee
```

安装使用所选平台的最新正式版，默认代理端口是 **80 / 443**，安装完成后可在浏览器打开 **`https://服务器IP:9443/`**。终端会直接显示登录地址、初始账号和初始密码。端口冲突、指定版本、镜像下载和 Windows 部署见 [部署指南](DEPLOY.md#linux-一键安装)。

已有 v1.5.1 的 Linux amd64 systemd 用户可用官方安装器过渡到 v1.5.3。完成过渡后，可在 **运行维护 → 程序更新** 检查并安装后续支持热升级的版本。[Linux 程序更新与过渡步骤](DEPLOY.md#linux-systemd-程序更新)

## 快速开始

第一次接入网站，可按部署文档完成站点添加、流量接入、防护验证和误拦截排查。[首次接入一个网站](DEPLOY.md#首次接入一个网站)

Linux x86_64 和 Windows x64 用户可以从 [GitHub Releases](https://github.com/IT-luo/NiuBWAF/releases) 下载对应平台的发布包和同一版本的 `SHA256SUMS`。以下使用支持 `-check-ports` 的 Linux 发布包，将文件名中的版本替换成实际版本。

如果发布页还没有支持 `-check-ports` 的二进制，可以用包含该功能的源码构建。 [源码构建步骤](DEPLOY.md#32-从源码编译)

```bash
package='niubwaf-<版本>-linux-amd64.tar.gz'
checksum=$(awk -v name="$package" '$2 == name {print}' SHA256SUMS)
test -n "$checksum" && printf '%s\n' "$checksum" | sha256sum -c - && tar -xzf "$package" && \
  sudo ./niubwaf -check-ports -proxy :80 -tls :443 -admin 127.0.0.1:9443
```

预检通过后，按部署文档安装并启动服务。端口占用时可调整参数后重试。Linux 上直接绑定低端口需要相应权限。 [systemd 安装](DEPLOY.md#5-systemd-部署推荐) · [Docker 安装](DEPLOY.md#6-docker-部署备选)

安装支持 `-log-storage` 的版本时，可在首次启动前选择日志存储。默认是 `file`（本地 NDJSON 文件），也可以选 `sqlite`（本地 SQLite）。[各平台配置方法](DEPLOY.md#日志存储方式)

首次打开 `https://127.0.0.1:9443`，使用启动日志中的随机初始密码登录并按提示修改。控制台默认只监听本机，远程管理可使用 SSH 隧道。首次接入建议先选择一个可测试的站点，再分别验证本机路由和外部入口。[首次启动与接入](DEPLOY.md#7-首次启动与初始化)

Windows x64 可解压运行原生 `niubwaf.exe`，Linux arm64 可从源码交叉编译。 [Windows 部署](DEPLOY.md#34-windows-x64-原生部署) · [Linux 与 Docker 部署](DEPLOY.md)

> 国内省市和运营商优先使用 ip2region，海外归属地使用 DB-IP Lite。可按部署文档安装离线数据文件。 [离线 IP 归属库](DEPLOY.md#24-离线-ip-归属库)

### 从已有版本升级

`v1.5.1` 正式发行附件上线后，已启用热升级的 Linux amd64 systemd 用户可用官方安装器将 `v1.5.0` 一次性过渡到 `v1.5.1`，保留现有数据。后续受支持的版本可在「运行维护 → 程序更新」确认升级，新进程通过健康检查后控制台自动刷新。Windows 和 Docker 按各自的部署流程更新。[Linux 程序更新与过渡步骤](DEPLOY.md#linux-systemd-程序更新)

支持在「运行维护 → 运行巡检」从官方源检查和安装 DB-IP Lite 与 ip2region 更新。数据通过校验后热加载。[离线 IP 归属库](DEPLOY.md#24-离线-ip-归属库)

## 界面预览

| 管理控制台 | 实时安全大屏 |
| --- | --- |
| ![管理控制台](docs/screenshots/dashboard.png) | ![实时安全大屏](docs/screenshots/live-screen.png) |

| 流量分析 | 安全态势 |
| --- | --- |
| ![流量分析](docs/screenshots/traffic-analysis.png) | ![安全态势](docs/screenshots/security-posture.png) |

## 微信体验交流群

欢迎正在试用 NiuB WAF 的朋友入群交流。无论是第一次接入站点，还是已经在用，都欢迎聊聊部署中卡住的步骤、界面用起来不顺手的地方，以及希望增加的功能。

群邀请二维码有效期已过。试用反馈和功能建议可通过下方 GitHub Issues 提交。

反馈问题时，带上 **NiuB WAF 版本、部署方式、复现步骤、预期结果和实际表现**。截图和日志请先隐去账号、令牌、域名等敏感信息。

也欢迎通过 [GitHub Issues](https://github.com/IT-luo/NiuBWAF/issues) 提交问题或功能建议，方便后续跟踪。

## 参与贡献

- **试用和反馈**可通过 [GitHub Issues](https://github.com/IT-luo/NiuBWAF/issues/new/choose) 提交问题或功能建议。
- **准备提交文档、测试或代码**请先看 [贡献指南](CONTRIBUTING.md)，或从 [新手任务](https://github.com/IT-luo/NiuBWAF/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) 开始。
- **报告安全问题**请走 [私密报告流程](SECURITY.md)。

## 项目结构

```
internal/
  engine/   Coraza v3 封装：CRS4 装载、语义引擎、完整请求体检查与送检上限
  proxy/    反向代理：站点路由、SNI、负载均衡、CC/人机验证、反爬 Bot、动态防护、响应检测
  api/      管理 API：站点/日志/规则/信誉/告警/设置/备份
  store/    纯 Go SQLite 持久层（WAL、连接池、自动备份）
  metrics/  Prometheus 指标
  web/      内嵌管理控制台与实时安全大屏
brand/      品牌资产（闪电盾徽标 SVG/PNG、明暗横版）
docs/       截图等文档资源
```

## 测试

```bash
go test ./...          # 单元与集成测试
```

仓库 `test/` 目录提供本机 HTTP 测试源站。报告性能时请注明版本、环境、请求类型、并发、测试时长和错误率。[容量测试与发布核对](DEPLOY.md#附录-d容量测试与发布核对)

## 许可

Apache-2.0。内嵌的 Coraza v3 与 OWASP CRS 规则集同为 Apache-2.0 许可。

本项目为独立从零实现，不基于任何现有 WAF 产品代码。

### 配置历史与在线情报

运行维护支持恢复历史配置并保留审计记录。实时 IP 情报页显示命中 Spamhaus DROP 的访问。ip2region 默认使用可校验的加速快照。

[配置发布与回滚](docs/runtime-config.md) · [部署指南](DEPLOY.md)
