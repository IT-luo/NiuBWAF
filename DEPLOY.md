# NiuB WAF（NiuBWAF）部署文档

> 当前正式版：**v1.5.4**。 Linux AMD64 和 Windows x64 安装包及校验文件见 [GitHub Releases](https://github.com/IT-luo/NiuBWAF/releases/tag/v1.5.4) 或 [Gitee Releases](https://gitee.com/dklwj/NiuBWAF/releases/tag/v1.5.4)。Docker Hub 提供 `linux/amd64` 镜像 [v1.5.4](https://hub.docker.com/r/niubwaf/niubwaf/tags?name=v1.5.4)，也保留了 `v1.5.1`、`v1.5.2` 和 `v1.5.3`。

本指南覆盖系统安装、`v1.5.0` 过渡至 `v1.5.1`、控制台程序更新和 IP 离线库热切换。程序内置 Coraza v3.8.1 和 OWASP CRS 4.25.2 LTS，使用 Go 1.26.11 和 `CGO_ENABLED=0` 构建。使用预编译包时，以对应版本的发布说明和 `-h` 为准。[GitHub 发布页](https://github.com/IT-luo/NiuBWAF/releases) · [Gitee 发布页](https://gitee.com/dklwj/NiuBWAF/releases)

本地文件日志、各站点统计及证书删除、吊销和解绑适用于包含这些功能的构建。给现有服务配置 `-log-storage` 前，先用目标二进制的 `-h` 确认参数可用。使用旧版二进制时，沿用该版本的启动参数。

| 部署方式 | 交付范围 |
|---|---|
| Linux x86_64 + systemd | GitHub Release 提供 `linux-amd64` 包和 SHA-256 校验文件 |
| Linux arm64 + systemd | 可从版本标签构建，部署前在目标架构验证 |
| Windows x64 原生 | GitHub Release 提供 `windows-amd64` ZIP，解压为控制台程序，常驻托管需使用 Windows 服务包装器 |
| Docker Compose | Linux AMD64 可从 Docker Hub 拉取正式镜像。其他架构可从对应标签构建，部署前验证数据卷权限 |

---

## Linux 一键安装

用于尚未安装 NiuB WAF 的 Linux x86_64 systemd 主机。普通管理员使用 `sudo`。以 root 登录时可将命令中的 `sudo bash` 改为 `bash`。

```bash
curl -fsSL https://raw.githubusercontent.com/IT-luo/NiuBWAF/main/install.sh | sudo bash
```

安装器会从 GitHub 获取正式版和对应 SHA-256，检查端口后安装到 `/opt/niubwaf`，数据保存在 `/opt/niubwaf/data`。安装成功后，服务会启动并设置为开机启动。发现已有服务、安装目录或端口占用时会停止，现有服务与数据保持原样。

国内可从 [Gitee 发行版](https://gitee.com/dklwj/NiuBWAF/releases) 下载安装。脚本、正式版本信息、校验清单和安装包均从 Gitee 获取：

```bash
curl -fsSL https://gitee.com/dklwj/NiuBWAF/raw/main/install.sh | sudo bash -s -- --source gitee
```

自动查询最新正式版需要 `python3`。没有 `python3` 时，可追加 `--version v1.5.0` 直接安装指定版本。

- **访问管理台**。一键新装默认监听 `0.0.0.0:9443`。在自己的浏览器打开 `https://服务器IP:9443/`，使用终端显示的账号 `admin` 和初始密码登录，首次登录时修改密码。云服务器可使用公网 IP，内网部署使用客户端可达的内网 IP。请在防火墙或安全组中只向管理员来源开放 9443。
- **指定管理地址**。使用 `--admin-bind 服务器内网IP` 绑定指定网卡；使用 `--admin-bind 127.0.0.1` 仅监听本机。仅监听本机时可使用 `ssh -L 9443:127.0.0.1:9443 用户名@服务器IP` 转发后访问。
- **端口已占用**。可给脚本传入 `--http-port 8080 --https-port 8443 --admin-port 9443`：

  ```bash
  curl -fsSL https://raw.githubusercontent.com/IT-luo/NiuBWAF/main/install.sh | sudo bash -s -- --http-port 8080 --https-port 8443
  ```

- **先预检或指定版本**。传入 `--check-only` 仅下载、校验并检查端口，或用 `--version v1.5.0` 固定正式版。预检默认端口时可能需要 root。如果已部署可信下载镜像，可传入 `--mirror https://下载域名/releases`。镜像只替代安装包下载，校验值仍来自 GitHub。也可用 `--version v1.5.0 --package-url https://下载域名/路径/niubwaf-v1.5.0-linux-amd64.tar.gz` 指定该版本的完整 HTTPS 下载地址。镜像错误、超时或摘要不一致时，会回退到 GitHub。安装包下载因弱网中断时会尝试断点续传。
- **安装失败**。如果启动检查没有通过，先用 `sudo journalctl -u niubwaf.service -n 50 --no-pager` 查看原因。安装器会停止未通过检查的服务并保留文件供排查。已有实例按 [systemd 升级步骤](#56-升级已有-systemd-服务) 操作。

## 首次接入一个网站

登录后可在「运行维护 → 运行信息」查看 NiuB WAF 版本。也可运行 `./niubwaf -version`，Windows 使用 `.\niubwaf.exe -version`。自行构建时可用 `-ldflags '-X main.version=版本号'` 写入版本标识。Docker 构建可传 `--build-arg NIUBWAF_VERSION=版本号`。未指定版本号的源码构建显示为开发构建。

1. **准备两个地址。** 防护域名是访客打开的网站地址，例如 `www.example.com`。上游地址是 WAF 能访问的原网站服务，例如 `http://127.0.0.1:8081`。这个例子适用于网站服务与 WAF 同机、网站监听 8081 的情况。Docker 部署时可使用同一网络里的服务名。
2. **添加站点。** 打开管理控制台，进入「防护站点 → 添加站点」，填入防护域名和上游地址，选「平衡」，勾选「启用防护」，然后保存。平衡模式会按规则检查和拦截匹配的 Web 攻击。
3. **让访问经过 WAF。** 将业务域名的 DNS 或前置代理指向 WAF 的业务入口。使用 HTTPS 时，先给站点绑定覆盖该域名的证书。业务入口默认 HTTP 80、HTTPS 443。若改用其他端口，同步调整前置代理和防火墙。管理端口 9443 用于登录控制台。
4. **验证正常业务。** 用浏览器通过业务域名打开首页，测试登录、查询和上传等日常功能，再回到控制台检查「仪表盘」的请求量是否增加。流量未增加时，优先检查 DNS、前置代理、端口和上游地址。
5. **按需开启反爬。** 第一次将「反爬防护」设为「观察」。用日常浏览器和正常 API 客户端访问网站，在「攻击日志」筛选「Bot 防护」，核对记录。常用客户端确认无误报后可切换到「拦截」。这两种动作使用内置规则，可直接使用。

正常请求被拦截时，记下拦截页上的请求 ID，在「攻击日志 → 请求诊断」查看命中模块和规则。Bot 误报可先切回「观察」，普通攻击规则误报可在「规则调优」按命中的站点、路径和规则做精细豁免。首次部署可先保留人机验证、动态防护和严格反爬的初始设置。Turnstile 的配置见[高级人机验证](#人机验证与凭据隔离)。

## 首次登录手工验收清单

使用独立的测试数据目录，不要在已有站点或真实管理员数据上执行。以下示例仅绑定本机地址；端口被占用时换成其他空闲端口。

Bash 示例：

```bash
./niubwaf \
  -data ./.local-first-login \
  -proxy 127.0.0.1:18080 \
  -tls 127.0.0.1:18443 \
  -admin 127.0.0.1:19443
```

Windows PowerShell 示例（可直接复制）：

```powershell
.\niubwaf.exe -data .\.local-first-login -proxy 127.0.0.1:18080 -tls 127.0.0.1:18443 -admin 127.0.0.1:19443
```

首次启动时，终端会显示一次性的 `admin` 初始密码。不要把真实密码写入文档、截图或 Issue；测试账号也应使用独立的临时密码。

### 操作步骤与预期

1. **打开登录页。** 访问 `https://127.0.0.1:19443/`。自签名证书仅用于本机测试；核对地址后再继续。页面显示「登录控制台」，账号预填 `admin`，密码框可输入。
2. **首次登录。** 输入终端中的初始密码并选择「登录」。登录成功后不直接进入仪表盘，而是显示「修改默认密码」。
3. **强制改密。** 输入并确认新密码。新密码至少 8 位，且同时包含字母和数字；两次输入不一致时应停留在当前页并显示错误。提交成功后进入仪表盘，后续操作不再要求改密。
4. **退出。** 点击侧栏底部「退出登录」。页面返回登录页，密码框清空，受保护的仪表盘内容不再显示。
5. **重新登录。** 使用 `admin` 和刚设置的新密码登录。本次应直接进入仪表盘，不再出现强制改密页。
6. **检查约 1440 px 桌面视口。** 确认侧栏、主题选择、仪表盘和退出入口可见；页面没有被登录/改密卡片遮挡，控制台主体可正常滚动。
7. **检查约 390 px 窄屏视口。** 可使用浏览器设备模拟或缩窄窗口，重复打开登录页和强制改密页。确认账号、密码、新密码、确认密码输入框及主按钮完整可见，能够输入、滚动到提交位置并完成提交；页面本身不应出现横向溢出。仪表盘内的宽表格可在各自容器内横向滚动。

### 本次执行记录

- 执行日期：2026-12-05（Asia/Shanghai）。
- 源码版本：`main` 分支提交 `a5d1d10`；本地开发构建。
- 环境：macOS 27.2.1，Google Chrome `158.0.8127.108`，headless Chrome，视口为 `1440 × 1000` 和 `390 × 844`。
- 已执行：390 px 下首次登录、强制改密、进入仪表盘和退出；1440 px 下退出后使用新密码重新登录；最后在 390 px 下复查重新登录表单。
- 结果：上述流程全部成功，未出现浏览器 JavaScript 错误。390 px 下登录和改密控件左右边界分别为 49 px、341 px，输入框与按钮宽度均为 292 px；各阶段 `document.scrollWidth` 均等于视口宽度。
- 遇到的问题：首选的 `18080` 端口已被另一个本地进程占用，改用空闲端口后启动成功；这是本机端口冲突，与登录界面无关。未配置离线 IP 归属库时，启动日志会提示地理位置功能不可用，不影响首次登录。
- 截图来自全新的空数据目录，仅含合成测试环境，不含密码明文、真实站点、域名或攻击数据。

![390 px 视口下的首次登录强制改密表单](docs/screenshots/first-login-mobile.png)

![1440 px 视口下退出并使用新密码重新登录后的控制台](docs/screenshots/first-login-desktop.png)

---

## 1. 架构与端口速览

单二进制、单节点，默认单进程。Linux 启用二进制热升级时，同一二进制负责监听与工作进程。检测引擎（Coraza + CRS）、反向代理、管理 API 和控制台打包在一起。数据目录保存 SQLite 数据库、日志文件、证书、情报缓存和备份。

| 端口 | 默认监听 | 用途 | 是否必须对外 |
|---|---|---|---|
| 80 | `-proxy :80` | 防护代理 HTTP（业务流量入口） | 按实际入站协议开放给客户端或前置代理 |
| 443 | `-tls :443` | 防护代理 HTTPS（按站点 SNI 证书） | 按实际入站协议开放给客户端或前置代理 |
| 9443 | `-admin` | 管理控制台（**仅 HTTPS**） | 一键安装默认监听所有 IPv4 地址；直接运行默认仅环回。远程访问仅放行运维网段或使用 SSH 隧道 |

数据流：`客户端 → [可选前置 LB/CDN] → NiuBWAF(80/443) → 上游源站`。管理面与业务面端口分离，互不影响。

支持 `-check-ports` 的版本可在首次安装前尝试绑定三个实际监听地址。预检不初始化数据目录，发现占用、权限不足或地址无效时报告对应参数并返回非零退出码。修改 `-proxy`、`-tls` 或 `-admin` 后，用新地址重新预检。预检结束会释放端口，服务启动时会再次实际绑定。现有服务升级时沿用已有监听参数，变更监听地址时安排重启。

---

## 2. 部署前准备

### 2.1 硬件 / 系统

- Linux 单节点，使用 systemd 或 Docker Compose。先确认目标架构、访问路径与源站连通性。
- 试运行可以从 2 vCPU、2 GiB 内存起步，按真实请求体、上游时延和日志量压测调整。systemd 内存上限见 §5.3，测试方法见附录 D。
- 为 `data/` 中的日志、统计和备份预留磁盘空间。流量和保留时长决定实际占用，试运行期间观察增长量。
- 发布的静态二进制无需安装系统 SQLite 或 PCRE。

### 2.2 网络 / 防火墙
- 按实际部署开放业务监听端口。若由 CDN、负载均衡或 Nginx 回源，可在防火墙上仅允许对应的前置代理访问业务端口。
- 9443 供管理台使用。开放远程访问时，只放行运维或堡垒机网段。

### 2.3 证书准备

- **业务站点**可在控制台上传站点证书，或使用 DNS-01 签发并绑定托管证书。`-cert` 和 `-key` 设置代理默认使用的证书和私钥。详见 §9。
- **管理控制台**通过 `-admin-cert` 和 `-admin-key` 单独配置证书。正式运维使用证书覆盖的管理域名访问。
- **自签名证书**用于初次部署和测试。程序在缺少对应证书时生成 `data/default_cert.pem` 和 `data/admin_cert.pem`，浏览器访问时可能提示证书不受信任。

### 2.4 离线 IP 归属库

若该 Release 附带离线 IP 数据包，从同一 Release 下载数据包及 `SHA256SUMS`。数据包包含 ip2region IPv4、DB-IP Lite 国家、城市、ASN 库及许可说明。以下以 Linux systemd 为例，先按 §5.1 创建运行账号和数据目录，并用实际包名替换示例。命令会保留已有库文件。

```bash
set -e
package=niubwaf-offline-ip-data-2026-11.tar.gz
checksum=$(awk -v name="$package" '$2 == name {print}' SHA256SUMS)
test -n "$checksum"
printf '%s\n' "$checksum" | sha256sum -c -
sudo -u niubwaf tar -xzf - --skip-old-files -C /opt/niubwaf/data < "$package"
```

Windows 使用 `Get-FileHash -Algorithm SHA256 .\niubwaf-offline-ip-data-2026-11.tar.gz` 核对同名条目，解压后将库文件放到实际数据目录。Docker 部署将库文件放到数据卷。已有库如需更新，先备份旧文件。启动或重启后在「IP 信誉 → IP 情报源」核对加载状态。

- **ip2region（推荐）**：官方 `ip2region_v4.xdb`（旧名 `ip2region.xdb` 亦兼容）放到 `data/`，离线免费、无需注册；中国 IP 精确到省/市/运营商，仪表盘 Top 攻击 IP、攻击日志、情报页的城市展示优先用它。来源：github.com/lionsoul2014/ip2region 或 gitee.com/lionsoul/ip2region 的 `data/ip2region_v4.xdb`。
- 从 [DB-IP Lite](https://db-ip.com/db/lite.php) 下载国家、城市和可选 ASN 的 MMDB 文件，解压后按用途重命名为 `dbip-country-lite.mmdb`、`dbip-city-lite.mmdb` 和 `dbip-asn-lite.mmdb`，放到实际 `-data` 目录。国内省市和运营商可使用 `ip2region_v4.xdb`。更换后重启服务，在「IP 信誉 → IP 情报源」核对加载状态。升级会继续读取已有的兼容文件，新增文件名优先。DB-IP Lite 数据采用 [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)。
- 大屏默认通过网卡公网地址和云实例地域自动定位。若需用公网出口估算，可显式设置 `-screen-egress-location=true`。前两种方式不可用且本地城市库已加载时，该选项允许 WAF 请求 `https://api64.ipify.org/` 获取出口 IP，图例标为「公网出口归属地（估算）」。定位完成前，大屏仅显示攻击来源，取得有效坐标后再绘制轨迹终点。
- IDC / Tor 情报内置基线并自动在线刷新（缓存 `data/idc_cache.json`、`data/tor_cache.json`），无需手动放置。

#### IP 离线库更新与提前通知

新版本的 GeoIP 最大库龄默认 35 天，现有显式配置继续生效。地域库默认提前 5 天在「运行维护 → 运行巡检」提醒，设为 0 可关闭提前预警。要接收推送，在「安全设置」启用告警并配置企业微信、钉钉或通用 Webhook。地域库超龄和自动下载失败也使用这些通道。

默认在启动时及之后每 24 小时检查 DB-IP Lite 和 ip2region IPv4。管理员可在「运行维护 → 运行巡检」查看生效版本，并点击「检查 IP 离线库更新」立即检查。有可用新版时可点击「更新 IP 离线库」或「更新至 <月份>」。DB-IP Lite 按月份校验国家、城市和 ASN 三库，ip2region 按文件摘要校验。各自通过校验并加载后热切换，无需重启。单个来源失败时继续使用该来源的原库。

默认使用 DB-IP 和 ip2region 的官方 HTTPS 来源检查和安装更新，并按官方发布的摘要校验文件。使用自建 HTTPS 镜像安装时须配置签名清单和独立可信公钥。启动参数加 `-geo-auto-update`，或设置环境变量 `NIUBWAF_GEO_AUTO_UPDATE=on`，即可为两个来源启用自动安装。开关默认关闭。以下命令用于预下载 DB-IP Lite 并选择下次启动使用的版本，以 Linux systemd 为例。

```bash
set -e
sudo -u niubwaf /opt/niubwaf/niubwaf -data /opt/niubwaf/data \
  -geo-update-mirror https://updates.example.com/geo/ \
  -geo-update-public-key "$GEO_MIRROR_PUBLIC_KEY" -geo-download
sudo -u niubwaf /opt/niubwaf/niubwaf -data /opt/niubwaf/data -geo-activate 2026-12
sudo systemctl restart niubwaf
```

激活命令中的月份以下载结果为准。从未保存下载摘要的旧版升级时，先用新二进制执行一次 `-geo-download`，为当前上游发布版本补齐摘要，再选择该版本。回滚前关闭自动更新，避免启动时再次应用最新版。使用 `-geo-activate` 选择保留的已校验月份，或使用 `-geo-activate legacy` 选回主数据目录，然后重启。启用地域访问策略后，国家和城市库均不可用时服务会拒绝请求，并在「运行维护」提示缺库。Windows 用同样参数调用服务对应的二进制。Docker Compose 可在环境配置中启用自动更新，在容器内用 `/app/niubwaf -data /app/data` 加下载或激活参数。

**国内公共快照**。未配置签名地域库镜像时，ip2region 默认使用 goproxy.cn 固定快照，无需设置环境变量。加速源检查或下载失败时，尝试同一固定版本的 GitHub 文件，下载后仍校验长度和摘要。需要恢复 GitHub 官方源时，可设置 `NIUBWAF_XDB_SOURCE=github` 后重新启动。使用相同的巡检检查与更新按钮。检查仅读取固定版本 `.info`，安装时下载模块 ZIP 并校验整个归档和指定 XDB。DB-IP 仍走其官方来源。此设置与自建地域库镜像互斥。启用自动安装时，固定快照仅用于补齐缺库；已有不同版本的 XDB 时，需在巡检中手动确认切换。

2026-12-08 实测 [goproxy.cn 模块 ZIP](https://goproxy.cn/github.com/lionsoul2014/ip2region/@v/v3.18.0+incompatible.zip) 内的 `github.com/lionsoul2014/ip2region@v3.18.0+incompatible/data/ip2region_v4.xdb` 与[上游固定提交文件](https://raw.githubusercontent.com/lionsoul2014/ip2region/c1a1fc7d5941760db3f8431dc05c48cf7f0e30a1/data/ip2region_v4.xdb) 相同。文件为 IPv4 XDB v3，11,122,036 字节，SHA-256 为 `8e31bbdccb5bf21028af10592d4312ec975da0bffa108c0c5d862a12190f9ad3`。该代理的 v3.19.0 模块 ZIP 当时返回 404。需要更新的数据时，可自行发布经过核验的新快照到下述签名镜像。

内网镜像可用 `NIUBWAF_GEO_UPDATE_MIRROR` 或 `-geo-update-mirror` 指定 HTTPS 目录。目录需提供 `dbip.json`，其中 `month` 为 `YYYY-MM`，`sha256` 为以三个压缩包文件名为键、解压后 MMDB 的 SHA-256 为值的对象。压缩包与清单放在同一目录，例如国家库压缩包名为 `dbip-country-lite-2026-12.mmdb.gz`，城市和 ASN 分别使用 `city`、`asn`。

同一镜像也可提供 `ip2region_v4.xdb` 和 `ip2region.json`。清单须包含文件的 SHA-256 十六进制摘要 `sha256`、随版本递增的正整数 `sequence`，以及 RFC 3339 格式的 `expires_at`。在线安装需要为清单附上 `dbip.json.sig` 或 `ip2region.json.sig`，其中存放对原始 JSON 字节计算的 Ed25519 签名（标准 Base64）。先发布数据文件，再发布清单和签名。通过独立的部署配置将 32 字节 Ed25519 公钥的标准 Base64 值设置为 `NIUBWAF_GEO_UPDATE_PUBLIC_KEY` 或 `-geo-update-public-key`，私钥保存在签名环境中。

每种库保留当前版本和一个历史版本。预下载期间可以另有一个待激活版本。新下载的 DB-IP Lite 整套上限为 512 MiB，XDB 上限为 100 MiB。已选中的 DB-IP Lite 月份仅支持按原摘要修复，内容变更应使用新的发布月份。XDB 会拒绝过期清单、低于已接受记录的序号，以及同序号但摘要发生变化的清单。该记录在重启后仍生效。通过在线功能激活的 XDB 优先于数据目录下的手动安装文件。

---

## 3. 获取构建产物

### 3.1 下载发布包（Linux x86_64）

从 [GitHub Releases](https://github.com/IT-luo/NiuBWAF/releases) 下载支持 `-check-ports` 的 `niubwaf-<版本>-linux-amd64.tar.gz` 和同一版本的 `SHA256SUMS`。将示例中的版本替换为实际版本，在下载目录运行。成功时会报告压缩包 `OK`，并解压得到 `niubwaf`。

```bash
package='niubwaf-<版本>-linux-amd64.tar.gz'
checksum=$(awk -v name="$package" '$2 == name {print}' SHA256SUMS)
test -n "$checksum" && printf '%s\n' "$checksum" | sha256sum -c - && tar -xzf "$package"
```

### 3.2 从源码编译

进入包含目标改动的源码目录，用 Go 1.26.11 执行以下命令。使用指定标签或提交时，先确认它包含需要的功能。Windows PowerShell 可先用 `$env:CGO_ENABLED='0'`、`$env:GOOS='linux'` 和 `$env:GOARCH='amd64'` 设置环境变量，再执行其中的 `go build`。

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o niubwaf .
# arm64 目标：GOARCH=arm64
```

在构建机检查二进制架构、链接类型和版本信息。保留提交哈希，便于后续复现。

```bash
file niubwaf
go version -m niubwaf
git rev-parse HEAD
```

### 3.3 Docker 构建（备选）

Linux AMD64 可直接拉取 `niubwaf/niubwaf:v1.5.4`。需要自行构建时，使用目标版本的 `Dockerfile` 和 `docker-compose.yml`。按需将 IP 归属库放入运行时数据卷。[Docker 部署](#6-docker-部署备选)

### 3.4 Windows x64 原生部署

从发布页下载支持 `-check-ports` 的 Windows x64 发布包和同一版本的 `SHA256SUMS`。在下载目录的 PowerShell 中将 `$package` 改为实际文件名后执行。管理台默认仅绑定本机 HTTPS `9443`。

安装支持日志存储配置的版本时，先选择本地文件或 SQLite，再启动程序。[Windows 日志配置步骤](#windows-配置日志存储)

```powershell
$package = 'niubwaf-<版本>-windows-amd64.zip'
$expected = (Select-String -LiteralPath SHA256SUMS -Pattern ('^[0-9a-f]{64}  ' + [regex]::Escape($package) + '$')).Line -split '  '
if (-not $expected -or (Get-FileHash -LiteralPath $package -Algorithm SHA256).Hash -ne $expected[0]) {
    throw 'SHA-256 校验失败'
}
$packageDir = [IO.Path]::GetFileNameWithoutExtension($package)
Expand-Archive -LiteralPath $package -DestinationPath $packageDir
Set-Location -LiteralPath $packageDir
$listen = @('-proxy', ':80', '-tls', ':443', '-admin', '127.0.0.1:9443')
.\niubwaf.exe -check-ports @listen
if ($LASTEXITCODE -ne 0) { throw '端口预检失败，请调整监听地址后重试' }
.\niubwaf.exe @listen -data 'C:\NiuBWAF\data'
```

如需自行构建，在包含目标改动的仓库目录执行。

```powershell
$env:GOOS = 'windows'
$env:GOARCH = 'amd64'
$env:CGO_ENABLED = '0'
go build -trimpath -ldflags '-s -w' -o niubwaf.exe .
if ($LASTEXITCODE -ne 0) { throw '构建失败' }
$listen = @('-proxy', ':80', '-tls', ':443', '-admin', '127.0.0.1:9443')
.\niubwaf.exe -check-ports @listen
if ($LASTEXITCODE -ne 0) { throw '端口预检失败，请调整监听地址后重试' }
.\niubwaf.exe @listen -data 'C:\NiuBWAF\data'
```

使用专用 NTFS 数据目录，以实际运行账号启动。程序会为数据目录、受管 SQLite 文件、生成的私钥及备份检查或收紧 ACL，允许当前运行账号、SYSTEM 与 Administrators 访问。权限修复失败会中止启动，可由管理员为实际运行账号预配目录权限。通过启动参数引用的外部证书和私钥由部署者设置权限。

---

## 4. 目录布局

```
/opt/niubwaf/
├── niubwaf                 # 主程序（linux 静态二进制）
└── data/                   # -data 指向此处（默认 ./data）
    ├── niubwaf.db          # SQLite 主库（站点/统计/设置/信誉/规则…）
    ├── niubwaf.db-wal/-shm # WAL 伴生文件
    ├── logs/               # 文件模式下的攻击和审计日志
    │   ├── attack/         # 攻击日志 .ndjson
    │   └── audit/          # 审计日志 .ndjson
    ├── default_cert.pem / default_key.pem   # 代理默认自签名证书（自动生成）
    ├── admin_cert.pem / admin_key.pem       # 管理台自签名证书（自动生成）
    ├── dns-certificates.key                # DNS 凭据及 ACME 账号密钥的加密密钥
    ├── ip2region_v4.xdb                       # 可选，中国省市+运营商（推荐）
    ├── dbip-country-lite.mmdb / dbip-city-lite.mmdb / dbip-asn-lite.mmdb   # 可选，手动放置
    ├── geo-data/                           # 在线下载的地域库、激活与回退记录、XDB 已接受序号
    ├── idc_cache.json / tor_cache.json      # 情报缓存（自动）
    └── backups/                             # 自动备份（0700，保留 7 份）
```

`data/` 保存应用状态。部署时还要单独保管 systemd unit 或 Compose 配置、环境变量配置以及通过启动参数引用的外部证书文件。

启动时会检查专用数据目录及受管密钥、数据库和备份。Linux 会收紧本地目录和现有敏感文件权限。数据根目录及受管状态文件应使用实际文件和目录。

---

## 5. systemd 部署（推荐）

### 5.1 端口预检与创建运行目录

在已解压并校验新二进制的目录执行以下步骤。按实际需要调整监听地址，并将同一组地址写入下方 unit。端口预检成功后才会创建用户和安装目录。

```bash
sudo ./niubwaf -check-ports -proxy :80 -tls :443 -admin 127.0.0.1:9443 && (
  set -e
  id niubwaf >/dev/null 2>&1 || sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin niubwaf
  sudo install -d -m 0755 -o root -g root /opt/niubwaf
  sudo install -d -m 0700 -o niubwaf -g niubwaf /opt/niubwaf/data
  sudo install -m 0755 -o root -g root niubwaf /opt/niubwaf/niubwaf
)
```

### 5.2 准备可选离线库

按 §2.4 将需要的 IP 归属库放入 `/opt/niubwaf/data/`。以下 unit 为非 root 运行用户配置 `CAP_NET_BIND_SERVICE`，用于绑定默认业务端口 80 和 443。

### 5.3 systemd unit

新装时创建 `/etc/systemd/system/niubwaf.service`，在首次启动前将 `NIUBWAF_LOG_STORAGE` 设为 `file`（默认，NDJSON 文件）或 `sqlite`（SQLite 数据库）。已经有 unit 的机器按[已有服务升级步骤](#56-升级已有-systemd-服务)操作，保留原有数据路径和服务配置。

```ini
[Unit]
Description=NiuBWAF Web Application Firewall
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=niubwaf
Group=niubwaf
WorkingDirectory=/opt/niubwaf
Environment=NIUBWAF_LOG_STORAGE=file
ExecStart=/opt/niubwaf/niubwaf -proxy :80 -tls :443 -admin 127.0.0.1:9443 -data /opt/niubwaf/data
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
Restart=always
RestartSec=3
# 自愈与资源约束：崩溃 3s 拉起；内存软/硬上限防单请求大_body_ 撑爆主机
MemoryHigh=768M
MemoryMax=1G
LimitNOFILE=65535
# 安全加固（可选）
NoNewPrivileges=true
ProtectSystem=full
ReadWritePaths=/opt/niubwaf/data
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

> `MemoryMax=1G` 是整个服务的内存兜底，按压测结果调整。常规请求体上限由 `body_inspect_kb` 与 `body_scan_kb` 共同决定。大上传按站点和精确路径配置，详见附录 C。
> 使用正式证书时在 `ExecStart` 追加 `-cert /path/fullchain.pem -key /path/privkey.pem -admin-cert … -admin-key …`。

已有服务使用 `/app/niubwaf` 等其他路径时，同步核对 `WorkingDirectory`、`ExecStart` 中的二进制与 `-data` 路径，以及 `ReadWritePaths`。运行账号需要能写入数据目录。服务以非 root 账号运行且直接监听 `:443` 或 `:80` 时，可在 `[Service]` 段授予绑定低端口所需的能力。[systemd 能力配置](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#Capabilities)

```ini
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
```

### 5.4 启用并验证
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now niubwaf
systemctl status niubwaf            # active (running)
ss -ltn | grep -E ':(80|443|9443)[[:space:]]'  # 自定义端口时替换对应数字
journalctl -u niubwaf -f            # 观察启动日志：引擎就绪 / IP 归属库 / 情报源 / 备份
```

启动日志关键行（用于确认各子系统正常）：
- `攻击和审计日志存储: file` 或 `攻击和审计日志存储: sqlite`
- `引擎就绪（平衡/严格双模式）…`
- `GeoIP 已加载（…）` 或 `未找到 IP 归属库…`（后者=功能降级，非致命）
- `IP 情报源就绪（IDC CIDR n 条 / Tor 出口 n 个…）`
- `管理台使用自动生成的自签名证书…`（未配正式证书时）
- `数据库自动备份完成: backups/…`

---

### 5.5 Linux 二进制热升级

保存站点、证书或防护规则会在服务内重新加载配置。更换程序版本时，可用以下方式保留已建立的连接和控制台登录。

首次启用时，为 §5.3 的 unit 配置追加 `-hot-upgrade`，并设置重新加载命令。部署本功能前的旧进程需要一次常规重启。

```ini
[Service]
ExecStart=/opt/niubwaf/niubwaf -proxy :80 -tls :443 -admin 127.0.0.1:9443 -data /opt/niubwaf/data -hot-upgrade
ExecReload=/bin/kill -HUP $MAINPID
KillMode=mixed
TimeoutStopSec=20s
```

更新 unit 后运行 `sudo systemctl daemon-reload` 和 `sudo systemctl restart niubwaf`。如果使用 drop-in 覆盖 `ExecStart`，先加一行空的 `ExecStart=`，并保留原部署的监听、证书和数据参数。后续版本的更新流程如下。

```bash
# 在同一目录暂存已校验的新二进制，再原子替换路径。
sudo install -m 0755 -o root -g root ./niubwaf /opt/niubwaf/niubwaf.next
sudo mv -T /opt/niubwaf/niubwaf.next /opt/niubwaf/niubwaf
sudo systemctl reload niubwaf
sudo journalctl -u niubwaf -n 30 --no-pager
```

- 日志出现「已接管新连接」代表切换完成。新工作进程启动失败时，当前版本继续接收流量。回滚可以原子放回兼容的旧二进制，再执行 `reload`。
- 已建立的业务 HTTP/HTTPS、WebSocket 和 SSE 连接留在原工作进程，直到客户端或上游正常关闭。支持管理连接排空的旧工作进程退役时，会关闭管理监听上的连接，让控制台和大屏连到新工作进程。现有控制台登录可在该监听进程的后续工作进程中继续使用。
- 从 v1.4.0 首次更新且需要立即切走所有旧管理连接时，安排维护窗口做一次常规重启。退役行为由旧工作进程执行，v1.4.0 已建立的管理连接在热切换后可能仍留在旧进程。
- 旧进程在连接排空之前仍占用内存和连接资源。配置 systemd 的内存和文件描述符上限时，要给并行运行的多个版本留出余量。活跃连接可能持续数小时，跨版本持久状态需要兼容旧进程。
- 监听地址和启动参数属于启动配置，应安排常规重启。应用层尚未完成的人机验证和部分内存限流计数随工作进程管理。
- `systemctl restart`、停止服务、整台主机重启和容器重建会关闭原进程。Windows 原生运行默认采用常规重启流程。

### 5.6 升级已有 systemd 服务

首次升级到支持本地文件日志的版本，或需要切换日志存储方式时，使用本节的完整停启流程。旧进程停止并刷完日志后再启动新版。仅换二进制且日志设置一致时，已启用热升级的服务可按 §5.5 操作。

1. 执行 `sudo systemctl cat niubwaf` 核对实际的 `ExecStart`、运行账号和 `-data` 路径。若旧版依赖默认业务端口 8080/8443 且要保留原入口，在新版命令中显式填写 `-proxy :8080 -tls :8443`。如需改端口，在维护窗口停掉旧服务，再用新二进制和新地址做端口预检。下面使用 `/opt/niubwaf/niubwaf` 和 `/opt/niubwaf/data`，请按实际部署替换。
2. 选定新日志的存储方式。新日志要写入本地 `.ndjson` 文件就填 `file`，要继续写 SQLite 就填 `sqlite`。新版未配置时默认使用 `file`。

如果 `ExecStart` 没有 `-log-storage`，用 `sudo systemctl edit niubwaf` 添加下面的覆盖配置。已有 `-log-storage` 时，直接修改该参数，它优先于环境变量。通过 drop-in 覆盖 `ExecStart` 时先用空的 `ExecStart=` 清除原值，再填完整的启动命令，保留原有监听地址、证书和数据路径。

```ini
[Service]
Environment=NIUBWAF_LOG_STORAGE=file
```

在解压并校验新二进制的目录运行以下命令。停机期间备份旧二进制及整个数据目录，再原子替换二进制并启动服务。若当前版本已经支持日志存储，此次只切换存储方式，可以省去 `install` 和 `mv` 两条换包命令。

```bash
(
  set -eu
  sudo install -m 0755 -o root -g root ./niubwaf /opt/niubwaf/niubwaf.next
  sudo systemctl daemon-reload
  sudo install -d -m 0700 /var/backups/niubwaf
  backup=$(sudo mktemp -d /var/backups/niubwaf/upgrade.XXXXXX)
  printf '升级备份目录 %s\n' "$backup"
  sudo systemctl stop niubwaf
  sudo cp -a /opt/niubwaf/niubwaf /opt/niubwaf/data "$backup/"
  sudo mv -T /opt/niubwaf/niubwaf.next /opt/niubwaf/niubwaf
  sudo systemctl start niubwaf
)
```

```bash
sudo systemctl is-active niubwaf
sudo journalctl -u niubwaf -b --no-pager | grep -F '攻击和审计日志存储:' | tail -n 1
```

确认服务状态为 `active`，且启动日志显示选定的 `file` 或 `sqlite`。文件模式下，记录对应的事件后，可在原数据目录的 `logs/attack/` 和 `logs/audit/` 查到 `.ndjson` 文件。控制台可查询仍在保留期内的 SQLite 和文件历史记录。文件模式也会继续使用 `niubwaf.db` 保存站点、规则和流量统计。

### Linux AMD64 一键安装

从同一个 v1.5.4 发布页下载 `install.sh` 和 `SHA256SUMS`，在下载目录校验脚本后安装。示例将管理台限定在宿主机 IPv4 回环地址。

```bash
grep '  install.sh$' SHA256SUMS | sha256sum -c - &&
  sudo bash install.sh --source github --version v1.5.4 \
    --admin-bind 127.0.0.1 --admin-port 9443
```

使用 Gitee 附件时，将 `--source github` 改为 `--source gitee`。默认业务端口为 80 和 443；可用 `--http-port` 和 `--https-port` 改用其他空闲端口。脚本使用 `/opt/niubwaf` 和 `niubwaf.service`，已部署的同名实例请走对应升级流程。安装成功后用 `systemctl is-active niubwaf.service` 查看服务状态，并按脚本输出的地址与初始口令登录管理台。

## 6. Docker 部署（备选）

### 使用 Docker Hub 正式镜像

以下 Compose 配置适用于 Linux x86-64。保存为 `compose.yaml`，在空目录首次部署。管理台端口仅绑定宿主机环回地址，站点业务端口按实际网络环境开放。

```yaml
services:
  niubwaf:
    image: niubwaf/niubwaf:v1.5.4
    restart: unless-stopped
    ports:
      - "80:8080"
      - "443:8443"
      - "127.0.0.1:9443:9443"
    volumes:
      - niubwaf-data:/app/data

volumes:
  niubwaf-data:
```

```bash
docker compose pull niubwaf
docker compose up -d niubwaf
docker compose exec -T niubwaf /app/niubwaf -version
docker compose logs --tail=50 niubwaf
```

确认输出版本为 `v1.5.4`，浏览器访问 `https://127.0.0.1:9443/`。运维电脑可用 `ssh -N -L 9443:127.0.0.1:9443 用户@服务器` 建立隧道。首次登录使用日志中的初始管理员口令，并按提示修改。

已有 Compose 部署先备份数据，保留原 Compose 项目、卷、端口和证书挂载。改用 Docker Hub 镜像时，将服务的 `image` 设为所需正式标签，移除该服务的 `build` 配置，然后运行 `docker compose pull niubwaf` 和 `docker compose up -d niubwaf`。新版启动时可能迁移数据库，回滚前核对该版本的发布说明和备份。

### 从发布标签构建

镜像以非 root 用户 `niubwaf`（UID/GID 均为 `10001`）运行。默认将宿主机的 80 和 443 映射到容器内的 8080 和 8443。容器需能进入和写入 `/app/data`，直接挂载宿主机目录时也需预先设置相应权限。IP 离线库可在控制台检查和安装更新。主程序按镜像版本升级，控制台程序更新需要 Linux systemd 安装。

首次部署时，在项目目录的 `.env` 中按需设置 `NIUBWAF_LOG_STORAGE`。需要改宿主机端口时，设置 `NIUBWAF_HTTP_PORT`、`NIUBWAF_HTTPS_PORT` 或 `NIUBWAF_ADMIN_PORT`。下面的临时容器使用与正式服务相同的端口映射，预检成功后才启动服务。

```bash
docker compose build &&
  docker compose run --rm --service-ports --entrypoint /app/niubwaf niubwaf \
    -check-ports -proxy :8080 -tls :8443 -admin :9443 &&
  docker compose up -d
```

预检临时容器在宿主机发布同一组端口，然后在容器内检查监听。它直接执行二进制，跳过入口脚本和应用数据初始化。Compose 可能在此步骤创建项目网络和命名卷。

`docker-compose.yml` 要点：
- 默认宿主机 HTTP 80 映射到容器 8080，HTTPS 443 映射到容器 8443。站点开启 HTTP 跳转时使用配置的宿主机 HTTPS 端口。管理端口仅发布到主机环回地址 `127.0.0.1:9443`，远程运维可用 SSH 隧道。
- 容器使用 UID/GID 10001 的非 root 用户运行。新命名卷会继承镜像内 `/app/data` 的所有权；**从旧 root 容器升级已有命名卷，或挂载宿主机目录时**，需先由管理员执行 `chown -R 10001:10001` 使数据目录可写，再启动新版本。
- 命名卷 `niubwaf-data → /app/data` 持久化状态。
- 需要在线安装离线库时，在 Compose 环境中同时设置 `NIUBWAF_GEO_UPDATE_MIRROR` 和 `NIUBWAF_GEO_UPDATE_PUBLIC_KEY`。需要自动安装时再设置 `NIUBWAF_GEO_AUTO_UPDATE=on`，并重建容器使环境生效。镜像清单要求见 §2.4。
- 正式证书：取消注释 `./certs:/app/certs:ro` 与 `command:` 覆盖块，把 `-cert/-key/-admin-cert/-admin-key` 指向 `/app/certs/…`。
- 需要 IP 归属库 时把合法来源的数据文件放入运行时数据卷。当前构建将宿主机 `data/` 排除在镜像构建上下文之外。

需要在 Linux 容器内热升级时，可将同一架构的已校验二进制放在宿主机目录，通过只读目录挂载给容器。首次切换到此方式需要重建一次容器。将以下项合并到已有服务，保留原端口、证书和数据卷配置。

```yaml
entrypoint: ["/host-bin/niubwaf"]
command: ["-hot-upgrade", "-proxy", ":8080", "-tls", ":8443", "-admin", ":9443", "-data", "/app/data"]
volumes:
  - niubwaf-data:/app/data
  - /opt/niubwaf-bin:/host-bin:ro
```

后续通过宿主机在 `/opt/niubwaf-bin` 内原子替换 `niubwaf` 文件，再执行 `docker kill --signal HUP niubwaf`。目录挂载可见路径的新文件。若升级还涉及基础镜像、端口映射或环境变量，需按常规容器更新流程安排切换。

升级镜像时先备份现有数据卷。原先对外使用 8080/8443 的部署可在 `.env` 设置 `NIUBWAF_HTTP_PORT=8080` 和 `NIUBWAF_HTTPS_PORT=8443`，然后运行 `docker compose build && docker compose up -d`。保留原有项目和数据卷，数据库结构会在新版启动时迁移。只改日志方式时，使用 `docker compose up -d --force-recreate niubwaf` 让新环境变量生效，随后检查 `docker compose logs niubwaf` 中的实际存储方式。

---

## 7. 首次启动与初始化

1. 一键安装时，按终端提示打开 `https://服务器IP:9443/`。管理台仅监听环回时，在本机打开 `https://127.0.0.1:9443/`，或使用 `ssh -L 9443:127.0.0.1:9443 user@host` 转发。自签名证书会出现浏览器提示，生产请配正式证书（§9）。
2. **没有固定默认口令**。首次启动日志会显示一次随机初始密码（Docker 用 `docker compose logs niubwaf` 查看）；也可在首次启动前通过 `NIUBWAF_ADMIN_PASSWORD` 设置符合强度要求的初始密码。首次登录强制改密，改密后所有旧会话失效。新口令要求 ≥8 位且同时含字母和数字、≠旧口令，且不能重新使用历史默认口令 `admin123`。**请立即改为强口令并妥善保存（系统不存明文，仅 PBKDF2 哈希，无法找回）。** 存量库若仍使用 `admin123`，启动时会自动轮换：优先采用环境变量，否则生成并记录一次性随机初始密码。
3. 打开「防护站点」并添加站点。填写业务域名、WAF 能访问的源站地址和防护模式。域名指向 WAF 前，确保回源地址可直接到达源站，避免同一个公网域名解析后又回到 WAF。保存后配置会热加载。
4. 从 WAF 所在机器发一个普通请求验证本机路由。把 `app.example.test` 换成实际站点域名。若已开启 HTTP 跳转，也可改用业务 HTTPS 入口验证。

   ```bash
   curl -sSi -H 'Host: app.example.test' http://127.0.0.1/
   ```

5. 切换域名解析或端口转发后，从用户所在网络访问实际入口，检查证书、状态码和预期页面。外部及回源端口分别配置。例如公众访问 `:9020` 时，路由器的目标端口应指向 WAF 的 HTTPS 监听端口，再由 WAF 转发到源站。
6. 在支持接入验收的版本中，打开对应站点的「接入验收」。选择用户实际访问的协议、端口及可正常访问的 GET 路径，生成命令。要验证公网入口，请从站点所在局域网之外执行两条命令，回到控制台刷新结果。验收完成后核对 §8 的生产配置清单。

在「防护站点」启用「HTTP 自动跳转 HTTPS」后，跳转保留站点域名、路径和查询参数，默认使用 `-tls` 的监听端口。公网 HTTPS 端口与本地监听端口不同时，可用 `-public-https-port` 或 `NIUBWAF_PUBLIC_HTTPS_PORT` 指定公网端口。例如 `-tls :1443 -public-https-port 9020` 会跳转到 `https://app.example.test:9020/`。公网端口为 `443` 时省略 URL 中的端口。Compose 自动使用 `NIUBWAF_HTTPS_PORT` 对应的宿主机端口。

控制台写操作自动携带 CSRF 令牌。API 客户端先调用 `GET /api/csrf`，再为写请求添加 `X-NiuB-CSRF` 请求头。

接口限流在「自定义规则」中配置。选定站点，加入路径和请求方法条件，选择「接口限流（429）」并填写每秒请求数与突发容量。生效规则按优先级选择第一个匹配项，额度按客户端 IP、站点和规则分别计算。其他请求继续使用站点 CC 限额。通过管理 API 配置时，使用 `action: "rate_limit"`，`action_param` 填每秒速率或用逗号分隔的速率与突发容量。

「运行维护」显示实际加载的 CRS 版本、IP 归属库状态、巡检、备份和配置导入导出。Prometheus 可用 `niubwaf_rate_limited_total` 区分站点及接口限流，用 `niubwaf_upstream_queue_requests` 和 `niubwaf_upstream_queue_duration_seconds` 查看上游排队，用 `niubwaf_upstream_timeouts_total` 和 `niubwaf_overload_rejections_total` 区分超时与过载拒绝。

### 接入验收与请求诊断

- **已配置**表示站点启用。**已收到流量**表示该节点看到了发往此站点的请求。**入口已验收**表示两条验收请求均满足预期，普通请求经过现有防护流程并获得源站成功响应或重定向，验收拦截请求由 WAF 返回 `403`。
- 验收命令有效期为 5 分钟，两条命令各可使用一次。测试标记只用于当前节点和目标站点，验收拦截不会进入攻击排行榜。验证后可以用结果中的请求 ID 查处理过程。选择的执行位置由操作者提供，界面会标明内网或外部网络。两次请求都未到达时，核对 DNS、证书、端口转发和前置代理是否保留验证请求头。验收结果在本节点内存中最多保留 24 小时。
- 验收按节点实际收到的协议和 Host 端口匹配。端口转发应保留 Host 中的公网端口。若前置代理终止 TLS 并以 HTTP 转发请求，节点可以显示收到了业务流量，但无法按 HTTPS 入口完成这项验收。
- 在「攻击日志 → 请求诊断」输入拦截页或 `X-NiuB-WAF-Req-ID` 响应头中的请求 ID。可以区分 WAF 拦截、回源失败以及源站返回错误。`413` 会尽可能显示记录到的大小、检测上限和配置来源。客户端声明长度与实际读取长度分别标注。
- 近期诊断在当前节点按数量和时间保留，最长 15 分钟。重启或近期记录过期后，可在仍保留的攻击日志中按请求 ID 查找站点、动作和规则等字段。支持文件日志的构建会同时查找本地日志和 SQLite 历史。诊断结果仅展示处理过程、规则和状态等字段。

### 响应检测覆盖

启用站点的「响应内容检测」后，WAF 检查响应头，并在扫描上限内检查支持类型的 HTTP 正文，支持原始和 gzip 编码。超过上限时只检查正文前缀。流式响应、协议升级、分段下载和其他内容类型或编码只检查响应头。整体覆盖及失败原因可在「运行维护」和 Prometheus 的 `niubwaf_response_inspection_total` 中查看。

每个 WAF 工作进程为响应正文检测和动态 HTML 注入共享 64 MiB 缓冲预算。预算不足时返回 `503` 和 `Retry-After: 1`，可通过 `niubwaf_overload_rejections_total` 的 `reason="response_budget"` 观察。SSE、协议升级和分段响应仍可沿用流式转发路径。热升级期间，每个工作进程各自计算预算。

### API 契约

打开「防护站点 → API 契约」，上传 JSON 或 YAML 格式的 OpenAPI 3.0 / 3.1 文件，并设置校验的路径范围。文档中的路径使用 WAF 收到的完整路径，服务器地址只作为文档信息。契约使用单文件，内部引用可用。先选择「仅记录」，检查日志中的「API 契约」事件，再按站点打开拒绝模式。API 身份认证仍由站点或源站执行。

### 账号与审计采集

原有 `admin` 账号继续可用。管理员可新建独立账号并分配管理员、操作员或只读角色。操作员可维护规则、豁免、名单和 API 契约。临时密码首次登录需要修改，停用或重置账号会撤销其旧会话。

在「运行维护 → 审计日志采集」设置专用令牌。采集器携带 `Authorization: Bearer <令牌>` 拉取 `GET /audit/events?after_id=0&limit=200`。每行是一条 JSON 事件，收到一批后保存响应头 `X-NiuB-Audit-Next-ID` 并作为下一次的 `after_id`。采集间隔应保证在本地审计轮转前读取记录。

### 日志存储方式

安装时先选择攻击和审计日志的存储方式。直接运行二进制可在启动命令末尾添加 `-log-storage file` 或 `-log-storage sqlite`。systemd、Windows 服务包装器和 Docker Compose 也可通过环境变量 `NIUBWAF_LOG_STORAGE` 设置。参数优先于环境变量，默认 `file`。可运行 `niubwaf -h` 检查所安装版本是否支持 `-log-storage`，并在首次启动日志中查看实际生效的方式。

- **`file`**：分别追加到 `-data` 下的 `logs/attack/*.ndjson` 和 `logs/audit/*.ndjson`，每行一条 JSON。攻击日志走独立的异步批量写入队列。文件按小时或大小轮转。攻击日志受保留天数和 512 MiB 配额约束，审计日志独立按 64 MiB 配额轮转。采集器应跟踪新文件，文件日志需独立于 SQLite 备份保存。
- **`sqlite`**：攻击和审计日志写入本地 `niubwaf.db`，沿用原有数据库查询和清理方式。

切换存储方式后，新日志写入选定位置，控制台仍能查询两边保留的历史，审计采集继续使用已有 `after_id` 游标。首次从旧版本升级到文件模式时，以及以后切换模式时，请完整重启 WAF 进程，让旧进程先停止写入。历史文件与数据库记录各自受保留策略约束。

#### Linux 配置日志存储

**使用 systemd 安装。** 按 [systemd 部署](#5-systemd-部署推荐) 创建运行账号、数据目录和服务。首次启动前，在 `niubwaf.service` 的 `[Service]` 段选择下列一项，示例数据目录为 `/opt/niubwaf/data`。

```ini
Environment=NIUBWAF_LOG_STORAGE=file
```

如需 SQLite，把 `file` 改为 `sqlite`。随后加载并启动服务。

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now niubwaf
sudo journalctl -u niubwaf -b --no-pager | grep -F '攻击和审计日志存储:' | tail -n 1
```

已有服务更换版本或存储方式时，按[已有服务升级步骤](#56-升级已有-systemd-服务)备份、停启并验证。

**从终端直接启动。** 在解压后的目录中，用对数据目录有写权限的运行账号执行。把 `file` 换成 `sqlite` 即可选择数据库。

```bash
./niubwaf -data /opt/niubwaf/data -log-storage file
```

文件模式下，攻击日志和审计日志分别出现在 `/opt/niubwaf/data/logs/attack/` 和 `/opt/niubwaf/data/logs/audit/`。对应事件写入后，可运行 `ls -l /opt/niubwaf/data/logs/attack/ /opt/niubwaf/data/logs/audit/` 查看 `.ndjson` 文件。SQLite 模式下，两类日志写入 `/opt/niubwaf/data/niubwaf.db`。两种模式都可从控制台查看新事件。

#### Windows 配置日志存储

**从 PowerShell 启动。** 按 [Windows 原生部署](#34-windows-x64-原生部署) 解压发布包，在 `niubwaf.exe` 所在目录打开 PowerShell。首次运行前，把 `$logStorage` 设为 `file`（本地文件）或 `sqlite`（本地数据库）。

```powershell
$logStorage = 'file'
$dataDir = 'C:\NiuBWAF\data'
.\niubwaf.exe -data $dataDir -log-storage $logStorage
```

也可在同一个 PowerShell 窗口先运行 `$env:NIUBWAF_LOG_STORAGE = 'sqlite'`，再用省去 `-log-storage` 的启动命令。这个环境变量随该窗口启动的子进程继承。前台运行时，如需换存储方式，按 `Ctrl+C` 等待 WAF 退出，修改所选值后再启动。

**通过 Windows 服务运行。** 在已安装的服务包装器中，保留现有运行账号和服务参数，在 `niubwaf.exe` 的启动参数末尾加入 `-log-storage file` 或 `-log-storage sqlite`。例如，数据目录为 `C:\NiuBWAF\data` 的文件模式可使用 `-data "C:\NiuBWAF\data" -log-storage file`。如果包装器支持配置服务环境，也可填写 `NIUBWAF_LOG_STORAGE=file` 或 `NIUBWAF_LOG_STORAGE=sqlite`。运行账号需要能写入数据目录。修改现有服务后，在管理员 PowerShell 中按实际服务名重启。

```powershell
Restart-Service -Name 'NiuBWAF'
Get-Service -Name 'NiuBWAF'
```

启动后，在 PowerShell 输出或服务包装器收集的进程日志中确认 `攻击和审计日志存储: file` 或 `攻击和审计日志存储: sqlite`。文件模式下，产生对应事件后可用以下命令确认落盘。

```powershell
Get-ChildItem -LiteralPath 'C:\NiuBWAF\data\logs\attack','C:\NiuBWAF\data\logs\audit' -File -Filter '*.ndjson'
```

SQLite 模式下，两类日志写入 `C:\NiuBWAF\data\niubwaf.db`。WAF 在文件模式下也使用这个数据库保存站点、规则和统计，因此确认日志存储方式时以启动输出和相应的新事件为准。

### Bot 来源与行为

在「安全设置 → Bot 来源和行为」启用 Googlebot、Bingbot 网段校验。WAF 在后台更新官方网段，有可用数据后按请求的实际客户端 IP 验证。可为启用了 Bot 防护的站点设置同一客户端 10 秒内允许访问的新路径数。重复访问同一路径只计一次，设为 0 时关闭行为判定。

---

## 8. 生产环境必做配置清单

| # | 配置项 | 位置 | 生产建议 | 说明 |
|---|---|---|---|---|
| 1 | 管理口令 | 首次登录强制 | 随机初始口令 + 强口令 | 无固定默认口令；改密撤销全部旧会话 |
| 2 | 管理台证书 | `-admin-cert/-admin-key` | 正式证书 | 否则自签名浏览器告警 |
| 3 | 代理证书 | `-cert/-key` 或控制台站点证书 或 DNS-01 托管证书 | 正式证书 | 按站点 SNI |
| 4 | `trusted_proxies` | 安全设置 | **留空**（默认忽略转发头）或仅填真实前置代理的 IP/CIDR | 公网入口必须清理客户端自带的身份头，并从连接来源重建可信转发头 |
| 5 | `log_retention_days` | 安全设置→日志保留 | 按合规（默认 30） | 6h 清理一次 |
| 6 | `semantic_mode` | 安全设置 | 先 `observe` 观察误报，再 `block` | 抗混淆语义引擎 |
| 7 | 信誉自动拉黑 | 安全设置（默认 on，阈值 30/24h） | 保持 on；重要业务 IP 加白名单 | 白名单优先；解封赦免一个窗口 |
| 8 | 动态防护 | 站点编辑→动态防护 | 默认 off；先 `observe` 再 `block` | 仅门禁写操作；GET/HEAD 豁免 |
| 9 | 告警通知 | 安全设置→告警 | 默认 off；按需接 webhook/钉钉/企微 | 阈值 50/60s/冷却 300s 起 |
| 10 | `metrics_token` | 安全设置→Prometheus | 设 token 或保持空（仅环回） | `/metrics` 在 9443 |
| 11 | 请求体检查上限 | 安全设置或站点上传策略 | 按真实业务请求体配置 | 通用上限取 `body_inspect_kb` 与 `body_scan_kb` 较小值，默认有效上限 16 KiB。较大上传可单独设置精确路径策略 |
| 12 | IP 归属库 数据 | `data/` | ip2region_v4.xdb（中国城市展示）+ mmdb（地域策略/ASN/海外城市） | 缺失自动降级 |
| 13 | 9443 防火墙 | 主机/云安全组 | 仅运维网段 | 管理面高权限 |
| 14 | 攻击和审计日志存储 | 启动参数或服务环境变量 | 显式选择 `file` 或 `sqlite` | 升级前核对数据目录、采集方式和备份范围 |
| 15 | 站点 Basic Auth | 防护站点 | 使用 HTTPS 入口 | TLS 在前置代理终止时，将直接连接 WAF 的代理加入 `trusted_proxies`，由该代理覆盖客户端传入的协议头，写入单个 `X-Forwarded-Proto: https` |

---

## 9. 证书管理

- **手动**：启动参数或控制台站点证书（SNI）。站点证书优先于默认证书。

### DNS-01 托管证书

从旧版公网 ACME 升级前，请为相关站点签发并绑定 DNS-01 生产证书，或先配置手动证书。新版停止使用旧 ACME 缓存。若旧热升级主进程仍保留独立验证端口，安排一次常规重启释放该端口。

1. 在管理台「证书管理」保存 DNS 服务商账号。现支持阿里云 DNS（Access Key ID / Secret）、Cloudflare（DNS API Token，可选独立 Zone Read Token）和腾讯云 DNSPod（SecretId / SecretKey）。请使用仅能管理目标 DNS 区域的凭据。
2. 选择 DNS 账号，输入域名和联系邮箱，先发起测试签发。例如 `example.com,*.example.com` 同时覆盖根域和一级子域。CA 验证公网 TXT 记录，WAF 只需能访问 CA、DNS API 和公网 DNS。测试签发成功后，以生产 CA 单独再申请一次。
3. 在同一页把已签发的生产证书绑定到站点。一张证书可绑定到多个匹配站点。有效的托管证书优先用于这些站点的新 TLS 握手，解除绑定后恢复站点手动证书或代理默认证书。

托管证书到期前会自动续期。通过证书配对、域名和有效期校验后，自动更新绑定站点，无需重启服务。续期失败时保留上一张证书，可在管理台查看失败原因，或在已配置的告警通道接收通知。DNS 凭据使用 `data/dns-certificates.key` 加密保存。迁移或灾难恢复时，把该密钥和数据库一起备份并限制访问。
- **回退顺序**：有效的 DNS-01 托管证书 → 站点手动证书 → 代理默认证书。

### 解绑、吊销和删除

在支持证书生命周期操作的构建中，可在「证书管理」执行下列操作：

| 操作 | 作用与前置条件 |
|---|---|
| 解绑 | 在「站点证书绑定」选择站点，点击「解绑」。该站点的新 TLS 握手会改用手动证书或代理默认证书。生产站点应先确认备用证书覆盖业务域名。 |
| 吊销 | 在「签发与续期状态」选中已签发证书并向 CA 提交吊销。先为使用该证书的站点换绑或解绑。若界面显示「等待确认吊销」，可用「重试吊销」再次向 CA 确认。 |
| 删除证书记录 | 移除本地签发记录、证书和续期任务。先为使用该证书的站点换绑或解绑。需要 CA 宣告证书失效时，先吊销再删除。 |
| 删除 DNS 账号 | 在「DNS 服务商账号」选择账号并删除本地凭据。先处理并删除仍关联该账号的证书记录。 |

---

## 10. 备份与恢复

- **自动**：每 6 小时 `VACUUM INTO` 热备份到受限的 `data/backups/` 目录，保留最近 7 份；运行中可安全执行。
- **手动**：控制台「数据备份」→ 立即备份，或 `POST /api/backup`；列表 `GET /api/backups`。
- **备份范围**：热备份生成 SQLite 快照。完整恢复需备份整个 `data` 目录，包含文件日志、`dns-certificates.key`、证书与私钥、手动安装的 IP 归属库，以及保存已选版本和防回退记录的 `geo-data/`。另存 systemd unit、覆盖配置或 Compose 文件、环境配置和外部证书。升级前可按 §5.6 停服做完整备份。包含凭据或私钥的备份应限制读取权限。
- **恢复**：选择与目标程序版本兼容的备份，先在独立目录或测试实例中核对站点、证书和规则。正式恢复时先停服务，再保留当前数据目录副本。只恢复 SQLite 时，将现有数据库以及存在的 `-wal`、`-shm` 文件一起移到备份目录，然后将已验证的快照复制为 `data/niubwaf.db`。恢复整套数据时，同时恢复与数据库配套的密钥和日志目录。确认运行账号具备数据目录权限，启动后重新执行 §7 的入口验收。

---

## 11. systemd 升级与回滚

从 `v1.5.0` 升级到 `v1.5.1`，请先看[过渡升级步骤](#linux-systemd-程序更新)。已完成过渡后，支持的后续版本可以通过控制台升级。以下是需要手动切换或回滚时的步骤。

1. 用测试实例验证目标版本能读取现有数据，确认升级后的启动参数。保存当前二进制、配置和外部证书，并按 §10 保留可恢复的备份。若此前已替换过磁盘上的二进制，升级前也要核对实际运行进程对应的文件，确保回滚使用的是正在提供服务的版本。
2. 按 §3 获取并校验目标版本。启用了热升级且启动参数一致时，可按 §5.5 切换。首次启用文件日志、切换日志方式或修改端口时，按 §5.6 在维护窗口完整停启。
3. 检查服务、日志和管理入口，再按 §7 从外部验收业务站点。使用站点 Basic Auth 时，验证 HTTPS 登录和 HTTP 跳转。使用离线库更新镜像时，按 §2.4 核对签名、公钥及生效版本。常规重启后重新登录控制台，并检查实时大屏、各站点统计和日志读取。

   ```bash
   systemctl is-active niubwaf
   sudo journalctl -u niubwaf -n 40 --no-pager
   curl -kfsS -o /dev/null -w '管理台 HTTP %{http_code}\n' https://127.0.0.1:9443/
   ```

   上例适用于默认环回地址和自签名管理证书。使用正式证书时，以正确主机名访问并启用证书校验。

4. 回滚前检查旧版本能读取当前数据，并用其 `-h` 核对启动参数。必要时恢复旧版 unit 或覆盖配置，显式保留所需的 HTTP、HTTPS 和管理监听地址。若旧版无法读取新版数据，先停止服务并保存当前数据副本，再按 §10 恢复升级前的备份。将备份的旧二进制暂存到安装目录下的 `niubwaf.rollback`，保留可执行权限，再用 `mv -T` 原子替换 `niubwaf`。修改 unit 时先运行 `systemctl daemon-reload`，然后重启并重新验收。

Docker 升级前保留旧镜像标签和已验收的数据快照。回滚时切回旧镜像，并按版本兼容性判断是否恢复数据，重新创建容器时保留数据卷。

---

## 12. 运维与监控

- **进程日志**：使用 `journalctl -u niubwaf -f`（systemd）或 `docker compose logs -f niubwaf` 查看启动、存储和运行异常。攻击与审计日志的位置见[日志存储方式](#日志存储方式)。
- **指标**：`GET https://<admin>:9443/metrics`（Prometheus 文本格式）。无 token 仅环回可抓；设 `metrics_token` 后需 `Authorization: Bearer <token>`。含请求量/时延直方图、攻击计数、上游健康、信誉封禁数、响应字节、Go 运行时。
- **上游健康**：`GET /api/upstreams`；控制台站点表绿/红点。
- **攻击日志/报表**：控制台「攻击日志」支持筛选、导出 CSV 和一键豁免误报。CSV 导出每个管理 API 实例最多并发 2 个，查询无进展或单次响应写入停滞超过 30 秒时终止。并发用尽时返回 `429` 和 `Retry-After: 5`。下载中途失败时会中止连接或响应流。
- **实时大屏**：登录控制台后打开「实时大屏」或 `/screen.html`。大屏展示全球矢量地图、攻击轨迹和近期事件。基础统计与事件接收会在地图资源加载期间启动。
- **各站点统计**：点击大屏顶部「防护站点」，查看域名、启用状态、今日请求、今日拦截和上分钟平均 QPS。数据每 10 秒刷新，按今日请求量排序。上分钟 QPS 使用上个完整分钟的请求量除以 60，零流量和停用的现有站点也会显示。对应接口为 `GET /api/stats/sites`，需登录控制台。
- **流量分析 / 安全态势**：控制台 `#/traffic`、`#/posture`；聚合数据来自 `GET /api/analytics?hours=6|24|72|168`（小时桶内存累加 + SQLite 保留 7 天）。
- **实时 QPS**：仪表盘与流量分析页的 QPS 面板、大屏地图角标；`GET /api/qps`（近 60 秒序列 + 5s 滚动均值 + 60s 峰值），SSE `/api/events` 每秒推送 `type=qps` 帧；秒级桶仅内存保留 120s，重启清零。
- **资源**：systemd `MemoryMax` 兜底；SQLite 连接池上限 8。

---

## 13. 故障排查

| 现象 | 原因 | 处理 |
|---|---|---|
| 管理台浏览器告警 | 自签名证书 SAN 不含服务器 IP | 配正式证书（§9）；内网可继续访问 |
| 登录后所有 API 403 `{must_change}` | 仍使用首次启动的初始口令 | 先改密（强制门禁） |
| 端口预检失败 | 端口占用、监听地址无效或运行权限不足 | 按预检报告检查对应地址和参数。改用其他端口时同步修改启动配置、防火墙和上游转发 |
| 启用站点认证后 HTTP 返回 403 | 站点 Basic Auth 要求 HTTPS | 使用 HTTPS 入口。若 TLS 在前置代理终止，限定可信代理并由它设置单个 `X-Forwarded-Proto: https` |
| 启动报 `引擎初始化失败` | CRS 嵌入资源损坏/二进制不完整 | 重新编译/上传完整二进制 |
| `未找到 IP 归属库` | 未放 mmdb | 放置 `data/dbip-country-lite.mmdb`（可选，功能降级不致命） |
| 业务 502 | 上游不可达、证书不匹配或地址有误 | 检查站点源站地址和 TLS，再查看 `/api/upstreams`。现有主动探测收到 HTTP 响应即判定连接可用，业务健康还需用预期路径和状态码验证 |
| 状态为「防护中」，请求没有拦截记录 | 站点配置已启用，正常放行也可能没有拦截记录 | 按 §7 比对本机和外部入口，检查公网目标端口与测试规则 |
| 请求返回 403 | WAF 或源站可能返回 403 | 查看响应是否含 `X-NiuB-WAF: blocked`，并用拦截页的请求 ID 和时间核对攻击日志 |
| 大上传返回 413 | 超过 WAF 有效上限，或被前置代理、源站等环节拒绝 | 若有 WAF 拦截页，先看站点上传策略是否命中方法和路径，再核对通用检查上限。否则查前置代理与源站日志 |
| 请求返回 503 | 上游连接队列饱和、上传或响应缓冲额度用尽，或业务端拒绝请求 | 对照 `Retry-After`、访问时间和过载指标，结合源站日志确定发生的位置 |
| `text/plain` POST 被 403（规则 920420） | 已启用内容类型白名单，该类型不在允许范围 | 按业务需要增补「允许的 Content-Type」，或让客户端使用站点已支持的格式 |
| 真实客户端 IP 显示为代理 IP | 前置 LB 未配 `trusted_proxies` | 安全设置填真实代理 CIDR（勿填 0.0.0.0/0） |
| 覆盖二进制报 `ETXTBSY` | 直接覆盖运行中文件 | 按 §5.6 在安装目录暂存并原子替换 |
| 启动提示 `flag provided but not defined: -log-storage` | 运行的二进制早于日志存储功能 | 用目标二进制 `-h` 核对支持的参数。回滚旧版时从 unit 移除 `-log-storage` 后再启动 |
| 日志模式与环境变量不一致 | `ExecStart` 显式传入了 `-log-storage`，或服务仍是旧进程 | 用 `systemctl cat niubwaf` 检查生效配置，按 §5.6 完整重启并核对启动日志 |
| 已选 `file`，日志目录暂为空 | 还未记录对应类型的事件，或数据目录不可写 | 核对启动日志与实际 `-data` 路径。产生对应事件后检查文件及 `dropped_attack_logs` |
| 大屏站点统计暂时为零或不可用 | 站点尚无已落盘流量、登录过期或目标版本缺少接口 | 先检查站点请求是否经过 WAF。等待刷新并在已登录的控制台查看 `/api/stats/sites` 响应 |
| DNS-01 签发失败 | DNS 凭据权限不足或验证 TXT 未传播 | 在证书管理检查错误详情和 DNS 授权 |

---

## 14. 卸载

先按 §10 保存所需数据。从默认路径卸载 systemd 服务和二进制：

```bash
sudo systemctl disable --now niubwaf
sudo rm -f /etc/systemd/system/niubwaf.service /opt/niubwaf/niubwaf
sudo systemctl daemon-reload
```

Docker 使用 `docker compose down` 停止并移除容器。数据目录、卷和自定义覆盖配置可在完成备份和确认保留要求后单独清理。

---

## 附录 A：启动参数

| 参数 | 默认 | 说明 |
|---|---|---|
| `-proxy` | `:80` | 防护代理 HTTP 监听 |
| `-tls` | `:443` | 防护代理 HTTPS 监听 |
| `-public-https-port` | `-tls` 配置的端口 | HTTP 跳转使用的对外 HTTPS 端口，也可用 `NIUBWAF_PUBLIC_HTTPS_PORT` 设置 |
| `-check-ports` | 关闭 | 尝试绑定配置的监听地址后退出，用于首次安装预检 |
| `-cert` / `-key` | 空 | 代理默认证书/私钥 PEM；留空自动生成自签名 |
| `-admin` | `127.0.0.1:9443` | 管理控制台监听（恒 HTTPS；远程运维建议 SSH 隧道） |
| `-admin-cert` / `-admin-key` | 空 | 管理台证书/私钥；留空自动生成自签名 |
| `-data` | `./data` | 数据目录 |
| `-log-storage` | `file` | `file` 或 `sqlite`，可用 `NIUBWAF_LOG_STORAGE` 设置默认值 |
| `-upstream-connections` | `256` | 每个源站的连接和代理并发上限，`0` 取消该上限 |
| `-screen-egress-location` | `false` | 允许大屏使用第三方服务获取公网出口 IP 并估算归属地 |
| `-geo-update-mirror` | 空 | HTTPS 镜像目录，可用 `NIUBWAF_GEO_UPDATE_MIRROR` 设置 |
| `-geo-update-public-key` | 空 | 镜像签名的 Base64 Ed25519 公钥，可用 `NIUBWAF_GEO_UPDATE_PUBLIC_KEY` 设置 |
| `-geo-auto-update` | 关闭 | 自动检查并安装两个来源的新版，可用 `NIUBWAF_GEO_AUTO_UPDATE=on` 启用 |
| `-geo-download` | 关闭 | 下载并校验 DB-IP Lite 后退出，需配签名镜像和可信公钥 |
| `-geo-activate` | 空 | 选择下次启动使用的 DB-IP Lite 月份 `YYYY-MM` 或 `legacy` 后退出 |
| `-hot-upgrade` | 关闭 | Linux 上启用 SIGHUP 二进制热升级 |

## 附录 B：控制台设置项（`GET/PUT /api/settings`）

| 键 | 默认 | 取值/范围 | 说明 |
|---|---|---|---|
| `semantic_mode` | observe | off/observe/block | 语义抗混淆引擎 |
| `geoip_mode` / `geoip_countries` | off / 空 | off/block/allow + 国家码 | 地域访问控制 |
| `trusted_proxies` | 空 | IP/CIDR 逗号分隔；拒 0.0.0.0/0、::/0 | 真实客户端 IP 解析 |
| `log_retention_days` | 30 | ≥1 | 攻击日志保留 |
| `reputation_enabled` | on | on/off | 信誉自动拉黑总开关 |
| `rep_window` / `rep_threshold` | 24 / 30 | 1–168 h / 1–100000 | 评分窗口/阈值 |
| `rep_ban_ttl` / `rep_max_ttl` | 60 / 1440 | 1–10080 / 1–43200 min | 首封 TTL/上限 |
| `alert_enabled` | off | on/off | 告警推送 |
| `alert_threshold` / `alert_window` / `alert_cooldown` | 50 / 60 / 300 | 1–1e6 / 10–3600 / 10–86400 | 阈值/窗口/冷却 |
| `alert_webhook` / `alert_dingtalk` / `alert_wecom` | 空 | http(s) URL | 推送通道 |
| `metrics_token` | 空 | 字符串 | Prometheus 抓取令牌 |
| `intel_provider` / `intel_api_key` / `intel_api_url` | off / 空 / 空 | `off` 或 `generic`，配 Bearer key 和含 `{ip}` 的 HTTPS URL | 可选威胁情报服务。使用最终服务地址，客户端不跟随跳转 |
| `body_inspect_kb` | 2048 | 64–102400 | 请求体检查上限 |
| `body_scan_kb` | 16 | 16–1024 | 通用请求体完整送检上限（KiB） |
| `block_page` | 空 | HTML（占位符 {{REQ_ID}} 等） | 自定义拦截页 |

### 人机验证与凭据隔离

- 页面提交若被动态防护拦截，可在「攻击日志 → 请求诊断」分别查询打开页面和提交操作的请求 ID。页面查询会显示未注入原因，例如源站返回了压缩内容或 HTML 超过 5 MiB。可先让源站为该页面返回未压缩的 HTML，或缩减页面体积，再重新验证。动态拦截仍要求有效令牌。
- 管理台设置变更及其审计记录在同一 SQLite 事务提交，即使选择文件日志模式也适用。这类审计仍可在控制台和审计采集接口中查看。

- 在 Cloudflare 控制台进入 Turnstile，添加组件，把访客访问的业务主机名加入允许列表，模式可选 Managed。
- 将组件的 Site Key 和 Secret Key 分别写入 WAF 启动环境的 `NIUBWAF_TURNSTILE_SITE_KEY` 和 `NIUBWAF_TURNSTILE_SECRET_KEY`。systemd 可通过权限为 `0600` 的 `EnvironmentFile` 注入，Compose 会传入这两个变量。重启 WAF 后，进入「防护站点 → 编辑站点 → 反爬 Bot 防护」，选择「人机验证」并保存。
- 浏览器与 WAF 需要能访问 `challenges.cloudflare.com`。缺少密钥或服务验证失败时，请求保持拦截。
- 人机通行证绑定站点、客户端 IP 和触发规则，仅在同一用途下生效。CC 限流及动态令牌检查继续执行。动态令牌分别限制每个站点和每个客户端的未消费额度。
- 对外代理会删除管理会话 Cookie。通过站点 Basic Auth 后，WAF 会移除发往源站的站点认证头。明文请求若到达站点认证环节，会直接收到 `403`，且不会收到 `WWW-Authenticate`。管理控制台使用独立主机名能进一步隔离浏览器会话。
- 新攻击日志只写入 URL 路径。历史日志、CSV 与回放样本显示时隐藏查询串，回放仍可使用库内已有数据评估旧记录。新记录缺少查询串时，依赖完整 URL 或参数值的条件标记为不可判定。旧 SQLite 文件及已有备份中保存的数据仍需按保留策略处理。

## 附录 C：已知限制（生产评估用）

- **单节点**：无分布式集群/多活（P2 规划）；横向扩展需前置 LB 多实例各自独立 `data/`（配置不共享）。
- **日志查询**：CSV 按行导出。SQLite 可利用完整域名、IP 等条件的索引。文件模式下按条件搜索需要扫描保留的文件以计算精确总数，日志量大时可通过集中采集查询历史明细。
- **CRS 内容类型策略**：默认放行任意 Content-Type（920420 已默认豁免，请求体仍被检测）；配置 `allowed_content_types` 后进入严格白名单模式。
- **请求体完整检查**。通用上限取 `body_inspect_kb` 与 `body_scan_kb` 的较小值（默认 16 KiB，最高 1 MiB）。超限返回 413，非 identity 的 `Content-Encoding` 返回 415。上传客户端需要发送未压缩的请求，并按站点业务体积调整上限。
- **大文件上传策略**。管理员可在「防护站点 → 上传策略」为 `POST`、`PUT` 或 `PATCH` 的精确路径配置 1–64 MiB 请求体上限和 1–4 个大上传并发。例如 `POST /api/upload` 可设置 64 MiB、并发 2。上限按整个请求体计算，包含 multipart 表单边界及字段。匹配且经过 WAF 防护的请求仍完整送入 Coraza 进行 HTTP 请求检测，文件类型校验、文件内容安全扫描和磁盘配额由业务端负责。每个 WAF 进程对大请求同时使用 4 个处理槽及 128 MiB 在途请求体额度，额度不足返回 503 和 `Retry-After`。代理读取、检测和回源期间都占用额度，Coraza 可能使用系统临时目录。
- **上游连接池**。默认每个源站最多同时处理 256 个代理请求，也最多建立 256 条连接。共用源站的站点共享额度。等待代理并发额度超过 1 秒会返回 503 和 `Retry-After`。SSE 与 WebSocket 在连接存续期间占用额度。可按源站容量调整 `-upstream-connections`。设为 `0` 时这两项每源站上限取消，建连保护和系统资源限制仍生效。
- **API 与 Bot 范围**：支持 OpenAPI 3.0 / 3.1 请求契约，以及 UA、搜索引擎来源校验和短窗口访问行为。TLS 指纹、GraphQL 专项检测和 BOLA 自动识别尚未提供，业务对象授权由应用执行。
- **日志保留与过载**：SQLite 攻击日志按保留期清理，SQLite 审计日志保留最新约 10000 条。文件模式按保留期和配额清理轮转文件。攻击日志队列超过容量时会记录限频告警，`/api/stats` 的 `dropped_attack_logs` 包含排队和写入失败导致的丢弃数。

## 附录 D：容量测试与发布核对

### 在本机复现 HTTP 转发容量

在独立测试环境中使用与待发布版本一致的二进制、规则和资源限制。运行 `node test/upstream.js` 启动本机测试源站，然后在 WAF 中新建测试站点 `perf.example.test`，上游填 `http://127.0.0.1:8081`。使用平衡模式，记录是否开启接口限流、Bot 和响应检测，确保比较的各轮配置一致。

在安装了 [hey](https://github.com/rakyll/hey) 的同一主机运行以下命令。先验证业务通过 WAF 转发，再测直连源站和经过 WAF 的结果。所有命令仅请求本机的普通页面。

```bash
curl -fsS -H 'Host: perf.example.test' http://127.0.0.1/ >/dev/null
hey -z 60s -c 32 -disable-redirects http://127.0.0.1:8081/
hey -z 60s -c 32 -disable-redirects -host perf.example.test http://127.0.0.1/
```

记录 Git 标签和提交、CRS 版本、CPU、内存、系统、并发、测试持续时间、请求特征、QPS、P95/P99、状态码分布、超时和错误率。重复运行并区分预热与正式结果。若要评估生产容量，再加入实际的 HTTPS、上传、长连接及回源延迟，并测试预期高峰下的持续运行。单机普通 HTTP 结果只对应本节测试配置。

### 每次发布前核对

正式的 Linux 和 Windows 发行包使用同一个命令生成。在仓库根目录执行，输出目录须为新目录。

```bash
release_version='<实际发行版本>'
go run ./cmd/release -version "$release_version" -out "release-$release_version"
```

该命令为两个 amd64 产物写入并验证官方 HTTPS 装机上报地址，再生成原格式压缩包及 `SHA256SUMS`。任何一个产物缺少地址或平台不符都会停止出包。正式发行构建和普通源码构建均默认在服务启动后自动登记，只发送用于去重的摘要。普通源码构建也可通过 `NIUBWAF_INSTALL_STATS_URL` 和 `NIUBWAF_INSTALL_STATS_TOKEN` 配置自定义接收端。

如果本次发布附带离线 IP 数据包，将它复制到输出目录，再在该目录执行 `sha256sum niubwaf-offline-ip-data-<年月>.tar.gz >> SHA256SUMS`，将文件名替换为实际名称。发布前用完整的 `SHA256SUMS` 核对所有附件。

- 从目标提交运行 `go test ./...`、`go vet ./...` 和 `node --test test/*.test.cjs`。使用本节的打包命令生成正式发行包，再从下载后的发布包复验哈希。
- 在干净环境完成安装、首次登录、首站接入和外部验收，记录测试了哪些架构和部署方式。
- 使用已有数据完成一次升级、回滚和快照恢复。检查业务访问、站点证书、规则、各站点统计，以及切换日志模式后的历史读取。
- 发布说明标明支持范围、兼容性变化、恢复步骤，以及实际验证过的性能条件；未完成的场景标明待验证。

### Linux systemd 程序更新

正式签名的 Linux amd64 构建支持通过 systemd 安装程序更新。管理员登录控制台后可看到经过验签的新版提示，并在「运行维护 → 程序更新」确认安装。安装完成且新进程通过健康检查后，控制台会自动刷新。也可从命令行检查或安装；定时自动安装默认关闭。

**自定义安装路径。** 过渡升级支持识别正在运行的 NiuB WAF systemd 工作进程，并复用其二进制路径、SQLite 数据库和监听端口。程序及其父目录须由 root 管理，服务使用 `niubwaf` 账号运行，管理端口须可通过 IPv4 环回地址访问。

**发版端。** 用现有发行命令生成 Linux amd64 包，在受控的签名环境生成一次密钥，再为每个正式版本签发清单：

```sh
go run ./cmd/serviceupdate -generate-key /secure/niubwaf-program
go run ./cmd/serviceupdate -signing-key /secure/niubwaf-program.key \
  -version v1.5.1 -archive /release/niubwaf-v1.5.1-linux-amd64.tar.gz \
  -hot-upgrade-from v1.5.0 -sequence 1 -valid-for 720h
```

将同目录的 `linux-amd64-update.json` 和 `linux-amd64-update.json.sig` 与安装包同步到 GitHub、Gitee 相同标签的正式 Release。也可以在运行 `cmd/release` 时一并指定 `-update-signing-key`、`-update-sequence` 和 `-hot-upgrade-from`，一次生成安装包及签名附件。通过此方式构建的程序内置验签公钥，官方安装器可直接调用 `program-update --setup-console`。上述版本为示例，只有确认可热升级且可用旧程序安全读取现有数据库的来源版本才能加入允许列表。迁移不兼容的版本省略 `-hot-upgrade-from`，检查仍会报告版本和手动升级要求。私钥留在签名环境，服务器只接收独立分发的公钥。 每次签发使用递增的发布序号并在有效期内同步两边的相同附件。旧版无有效期和序号的清单需要重新签发。更新任务在 root 管理的目录保存历史最高序号，清单到期后拒绝安装。

**从 v1.5.0 过渡到 v1.5.1。** 适用于已启用热升级的标准 Linux amd64 systemd 安装。从同一版本的发布页下载 `install.sh` 与 `SHA256SUMS`，在下载目录校验安装器，再选择对应来源运行：

```sh
sed 's/\r$//' SHA256SUMS | grep -E '^[[:xdigit:]]{64}  install[.]sh$' | sha256sum -c - &&
  sudo bash install.sh --upgrade --source github --version v1.5.1
```

从 Gitee 下载时，把 `--source github` 换成 `--source gitee`。沿用原服务和数据目录。管理端口必须可通过本机环回地址访问；自定义端口时传入原来的 `--http-port`、`--https-port` 和 `--admin-port`。安装器先验证目标发布签名和来源版本，再备份、热切换并注册后续控制台升级能力。如果热切换成功但注册失败，修复配置问题后用同一目标版本重新执行该命令。该流程需要正式签名清单明确允许 `v1.5.0`；尚未启用热升级的实例需按 §5.6 过渡。

**从已有正式版（包括 v1.5.1、v1.5.2）接入新版后台更新。** 使用目标正式版附带的安装器，运行
`sudo bash install.sh --upgrade --source github --version v1.5.3`。从 Gitee 下载时，将 `github` 改为 `gitee`。安装器从服务进程识别安装和数据路径及端口，目标签名清单必须明确允许当前版本热升级。相同正式包重跑只补齐后台升级注册。新安装会在写入服务前检查签名版升级能力、环回访问条件和 Python 3，首次启动前必须完成升级服务及分发定时器注册，不再静默跳过。热升级在新版健康检查通过后自动刷新这些配置，成功后才清除回滚标记；用户无需额外执行 `--setup-console`。旧系统无需配置 JavaScript polkit 规则。程序及上级目录须由 root 管理，数据目录仍归服务账号使用。

**服务器端。** 程序更新已内置于 Linux amd64 的 `niubwaf`。现有服务需配置 `-hot-upgrade` 和 `ExecReload`，并由发版方提供独立分发的验签公钥。标准安装的公钥路径为 `/etc/niubwaf/program-update.pub`。

官方 Linux amd64 安装器在写入标准 `niubwaf.service` 后、首次启动前，对内置验签公钥的发行包自动配置升级能力。新版配置使用 root 管理的 systemd 队列分发定时器，无需 JavaScript polkit 规则。已有 polkit 安装仍可继续使用原授权方式。已有部署也可使用独立分发的官方公钥调用同一配置流程。

```sh
/opt/niubwaf/niubwaf program-update --setup-console /path/to/trusted-program-update.pub
```

这一步注册控制台升级任务和 root 管理的队列分发定时器，并为原服务添加热升级配置。定时器只处理管理员在控制台提交的更新任务，安装服务仍独立验证官方签名和安装包摘要。已有实例在首次启用时随安装流程重启一次。后续兼容版本可在「运行维护 → 程序更新」直接切换，控制台确认新版通过健康检查后会自动刷新。

```sh
sudo /opt/niubwaf/niubwaf program-update --check
sudo /opt/niubwaf/niubwaf program-update
```

自动更新默认关闭。标准 systemd 安装使用同一个程序启用或关闭定时更新，启用时会自动注册内置的 service 和 timer。

```sh
sudo /opt/niubwaf/niubwaf program-update --enable
sudo /opt/niubwaf/niubwaf program-update --disable
```

任务默认使用 `/opt/niubwaf/niubwaf`、`/opt/niubwaf/data/niubwaf.db` 和本地 80、443、9443。官方安装器把所选端口保存在 `/etc/niubwaf/program-update-ports.conf`，管理员的配置优先。需要调整时，在 root 管理的 `/etc/niubwaf/program-update.conf` 设置 `NIUB_UPDATE_BINARY`、`NIUB_UPDATE_DB`、`NIUB_UPDATE_CONSOLE`、`NIUB_UPDATE_PROXY_HTTP` 或 `NIUB_UPDATE_PROXY_HTTPS`。手动检查若需使用同样的自定义设置，先把该配置中的变量导出到环境。更新器会跳过热升级工作进程未启用的代理监听。若上次更新中断，`--check` 只报告待恢复状态，常规更新任务负责恢复。

更新任务要求安装目录、程序、公钥和更新状态路径由 root 持有，且其他账号不可写。管理台请求会固定检查时验签的版本和 SHA-256，并记录提交账号和最终结果。更新任务通过受限解包只提取程序文件。切换前在程序目录的 `.program-update/` 保存上一份二进制和经过 SQLite 一致性检查的备份。新程序通过本机版本、数据库和代理监听检查后才完成更新。失败时恢复上一份二进制，数据库备份保留供人工恢复，业务写入不会被自动覆盖。进程意外中断后，下次任务会先处理未完成的切换。

**选择程序更新来源。** 在 `/etc/niubwaf/program-update.conf` 设置 `NIUB_UPDATE_SOURCE=gitee`（国内）或 `NIUB_UPDATE_SOURCE=github`（海外）。手动安装和定时更新使用同一个配置。显式选择后，检查、签名清单和安装包下载均限定在所选平台。所选源的附件不全、验签失败或下载失败时，任务报错并保留当前版本。命令行只检查 Gitee 时，可运行：

```sh
sudo env NIUB_UPDATE_SOURCE=gitee /opt/niubwaf/niubwaf program-update --check
```

**已有自定义镜像配置。** 仅当未设置 `NIUB_UPDATE_SOURCE` 时生效。 在 `/etc/niubwaf/program-update.conf` 设置 `NIUB_UPDATE_MIRROR=https://你的下载域名/releases`。更新器并行查询镜像和 GitHub，只采用验签通过的最新正式版，下载时优先使用镜像。镜像缺包、超时或摘要不一致时，自动从 GitHub 下载同一版本。未配置镜像时只访问 GitHub。

镜像可由国内对象存储和 CDN 提供静态文件。原样同步官方清单、签名和安装包，镜像端无需私钥：

```text
/releases/latest/download/linux-amd64-update.json
/releases/latest/download/linux-amd64-update.json.sig
/releases/download/v1.5.1/niubwaf-v1.5.1-linux-amd64.tar.gz
```

先同步带版本号的安装包，再发布并刷新 `latest/download` 下的两个文件。带版本号的安装包可长期缓存，最新清单和签名使用短缓存。镜像应通过同一 HTTPS 域名直接提供文件，避免重定向到其他域名。清单查询最多等待 12 秒，每个下载源最多等待 6 分钟。
