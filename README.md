# LEDE x86_64 + FreshTomato 界面移植工程

**当前是开发版，尚未完成“整套界面全部功能可用”。** 工程包含真实的 FreshTomato 页面导入、独立 HTTPS 管理服务、部分 UCI 配置转换和云编译流程。已经有一次 GitHub Actions 完整编译与 QEMU 启动验证（提交 `3280788`，见 [VALIDATION.md](VALIDATION.md)），但仍未在真实路由器硬件上验收，不能把本仓库当成已经验证可刷的成品固件。

不需要在自己的电脑安装 Linux。上传本工程后，编译由 GitHub Actions 的 Ubuntu 环境完成。

## 不会把 LuCI 当作后端

- 基础源码默认使用 [coolsnowwolf/lede master](https://github.com/coolsnowwolf/lede)，每次手动构建获取当时的最新提交。
- 界面来自 [FreshTomato ARM](https://github.com/FreshTomato-Project/freshtomato-arm) 的原始 `release/src-rt-6.x.4708/router/www`，不使用展示用 Emulator。
- 在构建前移除 LuCI feed、默认 LuCI 包、依赖 LuCI 的 `default-settings`，移除 autocore 的 LuCI 文件安装，保留 autocore 的硬件脚本。
- 其他非 LuCI 的基础包、驱动保留 LEDE 的目标默认选择；额外加入 Python 和 TLS 工具运行新界面。原来由 `luci-app-*` 间接拉入的软件服务不承诺自动保留，最终以固件 manifest 为准。
- 从 Kconfig、固件包清单和实际生成的根目录三处检查 LuCI 残留；检查失败就停止。
- UCI 保存直接使用系统 `uci`，状态读取 `/proc`、`ubus`、DHCP 租约文件。没有模拟 NVRAM 持久化层，没有 LuCI API 依赖。

## 当前功能范围

| 范围 | 当前实现 |
| --- | --- |
| 原版界面 | 导入页面、脚本、主题、图片；解析 104 个原始 ASP/JSX 模板，另生成上游菜单需要的广告过滤页面别名 |
| 登录 | LAN IPv4 地址上提供 HTTPS，使用系统 root 密码；空密码时首次设置，支持更改密码、退出、会话与 CSRF 校验 |
| 网络 | 单 WAN 的 DHCP、静态 IPv4、PPPoE；主 LAN 的 IPv4、DHCP 开关、地址池和租期；不支持从此界面新增网桥或重新分配物理网口 |
| DHCP 绑定 | IPv4、MAC 和单个主机名；静态 ARP、IPv6 绑定尚未实现 |
| 端口转发 | IPv4 TCP/UDP、端口范围、内部端口；源地址支持 IPv4/CIDR；已有手工 UCI 转发/绑定会拒绝覆盖 |
| DMZ | 勾选后把全部端口（可选排除路由器的 SSH/HTTP/HTTPS）重定向到一个 LAN 主机；支持源地址白名单（IPv4/CIDR）；写入 `firewall.ft_dmz_0` |
| UPnP IGD / PCP | 写入 `/etc/config/upnpd`（启用开关、secure_mode、`internal_iface` 列表）；需要安装 `miniupnpd`；自定义配置文本拒绝保存 |
| DDNS | 4 个客户端写入 `/etc/config/ddns`（`ft_ddns1..4`）；支持已映射的服务商（dyndns、no-ip、duckdns、FreeDNS、Cloudflare 等）；仅主 WAN 取址；OpenDNS 作 DNS、通配符/MX、自定义取址接口、未映射服务商拒绝保存，需要 `ddns-scripts` |
| 静态路由 | 网格写入 `/etc/config/network` 的 `route` 节（`ft_route_N`，目标/掩码转 CIDR，可选网关与度量值，接口按 LAN0/WAN0 等标签映射）；存在非本界面创建的路由时整次拒绝；DHCP 无类路由与路由缓存调整仍拒绝 |
| 系统脚本 | 5 个脚本写入 `/etc/freshtomato/scripts/`（0700，内容同时存入 UCI `freshtomato.scripts`），并生成 `/etc/firewall.user` 引用与 `/etc/hotplug.d/iface/99-freshtomato-wanup`；保存前检查长度上限与 NUL，Linux 上额外用 `sh -n` 做语法检查 |
| 日志设置 | 写入 `/etc/config/system` 的 `log_file`、`log_size`、远程 `log_ip`/`log_port`/`log_proto`、`conloglevel`；连接日志、Web Monitor、自定义日志文件、dropdups、日志标记仍拒绝 |
| WAN MAC | 修改 WAN 的 `macaddr`（写入对应 `network` 设备节）；校验 MAC 格式并拒绝组播地址；无线 MAC 与 burn-in 恢复在本目标不可用 |
| Samba 文件共享 | 共享表写入 `/etc/config/samba4`（`ft_share_N`，名称/路径/只读/隐藏/描述）；`smbd_enable` 映射到 `enabled`，`smbd_ifnames` 映射到 `interface`，协议版本映射到 `server_min_protocol`；无账号的“需要认证”模式、自动共享 USB 分区与自定义配置拒绝保存 |
| IPv6 | 支持“DHCPv6 带前缀委派”和“静态 IPv6”：写入 `network.wan6`（`dhcpv6`/`static`、`reqprefix`、`ip6addr`/`ip6gw`、`dns`）与 LAN 的 RA/DHCPv6/NDP 开关；6to4、6in4、6rd、6rd-pd、手动配置、自定义 DUID/IA、仅请求 PD 等仍拒绝 |
| 访问限制 | 每个 `rruleN` 拆成多条 `firewall` rule（`ft_rrule_K_N`，`src lan`、`dest wan`、`REJECT`），按 MAC/IP 目标与协议/端口生成，时间窗用 `start_time`/`stop_time`，跨午夜拆成两段；HTTP 关键字、ActiveX/Flash/Java、IPP2P/Layer7 与排除列表拒绝保存 |
| 配置备份下载 | 登录后访问 `/cfg/<名称>` 或 `/config-backup.tar.gz` 下载 `/etc/config` 与 `/etc/freshtomato` 的 gzip 包；只读预览拒绝导出。备份包的恢复尚未接通（页面仍为只读） |
| NFS 服务器 | 导出表写入 `/etc/config/nfsd`（`ft_nfs_N`，目录/客户端列表/访问/同步/子树检查/其他选项）；客户端支持 IPv4、子网与 `*`，附加选项限于常用的 root_squash、insecure、crossmnt 等。NFSv2 兼容开关仍拒绝。需要 `nfs-kernel-server` |
| QoS | 只实现 HTB 模式：10 个优先级类的出/入百分比写入 `freshtomato.qos`，并生成 `/etc/freshtomato/qos.sh`（WAN 出口 HTB + `ifb-qos` 入口镜像 + `FTQOS` 标记链）。分类规则支持地址/协议/端口/DSCP/类，叶子队列支持 sfq/pfifo/codel/fq_codel；CAKE 模式、每连接统计、TCP Vegas、IPP2P、Layer7、ATM/PTM 封装与链路开销拒绝。按转移字节分类被忽略 |
| 媒体服务器 | 目录表写入 `/etc/config/minidlna` 的 `media_dir`（`类型,路径`，类型为 A/V/P/PV），并写 `enabled`、`port`、`interface`、`db_dir`、`inotify`；TiVo、严格 DLNA、自定义配置仍拒绝。需要 `minidlna` |
| IP 流量实时 | `/update.cgi?exec=iptmon` 读取 `/proc/net/nf_conntrack`，按 LAN 地址聚合字节数，返回 `iptmon={地址:{rx:下载字节,tx:上传字节}}`，供原版实时页面绘制曲线；历史页与按连接明细仍依赖 Tomato 的 cstats 文件格式，尚未实现 |
| 管理访问 | `https_enable` 必须保持开启（禁止关闭 HTTPS 管理入口），`http_enable` 可开关；HTTP/HTTPS 端口写入 `/etc/config/freshtomato` 的 `ui` 节且不能相同。SSH 开关、端口、密码认证与远程（Interface wan）写入 `/etc/config/dropbear` 并重启 dropbear。SSH 端口转发、MOTD、telnet、IPv6 监听、JFFS 卸载、Web 脚本、远程升级仍拒绝 |
| 广告过滤 | 黑名单列表写入 `/etc/config/freshtomato` 的 `adblock` 节，并生成 `/etc/freshtomato/adblock.sh`：下载列表、转换为 `address=/域名/0.0.0.0` 写入 `/etc/freshtomato/adblock.conf`，再重载 dnsmasq；白名单以删除规则的方式生效，大小上限超限只记日志。需要 `dnsmasq` 的 `confdir` 指向该目录 |
| 连接跟踪 | `ct_max`、哈希表大小、TCP/UDP/通用/ICMP 超时写入 `/etc/sysctl.d/10-freshtomato-conntrack.conf` 并立即 `sysctl -w`；SIP/FTP/PPTP/H.323 辅助模块、Layer7、IPSec 直通、TTL 调整与 NAT 调优仍拒绝 |
| 高级防火墙 | “阻止 WAN Ping”写为一条 `firewall` rule（`ft_allow_ping`，`icmp echo-request` → `ACCEPT`）；TCP SYN cookies 写入 `/etc/sysctl.d/10-freshtomato.conf` 并立即生效。ICMP 限速、组播、Udpxy、WAN DHCP 直通、黑洞路由、DSCP 修复、SNAT/严格输入策略仍拒绝 |
| UPnP 活动端口 | `/upnp.cgi` 读取 `miniupnpd` 租约文件并按页面期望格式返回；页面每 5 秒轮询一次。没有 `miniupnpd` 时列表为空 |
| 带宽限制 | 规则的启用/目标/下行速率与上限/上行速率与上限写入 `freshtomato.bwlimit`，并生成 `/etc/freshtomato/bwlimit.sh`（HTB + ifb + fwmark）；只支持 LAN0，IP 范围与每规则 TCP/UDP 连接数限制拒绝 |
| 系统 | 主机名、域名、POSIX 时区、NTP 服务器/开关；计划任务（写入 root crontab 的托管块，保留其他手工任务，自定义命令存为 `/etc/freshtomato/schedules/cN.sh`）；日志读取；重启/关机使用原版菜单的确认操作 |
| 诊断 | 实时网卡流量、设备表、Ping、Traceroute、WOL、Shell；命令是否可用取决于默认安装包 |
| 简体中文界面 | 登录后由 `/zh-cn.js` 在浏览器中把原版英文界面翻译为简体中文：约 2500 条词条，覆盖菜单、页面标题、表单标签、选项、按钮、提示与说明文本；WAN、LAN、DHCP、DNS 等专用名词保留英文。不修改上游页面源码，因此仍可逐文件核对来源 |
| 尚未移植 | VPN、QoS、流量历史、端口触发、备份恢复/升级、无线、HTTPS/SSH 管理入口调整、组播/Udpxy |
| x86 不适用 | Broadcom 私有无线/交换芯片设置、CFE、物理 NVRAM/JFFS、GPIO 等，不模拟硬件能力 |

逐页进度速查见 [PROGRESS.md](PROGRESS.md)。

“已经实现”表示有适配代码和本地测试，**不等于已在固件中验证**。不支持的页面用空集合初始化部分控件以便展示，不代表读到了对应 OpenWrt 服务的真实状态。计划任务中的“重连”映射为 `ifdown wan; sleep 2; ifup wan`，依赖系统 `/etc/init.d/cron`；升级或恢复系统配置后，服务启动时会重新生成 crontab 托管块。移植范围和后续工作见 [PORTING.md](PORTING.md)。

简体中文是运行时翻译层：`package/freshtomato-ui/files/zh-cn.js` 在原版页面加载后翻译文本节点、按钮文字、`title`/`placeholder` 等属性和 `alert`/`confirm`/`prompt` 对话框内容，并继续处理之后动态生成的元素。上游 `upstream-www` 源码不做任何改写，重新获取上游时不会产生冲突。英文原文仍是唯一来源，翻译只影响浏览器显示；页面上的输入框内容、脚本和代码块不翻译。

## 只用 GitHub 网页进行第一次构建

1. 在 GitHub 新建一个你自己的空仓库，例如 `lede-freshtomato`。可以先设为私有。
2. 解压交付的工程 ZIP，把里面的文件和目录上传到仓库根目录。根目录应该直接有 `README.md`、`package`、`scripts`、`config` 和 `.github`，不要多套一层文件夹。
3. 确认仓库中存在 **`.github/workflows/build.yml`**。GitHub 网页拖放上传若遗漏这个目录，使用 **Add file → Create new file**，将文件名填为 `.github/workflows/build.yml`，粘贴工程中该文件的内容并提交。
4. 打开 **Actions → Build LEDE x86_64 with FreshTomato UI → Run workflow**。分支参数保持 `master` 和 `arm-master`，即使用运行开始时的最新源码。若 Actions 页面提示启用，按 GitHub 的按钮启用。
5. `verify` 会先下载并逐文件校验上游页面、运行测试。`firmware` 才会进行 Linux 编译、检查 LuCI 残留、用 QEMU 启动开发固件并测试 HTTPS 登录、设置密码和 UCI 保存。
6. 全部通过后，从本次运行底部的 **Artifacts** 下载 `lede-x86_64-freshtomato-development`。失败时下载 `build-diagnostics`，可据此继续修复。

仅手动 **Run workflow** 会编译完整固件。普通提交和 PR 只运行较快的代码/界面检查。上游源码变化、runner 磁盘空间及上游下载可能导致编译失败；第一次云编译需要根据真实日志继续处理，本地测试不能证明它已经可以编译。

GitHub 自己的 `GITHUB_TOKEN` 只用于读公开源码，不需要配置第三方 Secret，不需要发送个人密码或 Token。私有仓库的 Actions 额度按 GitHub 账户规则计算。

## 镜像与首次启动

- 目标为 **x86_64 / generic**，同时生成 BIOS 和 UEFI，分别提供 ext4 和 squashfs 的组合磁盘镜像。不是 32 位 x86。
- 内核分区 64 MiB，根分区 1024 MiB。不要用 FreshTomato 的 `.trx` 升级方式处理此固件。
- 当前 QEMU 自动检查使用 BIOS/ext4 镜像；UEFI/squashfs 的启动仍需另行验证。
- LAN 地址、网口默认规则跟随 LEDE，通常是 `192.168.1.1`，并非在所有网卡组合上都能保证。界面绑定 `network.lan.ipaddr`，不会监听所有 WAN 地址。
- 登录访问 `https://LAN地址/`。首次启动生成自签证书，浏览器会提示证书未受信任；确认是自己的设备后访问。HTTP 端口只负责跳转到 HTTPS。
- 空 root 密码时首次设置新密码，同时用于 SSH；已有 root 密码时使用已有密码登录。**本地预览的 `preview` 不是固件默认密码。**
- 修改 LAN 地址后需要打开新地址，可能还需要重新获取电脑的 DHCP 地址。
- 管理绑定仅支持静态 LAN IPv4。多 IPv4 地址、动态 LAN 管理地址、复杂既有网络配置尚未适配。

先使用虚拟机验证。工程明确保留 SSH/控制台入口；Web 固件升级、备份恢复尚未接通，不能使用原版 Tomato 的备份文件。

## 本地只读预览（可选，Windows 也能运行）

电脑有 Python 3.12+ 时：

```powershell
python scripts/fetch_gui.py
python scripts/build_gui.py
python package/freshtomato-ui/files/server.py --demo --port 8080 --www package/freshtomato-ui/upstream-www
```

打开 `http://127.0.0.1:8080/`，密码 `preview`。预览不会调用本机系统设置、执行 Shell、重启电脑或写入路由配置。它仅在回环地址上运行。Windows 没有 `/proc`，所以系统指标显示为空或不可用。

```powershell
python -m unittest discover -s tests -v
```

构建记录包含 LEDE 提交、FreshTomato 提交、所有 feed 提交、解析后的 `.config` 与测试日志。由于 feed 默认跟随各自分支，仅固定 LEDE 提交不足以保证以后逐字节复现；请保留记录。

## 原版 GUI 的许可说明

FreshTomato 仓库顶层提供 GPLv3，但不少 GUI 文件同时保留 `For use with Tomato Firmware only. No part of this file may be used without permission.` 的单独声明，例如上游 `www/status-overview.asp` 和 `www/tomato.js`。这些声明没有因移植而消失。本工程保留源码中的版权声明及上游许可证，构建时记录出处；**未将该 GUI 宣称为已经获得可用于 OpenWrt 的额外授权**。如需公开分发包含原版 GUI 的成品，应先向相关权利人核实适用许可。新增适配代码的许可见 [LICENSE](LICENSE)。
