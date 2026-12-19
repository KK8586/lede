# 实现与待完成事项

此文件记录本开发版本的边界，不能据此认定已完成整个 FreshTomato 后端。

## 已有实现

`scripts/fetch_gui.py` 在一次构建中先解析 FreshTomato 提交，再按该提交逐文件下载，使用 Git blob SHA-1 核对原始内容，并写入 SHA-256 清单。不会把不同提交的页面混在同一镜像中。

`scripts/build_gui.py` 处理上游用于区分功能/芯片的标记，准备包内资源。保留完整菜单和不支持页面的来源。Broadcom 无线相关代码不会在后台当作 OpenWrt 配置执行。

`template.py` 只解释允许的 ASP 函数和字面量参数，不使用 Python/JavaScript `eval`。动态数据使用原版 `decodeData` 要求的单引号字面量及转义。Ajax 的模板注释在插入数据前移除，保留磁盘上的原始版权注释。

`uci_backend.py` 将支持的设置翻译为 UCI 命令，先完整校验，再在临时目录对 UCI 文件副本应用命令；检查没有并发更改后替换真实文件。不会把整个 Tomato 表单写进一个假 NVRAM 字典。它可以处理正常失败回滚，但跨多个文件的替换不能保证断电原子性，也没有实现网络应用后的超时自动回退。

`server.py` 绑定 LAN IPv4，使用 root shadow 密码校验，HTTPS、会话 Cookie、CSRF 和登录限速。只读预览明确拒绝写配置和执行系统操作。Shell 页面由已登录管理员主动运行，是 root 命令执行入口。

`port.js` 适配原版表单提交、网桥名称差异和错误显示。未适配设置会整次拒绝，不能先保存一半。服务重载失败在系统日志记录，不会回滚已经写入的 UCI 文件。

`admin-sched.asp` 的计划任务配置存入 `/etc/config/freshtomato` 的 `schedule` 节（多行命令转义为单行 UCI 值）；保存前完整校验时间、星期、命令长度和 crontab 标记。自定义命令以 0600 权限写入 `/etc/freshtomato/schedules/cN.sh`，在 `/etc/crontabs/root` 的 `freshtomato-ui scheduler` 标记块内生成条目，保留块外手工 cron 行，并重启 cron 服务。重连任务执行 `ifdown wan; sleep 2; ifup wan`；重启任务执行 `/sbin/reboot`。该功能尚未在固件中运行验证。

`files/zh-cn.js` 是简体中文运行时翻译层，由 `template.py` 注入每个 `.asp` 页面的 `<head>`（同时把 `<html lang>` 改为 `zh-CN`），由 `server.py` 在登录后提供 `/zh-cn.js`。词典为英文原文到简体中文的对象字面量，覆盖菜单、页面标题、字段标签、选项、按钮、状态提示、帮助段落和对话框文本；翻译保留首尾空白与占位符，跳过 `script`/`style`/`code`/`pre`/`textarea` 的正文，但会翻译 `textarea` 的 `placeholder`。`MutationObserver` 处理之后动态插入的节点与属性，`alert`/`confirm`/`prompt` 被包装为自动翻译。`upstream-www` 下的上游文件保持逐字节一致。

DMZ 写入 `firewall.ft_dmz_0`（DNAT、`src wan`、`dest lan`、`tcp udp`、`dest_ip`）；保存时先删除同名旧节。选择“保留路由器远程访问”时，`src_dport` 以补集形式列出所有端口，跳过 22 和界面自身端口，这依赖 `/etc/config/freshtomato` 的 `ui` 端口值。源地址白名单以 `add_list ...src_ip` 写入并限制 16 条。

UPnP/PCP 写入 `/etc/config/upnpd`：`enabled`、`enable_upnp`、`enable_natpmp` 由 Tomato 的位掩码拆分，`secure_mode` 取反“允许第三方转发”，`internal_iface` 只列已启用且被勾选的 LAN 桥。没有安装 `miniupnpd` 时写入会成功但服务无法重启，页面状态会显示为未运行。

DDNS 将 Tomato 的 `ddnsxN` 打包串（7 段 `<` 分隔）拆解为 `/etc/config/ddns` 的 `config service 'ft_ddnsN'`：`service_name`、`domain`、`username`、`password`、`interface wan`、`ip_source interface`、`ip_interface wan`、`check_interval`/`force_interval`、`use_https 1`。反向读取时把已映射的 `service_name` 还原为 Tomato 服务商 id，未映射的自定义条目按 `custom` 回填。多 WAN、OpenDNS 作 DNS、通配符/MX、自定义取址接口和未映射服务商均整次拒绝。

静态路由把网格行（`目标<网关<掩码<度量<接口<描述`）转换为 `/etc/config/network` 的 `ft_route_N` 节：目标与掩码合并为 CIDR，`0.0.0.0` 网关省略，接口标签 `LAN0`/`WAN0`/`MAN0` 映射到 `lan`/`wan`。存在非 `ft_route_*` 的既有路由节时整次拒绝，避免覆盖手工 `uci add network route`；`dhcpc_33`/`dhcpc_121` 与 `dr_*` 只接受默认值。

系统脚本保存到 `/etc/freshtomato/scripts/{init,shutdown,firewall,wanup,mwanup}.sh`（0700，原子写入），脚本正文同时以转义形式存入 `/etc/config/freshtomato` 的 `scripts` 节，因此备份配置即可带走脚本。`firewall.sh` 由 `/etc/firewall.user` 引用，`wanup.sh` 由 `/etc/hotplug.d/iface/99-freshtomato-wanup` 在 `ifup` 时调用。保存前检查 UTF-8 字节上限（防火墙 8192，其余 4096）、NUL 字符；存在 `sh` 时先做语法检查，语法错误不写入。该功能等于把 root 代码执行交给管理员，与已有 Shell 页面一致。

日志设置写入 `/etc/config/system`：`log_file` 控制是否写入 `/var/log/messages`，`log_size` 为轮转大小（KB），远程日志写 `log_ip`/`log_port`/`log_proto=udp`，最低级别按 Tomato 1..8 映射到 `conloglevel` 0..7。连接日志（`log_in`/`log_out`/`log_limit`）、Web Monitor、自定义日志路径、dropdups 与日志标记没有等价实现，勾选时整次拒绝。

WAN MAC 页面只支持修改 `wan_mac`：写入承载 WAN 的 `config device` 节（`macaddr`），空值删除该选项。校验 6 组十六进制并以最低位判断单播；无线 MAC 与“恢复出厂 MAC”不适用。改 MAC 需要重启相关设备，页面自身已有确认提示。

Samba 页面把共享表（`名称<目录<描述<访问级别<隐藏`，行间 `>`）转换为 `/etc/config/samba4`：全局节写 `enabled`、`interface`、`workgroup`、`description`、`homes 0`、`server_min_protocol`；共享写 `ft_share_N`（`name`、`path`、`read_only`、`guest_ok`、`create_mask 0644`、`dir_mask 0755`、可选 `browseable 0` 与 `comment`）。`smbd_enable=1` 为免认证（`guest_ok 1`），`=2` 为需要用户名密码（写入 `users`，且拒绝 `root`）。存在非 `ft_share_*` 的共享时整次拒绝；自动共享 USB 分区、自定义 Samba 配置与客户端代码页没有等价实现。

IPv6 只实现“DHCPv6 带前缀委派”和“静态 IPv6”。前者写 `network.wan6`（`dhcpv6`、`device @wan`、`reqaddress try`、`reqprefix auto`），后者写 `ip6addr`/`ip6gw`（网关必须是链路本地地址）；两者都把 DNS 写入 `wan6.dns`，并按“为 LAN 启用”复选框设置 `dhcp.lan` 的 `ra`/`dhcpv6`/`ndp`。禁用时删除 `wan6`，但若 `wan6` 已被其他协议接管则拒绝。6to4、6in4、6rd、6rd-pd、手动配置、自定义 DUID/IA 标识、仅请求 PD、快速提交与禁止释放 PD 都整次拒绝。

访问限制把每条形如 `enabled|begin|end|days|targets|rules|http|httpmask|desc` 的 `rruleN` 解析后展开为多条 `firewall` rule：每个 MAC/IP 目标 × 每个协议/端口条目 × 每个时间窗各生成一条 `ft_rrule_K_N`，`src lan`、`dest wan`、`target REJECT`，`weekdays` 与 `start_time`/`stop_time` 控制生效时间；开始时间大于结束时间时拆成“当天到 23:59”和“00:00 到次日结束”两段。HTTP 关键字、ActiveX/Flash/Java 过滤、IPP2P/Layer7 与 `!` 排除列表没有等价实现，出现时整次拒绝。由于防火墙规则是“阻止指定目标”，语义与 Tomato 的“仅允许这些目标”相反时（排除列表）无法表达，这也是拒绝排除列表的原因。

配置备份下载由 `server.py` 的 `/cfg/<名称>` 与 `/config-backup.tar.gz` 提供：`uci_backend.config_backup()` 把 `etc/config` 与 `etc/freshtomato` 打包成 gzip tar（成员权限 0600、属主 root），使用 `Content-Disposition: attachment` 返回。`restore_config()` 已实现成员白名单、路径穿越检查、大小与数量上限以及原子写入，但还没有接入上传路由，页面保持只读，避免上传任意文件；接入前需要 multipart 解析与上传体积限制。

NFS 服务器把导出行（`目录<客户端<访问<同步<子树检查<其他选项`）写成 `/etc/config/nfsd` 的 `ft_nfs_N` 共享节：`path`、`clients` 列表、`options` 列表（`rw`/`ro`、`sync`/`async`、`subtree_check`/`no_subtree_check`，以及 root_squash、insecure、crossmnt 等受限集合）。客户端必须是 IPv4 地址、子网或 `*`；目录必须是绝对路径且不重复。存在非本界面创建的共享时整次拒绝；NFSv2 兼容开关没有等价实现，勾选时拒绝。

QoS 只实现 HTB 模式：10 个优先级类的出/入百分比（`rate-ceil` 逗号分隔）换算为 kbit 写入 `/etc/freshtomato/qos.sh`，脚本在 WAN 出口建 HTB 根类、用 `ifb-qos` 镜像入口流量，并在 `FTQOS` 链里按地址/协议/端口/DSCP 打 fwmark，再由 `tc filter ... fw` 分到对应的类；叶子队列可选 sfq/pfifo/codel/fq_codel。`qos_default` 决定未分类流量的默认类（mark = 类索引 + 1）。校验要求：类名恰好 10 个且不含空格、百分比 0..100、`ceil >= rate`、单向速率合计不超过 100%。CAKE 模式、每连接统计、TCP Vegas、IPP2P、Layer7、ATM/PTM 封装与链路开销调整没有等价实现，出现时整次拒绝；按转移字节分类（bcount）会被接受但忽略，因为实现只按地址/协议/端口/DSCP 匹配。与带宽限制脚本同时启用会争用同一接口的根队列，文档建议二者择一。

媒体服务器把目录表（`目录<媒体类型`，行间 `>`）写入 `/etc/config/minidlna`：每个条目转为 `media_dir` 的 `类型,路径` 形式（空类型表示全部媒体），并设置 `enabled`、`port`、`interface`、`db_dir`、`inotify`（对应“自动扫描”）。TiVo、严格 DLNA 与自定义配置没有等价选项，勾选或填写时整次拒绝；目录必须是绝对路径。

IP 流量实时页面通过 `update.cgi?exec=iptmon` 取得数据：读取 `/proc/net/nf_conntrack`，把每个连接 `bytes=` 计数按 LAN 侧地址聚合（LAN 作为源计入 `tx`，作为目的计入 `rx`），输出为 `iptmon={'地址':{rx:…,tx:…}}`，格式与原版 `decodeData` 的 `o:` 约定一致。由于 conntrack 只保留存活连接，这里的数值是“当前连接累计字节”，页面自身的差分逻辑会把它转成速率；连接关闭后计数消失，所以不是历史统计。`cstats` 历史文件、按连接明细页仍未实现，相关页面保持只读。

管理访问页面只实现不会锁死管理员的部分：`https_enable=0` 直接拒绝；`http_enable` 决定 `ui.http_port` 是否留空；HTTP 与 HTTPS 端口写入 `ui` 节并要求互不相同；SSH 的开关、端口、密码认证与 `Interface wan` 写入覆盖式生成的 `/etc/config/dropbear`（只保留一个 dropbear 节），随后重启或停止 dropbear。SSH 端口转发、MOTD、telnet、IPv6 监听、JFFS 卸载、Web 脚本与远程升级没有等价实现，勾选时整次拒绝。写 dropbear 意味着这会替换掉手工的 dropbear 配置，属于有意为之的简化，文档中已注明。

广告过滤把列表（`启用<URL<描述`，行间 `>`）存入 `/etc/config/freshtomato` 的 `adblock` 节，并渲染 `/etc/freshtomato/adblock.sh`：逐个下载到 `$BASE/listN.txt`，用 `sed` 去掉注释与多余字段后转成 `address=/域名/0.0.0.0` 写进 `/tmp/freshtomato-adblock.conf`，复制到 `/etc/freshtomato/adblock.conf` 并重载 dnsmasq；白名单域名从输出里删除。存储路径限定在 `/mnt`、`/tmp`、`/etc`、`/overlay` 之下，列表数上限 40，URL 必须是 http(s)。原版页面的状态区依赖 Tomato 的 `/usr/sbin/adblock`，这里不提供，状态区域会保持空白；百分比与按清单内存统计没有等价实现。

连接跟踪把页面上的 `ct_max`、`ct_hashsize`、10 个 TCP 状态超时、UDP 两个超时与通用/ICMP 超时写成 `/etc/sysctl.d/10-freshtomato-conntrack.conf`，并逐条 `sysctl -w` 立即生效；读取时把该文件反向解析回页面字段，未出现的键留空由页面填入默认值。连接跟踪辅助模块（SIP/FTP/PPTP/H.323/RTSP）、Layer7 过滤、IPSec 直通、TTL 调整与 NAT 调优在本目标没有等价实现，勾选时整次拒绝。哈希表大小在这里以 `nf_conntrack_buckets` 表述，修改后新值在下次模块加载时更明显，但写入本身不需要重启。

高级防火墙只实现两个安全项：`block_wan` 关（允许 Ping）时生成 `firewall.ft_allow_ping`（`src wan`、`dest device`、`proto icmp`、`icmp_type echo-request`、`target ACCEPT`），开时删除该节；`ne_syncookies` 写入 `/etc/sysctl.d/10-freshtomato.conf` 并立即 `sysctl -w`，关闭时删除该文件。ICMP 限速、强制 IGMPv2、组播直通/快速离开、Udpxy、WAN DHCP 直通、黑洞路由、DSCP 修复、SNAT 快速路径与严格输入策略都整次拒绝——这些会改变防火墙默认策略，误配会让管理员失去访问。

UPnP 活动端口列表由 `/upnp.cgi` 提供：读取 `/var/run/miniupnpd.leases`（或 `/tmp` 下的同名文件），按 `proto ext_port client int_port [timestamp] desc` 格式化后作为 `s:mupnp_data` 返回；`port.js` 中的 `upnp.start()` 每 5 秒轮询并用页面原生的 `refresh()` 重绘表格。租约文件不存在时返回空串，页面显示空表。

带宽限制把网格（`启用<目标<下行速率<下行上限<上行速率<上行上限<优先级<TCP<TCP/UDP<描述`）存入 `/etc/config/freshtomato` 的 `bwlimit` 节（每条规则一个转义后的 `ruleN`），并生成 `/etc/freshtomato/bwlimit.sh`：在 `br-lan` 上建立 HTB 根类，在 `ifb-bwl` 上建立上行根类，用 `iptables -t mangle` 的 `FTBWL` 链按目标打 fwmark，再由 `tc filter ... fw` 分到各自的类；`freshtomato.init` 启动时执行 `bwlimit.sh apply`。只支持 LAN0，IP 范围、每规则 TCP/UDP 连接数上限与其他桥都整次拒绝。

## 仍需进行的工作

| 阶段 | 工作 | 完成依据 |
| --- | --- | --- |
| 首次云编译 | 上游包依赖、内核/工具链、磁盘空间、Python 目标运行环境 | GitHub Actions 实际成功；失败则按日志修复 |
| 固件启动 | HTTPS 启动、root 密码设置、真实 UCI 持久化、默认网络、LuCI 根目录审计 | workflow 的 QEMU 测试；当前尚未执行 |
| 网络验收 | DHCP/静态/PPPoE、LAN 改址、DHCP 续租、DNS、DNAT、服务重载 | 两台 VM 或真实 WAN/LAN 设备之间验证数据流 |
| 运行鲁棒性 | 重启后保存、服务重载失败、断电恢复、改址后的会话恢复、并发编辑 | 故障注入与实机验证 |
| 高级功能 | IPv6、DDNS、UPnP、VPN、QoS、NAS、统计历史、应用管理、备份/恢复/升级 | 每页有对应 OpenWrt 配置与运行状态适配、测试及迁移策略 |
| 其余镜像 | UEFI、squashfs、不同网卡和磁盘控制器 | 相应镜像启动与设备测试 |
| 发行条件 | 界面授权、来源/许可证、镜像和源码归档 | 上游许可得到澄清并完成相应分发要求 |

目前不能使用原版 FreshTomato 的 NVRAM 配置备份、升级镜像或 Broadcom 驱动模块。
