# 移植进度

更新：2026-12-19。此文件列出目前**已经接通哪些页面后端**、哪些仍是只读，以及已知限制。所有“已实现”都只代表有适配代码和本地单元/HTTP 测试，**不代表已在固件实机验证**。

## 已完成（页面可保存）

| 页面 | 状态 | 写入位置 |
| --- | --- | --- |
| `basic-ident.asp` | 已完成 | `system` 主机名、`dhcp` 域名 |
| `basic-network.asp` | 已完成 | `network` 的 LAN/WAN（DHCP、静态、PPPoE）、`dhcp` 地址池 |
| `basic-time.asp` | 已完成 | `system` 时区、`ntp` 服务器与开关 |
| `basic-static.asp` | 已完成 | `dhcp` 的 `ft_host_N` 绑定 |
| `basic-ddns.asp` | 已完成 | `ddns` 的 `ft_ddnsN`（已映射服务商，仅主 WAN） |
| `basic-ipv6.asp` | 部分 | `network.wan6`（DHCPv6-PD、静态）、LAN RA/DHCPv6/NDP |
| `forward-basic.asp` | 已完成 | `firewall` 的 `ft_forward_N` |
| `forward-dmz.asp` | 已完成 | `firewall.ft_dmz_0`（全部端口，可排除管理端口） |
| `forward-upnp.asp` | 部分 | `upnpd` 配置；活动端口列表来自 miniupnpd 租约 |
| `advanced-routing.asp` | 已完成 | `network` 的 `ft_route_N` |
| `advanced-mac.asp` | 部分 | WAN 设备 `macaddr` |
| `advanced-firewall.asp` | 部分 | WAN Ping 策略、TCP SYN cookies；其余选项拒绝 |
| `bwlimit.asp` | 部分 | `freshtomato.bwlimit` + `/etc/freshtomato/bwlimit.sh`（HTB/ifb/fwmark，仅 LAN0） |
| `restrict.asp` / `restrict-edit.asp` | 部分 | `firewall` 的 `ft_rrule_K_N`（按 MAC/IP、协议、时间窗） |
| `nas-samba.asp` | 部分 | `samba4` 全局节与 `ft_share_N` |
| `admin-sched.asp` | 已完成 | `freshtomato.schedule` + `/etc/crontabs/root` 托管块 + `schedules/*.sh` |
| `admin-scripts.asp` | 已完成 | `freshtomato.scripts` + `/etc/freshtomato/scripts/*.sh` + 防火墙/hotplug 挂接 |
| `admin-log.asp` | 部分 | `system` 的 `log_file`/`log_size`/远程 syslog/`conloglevel` |
| `status-overview.asp`、`status-devices.asp`、`status-log.asp`、`bwm-realtime.asp` | 已完成 | 读取 `/proc`、`ubus`、租约与 `logread` |
| `tools-shell.asp`、`tools-ping.asp`、`tools-trace.asp`、`tools-wol.asp` | 已完成 | 本机命令 |
| `about.asp` | 已完成 | 静态信息 |

此外登录后可用：`/zh-cn.js`（简体中文运行时翻译）、`/cfg/<名称>`（配置备份下载）、`/upnp.cgi`（UPnP 租约）。

## 仍为只读（后端未接通）

VPN（OpenVPN/PPTP/Tinc/WireGuard）、QoS、IP 流量历史、端口触发、NAS 的媒体/FTP/BitTorrent/NFS/UPS、TomatoAnon、无线相关（本目标无 Broadcom 无线）、HTTPS/SSH 管理入口调整、固件升级与配置恢复。

这些页面的保存按钮会被拦截并提示“此页面后端尚未移植”；后端对未适配字段整次拒绝，不会只保存一部分。

## 通用限制

- 只有单 WAN；多 WAN、MAN、failover 未实现。
- 没有 NVRAM 持久层，所有状态在 UCI 中；备份配置即备份 UCI 与 `/etc/freshtomato`。
- 修改 LAN 地址、防火墙默认策略、管理端口等高风险操作在界面上受限或被拒绝。
- 简体中文词典是人工整理的，未逐条母语审校；不在词典中的动态文本会保持英文。
