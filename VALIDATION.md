# 本次本地验证

日期：2026-12-19。环境：Windows，Python 3.12.10。

- 77 项 Python 单元/HTTP 测试通过，覆盖 UCI 转换、完整校验后保存、错误拒绝、已有手工配置保护、登录与 CSRF、预览不写系统、LuCI 移除入口、模板解析、计划任务、简体中文界面、DMZ、UPnP、DDNS、静态路由、系统脚本、日志设置、WAN MAC、Samba、IPv6、访问限制、配置备份、高级防火墙、带宽限制与 UPnP 租约接口。
- 计划任务：验证保存时生成单行转义 UCI 命令、标记块 crontab、保留块外手工任务、0600 脚本文件、CRLF 归一化、禁用后清理与保留手工 cron、各类非法输入在调用 UCI 前拒绝，以及损坏的 crontab 标记在写入前拒绝；HTTP 测试确认原版计划任务页面以可写适配模式返回。
- 简体中文界面：测试校验注入的 `<script src="/zh-cn.js">`、`<html lang="zh-CN">`、登录后可读取 `/zh-cn.js`（`application/javascript; charset=utf-8`），以及词典为可解析 JSON、条目多于 500、每项键值均为非空字符串、不含 `</script` 和未替换占位符，并抽查关键术语。
- 176 个 FreshTomato 原始资源已按 Git blob 校验；检查的 GUI 提交为 `b9c271e7f09e9fe9d45560c9fddb91261e1964c4`。构建工作流默认仍获取运行时最新提交；汉化不修改这些文件。
- 全部 104 个原始 ASP/JSX 模板，以及生成的广告过滤页面别名，均能完成服务端解析。此项不代表每个页面的后端已实现，也不代表每个页面已完成浏览器验收。
- 浏览器验证：演示登录、原版概览与网络页面、原版严格解码器处理状态 Ajax 和服务状态 Ajax、未修改网络配置时序列化不产生虚假设置变化、不调用 NVRAM Shell 辅助命令。
- 汉化浏览器验证：用 Edge 无头模式加载 `basic-ident.asp`、`status-overview.asp`、`admin-sched.asp`、`basic-network.asp`、`advanced-firewall.asp`、`forward-basic.asp`、`nas-ftp.asp`、`vpn-wireguard.asp`、`basic-ipv6.asp`、`advanced-wireless.asp`、`tools-shell.asp` 的渲染结果，页面标题、菜单、按钮、标签和说明文本均为简体中文；仍为英文的可见文本仅剩技术专名（如 `Wiki`、`FWMark`、`Kill Switch`）与保留的国家代码，数量为个位数。
- DMZ/UPnP/DDNS：测试覆盖 DMZ 端口补集（默认排除 22/80/443）、源地址白名单、禁用后删除旧节、导出回页面；UPnP 位掩码与 `internal_iface` 列表、无 LAN 时拒绝、自定义配置拒绝、导出回页面；DDNS 打包串拆解为 `ddns` 服务节、未映射服务商与自定义取址拒绝、导出回页面。
- 静态路由：测试覆盖接口标签转换、CIDR 合并、网关省略、手工路由保护、旧托管节清理、重复路由拒绝、导出回页面的逐字节格式；页面渲染为可写模式且标题为简体中文。
- 系统脚本：测试覆盖 5 个脚本写入路径与权限边界、`firewall.user` 引用、`hotplug` 触发脚本、清空脚本后删除文件、超长与 NUL 在调用 UCI 前拒绝、从 UCI 导出回页面。
- 日志设置：测试覆盖 `system` 的 `log_file`/`log_size`/`log_ip`/`log_port`/`conloglevel` 写入、远程主机为空时拒绝、连接日志等未移植项在调用 UCI 前拒绝、从 UCI 导出回页面。
- WAN MAC：测试覆盖 `macaddr` 写入承载 WAN 的设备节、组播与非法格式拒绝、导出值为运行时实际地址。
- Samba：测试覆盖全局 `samba4` 节与 `ft_share_N` 共享写入、只读/隐藏/描述映射、需要认证但缺凭据时拒绝、手工共享与自定义配置整次拒绝、从 UCI 导出回页面。
- IPv6：测试覆盖 DHCPv6-PD 写入 `wan6` 与 LAN RA/DHCPv6/NDP、静态模式缺链路本地网关时拒绝、未移植服务类型整次拒绝、禁用时删除 `wan6`、从 UCI 导出回页面。
- 访问限制：测试覆盖 `rruleN` 解析为 `firewall` rule（目标、协议、端口、星期、时间窗）、跨午夜拆段、HTTP 关键字与排除列表等未移植项拒绝、从 UCI 导出回页面。
- 配置备份：测试覆盖打包只含 `etc/config` 与 `etc/freshtomato`、恢复写入与原样读取、拒绝包外路径（`etc/passwd`）。上传路由尚未接入，未在真实 OpenWrt 上执行下载。
- 高级防火墙：测试覆盖允许/阻止 WAN Ping 的 rule 生成与删除、TCP SYN cookies 写入与清理 sysctl 文件、Udpxy 等未移植项整次拒绝、从 UCI 反推页面状态。
- UPnP 租约：HTTP 测试确认登录后 `/upnp.cgi` 返回 `s:mupnp_data`，内容类型为 JavaScript。
- 带宽限制：测试覆盖规则写入 UCI 与生成 `bwlimit.sh`（HTB 速率、目标 IP、fwmark）、关闭后脚本只剩清理逻辑、连接数限制与其他桥在调用 UCI 前拒绝、从 UCI 导出回页面。页面渲染为可写模式。这些写入路径未在真实 OpenWrt 上执行。
- actionlint 1.7.12 对 `.github/workflows/build.yml` 检查通过；Python 源码编译检查通过。

**未执行：** 本次计划任务与汉化改动后的 GitHub Actions 实际构建与 QEMU 启动仍待新提交验证；Linux 目标上的 UCI 集成、真实网络转发、UEFI 启动、路由器实机验收也未执行。汉化词典是人工整理的结果，未逐条经过母语者审校；动态生成的错误文本若不在词典中会保持英文。工作流已编写这些检查中的一部分，但不能将“已编写检查”当成“检查已经通过”。

## GitHub Actions 实际结果

- `push` 运行 [50388223433](https://github.com/KK8586/lede/actions/runs/50388223433)：`verify` 成功（下载上游界面、逐文件校验、Python 测试）。
- `workflow_dispatch` 运行 [50388278662](https://github.com/KK8586/lede/actions/runs/50388278662)（提交 `3280788`）：`verify` 成功；`firmware` 的编译、LuCI 残留检查、QEMU 启动与 HTTPS 登录验证、产物上传全部成功，产出 `lede-x86_64-freshtomato-development`（约 390 MB）。
- 该产物对应的提交包含简体中文界面、DMZ、UPnP、DDNS 与静态路由；之后新增的访问限制、Samba、IPv6、系统脚本、日志设置、WAN MAC、高级防火墙与带宽限制只经过本地测试与 CI 的 `verify`（[50407657549](https://github.com/KK8586/lede/actions/runs/50407657549)），其固件编译尚未跑完。

当前只交付开发工程，不交付经验证的可刷固件；完整功能范围和限制见 README.md 与 PORTING.md。
