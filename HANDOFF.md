# 本次会话交接说明

时间：2026-12-19 08:00 前。仓库：<https://github.com/KK8586/lede>

## 现在的最新状态

- 最新提交：`4f2d54c`（`Extend QEMU smoke test to every newly ported page`）。
- 本地工作区与 GitHub 已完全一致（`gh_push.py` 比较结果为 0 变化）。
- 最新提交的 `push` 触发的 CI `verify` 还在排队，因为同一分支的固件编译占用了 `concurrency` 槽位。
- 进行中的固件编译：`50407657549`（提交 `03f047f`，与最新提交只差 `smoke_qemu.py` 与文档），编译步骤正在运行，预计还需约 1 小时。

## 已经真实跑通的一次完整编译

`workflow_dispatch` 运行 [50388278662](https://github.com/KK8586/lede/actions/runs/50388278662)（提交 `3280788`）：

- `verify` 成功：下载上游界面、逐文件 Git blob 校验、Python 测试。
- `firmware` 成功：LEDE 编译、LuCI 残留检查、QEMU 启动、HTTPS 登录、真实 UCI 写入往返。
- 产物：`lede-x86_64-freshtomato-development`（约 390 MB），14 天内可下载。

该产物包含简体中文界面、DMZ、UPnP、DDNS 与静态路由。之后新增的功能只经过本地测试与 `verify`。

## 本次完成的功能

逐页清单见 [PROGRESS.md](PROGRESS.md)。归纳：

- 简体中文界面：`/zh-cn.js`，约 2500 条词条，运行时翻译，不改上游页面。
- 新增可写页面：DMZ、UPnP/PCP、DDNS、静态路由、访问限制、Samba、IPv6（DHCPv6-PD 与静态）、系统脚本、日志设置、WAN MAC、高级防火墙（仅 Ping 与 SYN cookies）、带宽限制、计划任务。
- 新增只读接口：`/cfg/<名称>` 配置备份下载、`/upnp.cgi` UPnP 租约、`/zh-cn.js` 词典。
- 测试：77 项本地单元/HTTP 测试全部通过。

## 仍需完成

- 等 `50407657549` 的固件编译结束并确认产物。
- 用最新提交再触发一次 `workflow_dispatch`，让产物与最新源码一一对应。
- 尚未接通：VPN、QoS、IP 流量历史、端口触发、NAS 的 FTP/媒体/BitTorrent/NFS/UPS、无线、HTTPS/SSH 管理入口、固件升级与配置恢复上传。

## 辅助脚本（本机临时目录）

`C:\Users\Administrator\AppData\Local\Temp\opencode\` 下：

- `gh_push.py`：按 Git Data API 上传变更（白名单见 `EXTRA_FILES`，新文件必须登记）。
- `gh_workflow.py`：`runs` / `jobs` / `dispatch` / `logs`。
- `gh_steps.py <run_id>`：列出某次运行的步骤状态。
- `gh_artifacts.py <run_id>`：列出产物。
- `gh_token.txt`：GitHub token。会话结束后可删除，届时上述脚本会失效。
- `verify_all.py`：用 Edge 无头模式检查各页面是否可写、标题是否正确。
- `preview_server.py`：本地只读预览（127.0.0.1:8099）。

## 注意

- Windows 上没有 `uci`/`tc`，所有写入路径只有单元测试覆盖，未在真实 OpenWrt 执行。
- 推送过于频繁会让旧的 `push` 运行被 GitHub 的 `concurrency` 取消，这是正常行为；只有 `workflow_dispatch` 会执行 `firmware`。
