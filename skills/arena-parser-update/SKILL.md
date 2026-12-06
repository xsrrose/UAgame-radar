---
name: arena-parser-update
description: Maintain the xsrrose/- Arena Breakout PCAP parser and RadarWindows replay integration after game updates; diagnose captured network-session decryption, replication schemas, field joins, existing item mappings, and replay regressions. Excludes PAK key recovery and archive unpacking.
---

# 暗区解析器更新

维护现有 PCAP 解密、字段解析与雷达回放工程。用户已明确放弃 PAK 密钥工作：不要寻找、提取、验证 PAK 密钥，不调用驱动，不读取游戏进程，不启动解包任务。可读取已有物品目录、资产映射和用户提供的新映射数据。

## 定位工程

- 仓库：`https://github.com/xsrrose/-.git`。以用户当前 checkout 为准；先确认 `git status`、当前分支和远端，保留已有修改。
- 此技能可安装在全局 skills 目录，不能假定它的父目录就是仓库。用当前工作区中 `uagame_state_replay.py`、`ue4_aesgcm_decrypt.py`、`radar/RadarServer/www` 定位工程。
- 仓库副本与历史研究目录可能同时存在；修改前确认运行服务用的是哪份源码。
- 不使用 `ares-transform-update` 技能；本流程不依赖它。

## 按任务读取

- 新 PCAP、解密失败、询问网络密钥来源：读 [network-session.md](references/network-session.md)。
- 游戏更新、字段错误、AI 装备缺失、映射或雷达异常：读 [update-workflow.md](references/update-workflow.md)。
- 验证、同步到 GitHub、技能安装：读 [validation-release.md](references/validation-release.md)。

先读取仓库对应模块与 `--help`，参考命令是当前接口示例，不可忽略接口后续变化。普通维护不等于自动发布授权；用户要求同步/上传时再提交和推送。

## 判定规则

1. 定位首个失效层：TCP/TGCP → UDP 认证 → 位流/分片 → 导出与签名 → 字段状态 → 身份/归属 → 回放显示。后层显示缺失不能直接归咎于密钥。
2. 只接受通过 GCM 标签认证的 UDP 明文。不能关闭校验、用可读字符串替代认证或硬编码历史会话 key。
3. 新字段须绑定类签名、有效位范围和事件来源。SDK 内存偏移不是网络 handle；checksum 不是物品 ID。
4. 保持未知、明确空槽和明确 false 的区别。无热成像事件不能证明未安装；无甲胸挂不是防弹衣；血量未知上限不能写成固定值。UI 的推定显示不可回写成网络事实。
5. NetGUID 仅在本局生命周期内有效。不要用特定 AI ID、武器型号或用户标注作为解析分支；用组件、所有权及状态差分验证。
6. 补映射使用现有表和独立身份锚点，保留冲突拒绝。无法建立可靠关联时给出证据缺口，不追查 PAK 密钥。
7. 将“源码已覆盖”“测试通过”“实包有观测”“所有版本适用”分别报告。不能用修改未知值文案宣称解析已补齐。

## 完成条件

实现当前授权范围内可验证的修复，运行相关测试，记录失效层、证据、改动与剩余限制。因缺少握手、状态样本或匹配构建的 schema 而停下时，指出最小所需材料；不要重复运行无新证据的尝试。上传时核对远端提交号后才报告成功。
