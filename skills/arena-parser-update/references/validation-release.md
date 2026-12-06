# 验证、安装与发布

## 便捷更新使用

仓库根目录先查看 `git status --short --branch`。需要同步远端且当前分支/工作树适合时用 `git pull --ff-only`；有未提交改动先保留，出现分叉不强制覆盖。

用户调用示例：

> 使用 $arena-parser-update，检查这份新版本 PCAP，修复失效字段并验证雷达。不要处理 PAK 密钥。

> 使用 $arena-parser-update，只接入我提供的新资产映射并重跑报告。

> 使用 $arena-parser-update，把已经验证的更新同步到原 GitHub 仓库。

## 安装技能

发布版本在仓库 `skills/arena-parser-update`。首次安装可复制整个目录到 `$CODEX_HOME/skills`，未设置时使用用户目录 `.codex/skills`。先检查同名技能是否已有本地修改，升级时比较后同步，不覆盖用户修改。安装不保证当前已启动会话即时重新发现技能；可从目录读取 SKILL.md，或在后续会话使用技能名称。

## 验证分层

1. 按实际修改运行专项测试，例如：

```powershell
python -m pytest -q test_tgcp_kind2_decrypt.py test_ue4_aesgcm_decrypt.py
python -m pytest -q test_uagame_equipment.py test_uagame_pak_mapping.py test_uagame_ownership.py
```

2. 对新旧捕获运行解析，比较认证计数、解析错误、身份冲突、未知字段以及关键状态变化。只有确有对应事件的字段才纳入实包验收。保留多局样本，避免仅对单局有效。
3. 跨模块或发布前运行 `python -m pytest -q`，分别报告通过和跳过。公开仓库缺原 PCAP/PAK 数据，一些测试明确跳过；不能把它们算作通过。
4. UI 变更用已存在服务和浏览器测试，检查倒放、正放、换局、装备转移/消失以及桌面/手机布局。`tools/test_radar_replay.cjs` 当前固定 27418 和两份历史样本；用新捕获时修改适配测试，不把旧测试结论套用新局。
5. 技能修改用 skill-creator 提供的 `quick_validate.py`，并检查引用文件及命令是否真实存在。无需为纯文档修改重跑全部解析测试。

## 发布

只有当前任务授权上传时才推送。遵循当前远端和分支，用户未要求不更换仓库、不 force push、不擅自修改许可。

- 文档记录具体改动、验证数据和剩余限制。包含真实版本/哈希时取自输入，不编造构建号。
- 审查暂存文件，排除 PCAP、完整逐包/玩家报告、会话密钥、CA 私钥、凭据、驱动二进制。支持解析的常量、schema 与已审核资产映射区别处理，不能一律删除十六进制字符串。
- 全量 `assets.json` 有 GitHub 大文件限制。当前已有映射通过移除 JSON 空白降至约 90 MB；若变大应评估分片/压缩加载/LFS，禁止静默删掉映射行。
- `git diff --cached --check` 后提交，推送成功后用 `git ls-remote origin refs/heads/<branch>` 对照本地 HEAD。失败时保留本地提交并说明具体原因，不宣称已上传。
- 不把项目内的本次授权写成技能永久授权；后续一次任务的发布意图仍以用户要求为准。
