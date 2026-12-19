# 网络密钥与解析入口

这里只处理抓包中的网络会话材料。PAK 密钥和驱动读进程不属于此技能范围。

## 密钥从哪里来

| 层 | 当前源码依据 | 失败时检查 |
| --- | --- | --- |
| TCP/TGCP | `tgcp_kind2_decrypt.py` 重组 TCP，从当前捕获的 `0x1002 ServerHello` 获取 TGCP 会话材料，并校验业务帧结构 | 是否包含握手、TCP 重传/缺段、TGCP 端口、消息版本与同局流选择 |
| UE4 UDP | `ue4_session.py` 从 Lobby `0x1002`、TGCP `0x4013` 战局分配消息取得 DS 端口和 `AesKeyStr`，派生密钥后验证 GCM 标签 | 是否有分配消息、UDP 端口/方向/会话一致、是否混合多局、认证计数 |
| 固定算法参数 | `derive_key` 和包格式实现中的常量 | 固定盐、位偏移与序列化规则不是用户会话 key；有版本证据才修改 |

现有自动发现流程不需要网上找网络 key，也不使用上一局的 key。数字消息类型和派生算法是当前实现，未来版本必须重新验证。密钥由用户在本地提供时，不在回复、日志、提交中输出明文，不使用 `--show-aes-key` / `--show-derived-key` 做日常诊断。需要手动 `--port` 和 `--aes-key-str` 的场景，先查看帮助；命令行参数可能进入历史或进程参数，优先修复抓包自动发现路径。

## 便捷解析

在仓库根目录运行，使用新输出目录，保留旧报告供对比：

```powershell
python -m pip install -r requirements.txt
python uagame_state_replay.py --pcap C:/captures/new-match.pcap --catalog evidence/items.json --output-dir output/new-match
```

入口顺序：`ue4_session.py` → `uagame_exports.py` → server/client content → 组件状态 → 归属与目录关联 → JSON 报告 → 可选 `--ezdata-dir` protobuf 时间线。`--catalog` 自动使用存在的 `evidence/pak-asset-mapping/assets.json` 和 `evidence/audited-asset-registry.json`；这里只读取已有映射，不解包。`ue4_aesgcm_decrypt.py` 保留为手工提供候选的调试入口。

分层定位时：

```powershell
python ue4_aesgcm_decrypt.py C:/captures/new-match.pcap --output output/network-check/udp.jsonl
python uagame_state_replay.py --udp output/network-check/udp.jsonl --output-dir output/udp-check
```

UDP-only 缺 TCP 身份关联，不能带 `--catalog`；不应把因此减少的物品身份误认为 UDP 解码退化。`--tgcp-port` 仅在独立 UDP 解密入口可覆盖；主入口目前未转发此参数，修改前确认真实需要。

## 诊断顺序

1. 确认输入是现有 reader 支持的经典 PCAP；不要把 PCAPNG 扩展名改成 PCAP 冒充转换。
2. 核对 TGCP 流完整性与分配消息。默认 TGCP 端口为 28062，实际以捕获证据为准。
3. 记录 UDP 总数、认证成功数、未匹配数及双向分布，只记录摘要，不倾倒明文或密钥。
4. 认证失败时先检查会话选择和 framing；有新版本证据才修改派生/解析算法。
5. 若缺握手或分配消息，明确需要从连接/进局之前开始的新捕获，或用户本地已有的同局会话材料。现有数据不能恢复就停止该层，不伪造明文、不启动 PAK/驱动工作。

相关测试：`test_tgcp_kind2_decrypt.py`、`test_ue4_aesgcm_decrypt.py`、`test_uagame_udp_probe.py`。增加乱序、重传、截断或错误标签测试时应对应实际缺陷，保留正确认证与错误输入拒绝。
