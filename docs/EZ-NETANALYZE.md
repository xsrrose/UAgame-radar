# Ez_ABINetanalyze UDP 解密解析与资源映射恢复报告

## 仓库集成

本仓库已直接包含恢复后的运行源码，不依赖外部 `analysis` 目录：

- `ue4_session.py`、`udp_protocol.py`：Lobby 会话发现与 UDP AES-256-GCM 认证。
- `replication_packets.py`、`replication_content.py`、`replication_layout.py`、
  `replication_position.py`、`repl_parser.py`、`state_projection.py`：位流、复制布局、
  状态事件与目录身份投影。
- `ezdata_schema.py`、`evidence/ezgame.proto`、`radar_ezdata_bridge.py`：Ezdata 消息的
  Protobuf 编码、解码、时间线生成与雷达展示字段。
- `resource_mapping.py`、`path_catalog.py`、`evidence/ez-resources/`：物品/容器目录、
  路径目录、恢复 ID 及压缩资源包；统计见该目录的 README。
- `replication_pipeline.py`：独立消费单包、标记流或文件并生成快照/Ezdata 源码入口。

完整 PCAP 一步生成状态报告与 Ezdata 时间线：

```powershell
python uagame_state_replay.py `
  --pcap "C:\captures\1233.pcap" `
  --catalog evidence/items.json `
  --output-dir output\1233\report `
  --ezdata-dir output\1233\ezdata `
  --ezdata-raw-packet 13777
```

## 结论与验证边界

已完成以下离线链的源码级恢复和可运行实现：

1. `BaseItem.Bin` / `BaseContainer.Bin` 的资源解密、LZMS 解压、JSON 解析与身份映射。
2. 抓包中的 IPv4/UDP、两位位移还原、AES-256-GCM、明文记录、TLV 资源消息，以及
   Lobby TCP 的 `0x1002` / `0x4013` 引导链。
3. 解密后标准消息体的递归 TLV、UTF-8 文本、`0x08100001` / `0x08100003`
   专用字段、DS/资源 descriptor 分类，以及 `f4/f8` 扩展头的外层结构提取。
4. 认证后 UDP 的 packet/Bunch、export/spawn/content、分片重组、`0x146da0` 标记流、
   路径 ID 表、`0x141a40` 运动属性、签名门控 RepLayout schema 解码、actor/物品/
   容器状态投影、世界坐标到雷达坐标转换，以及 `Ezdata` protobuf 输出。
5. 多锚点物品/容器目录映射、未知/空槽/false 区分、生命周期 tombstone、容器子物品
   与资源冲突/歧义拒绝，以及 `Ezdata.ez` 编码/解码和雷达实体视图。

当前验证状态分为五层：

- **源码已覆盖**：反编译控制流、常量、字段偏移和调用顺序已与下列 RVA 对齐。
- **合成测试通过**：真实资源包已成功解码；UDP、PCAP、PCAPNG、TLV、资源冲突和 CLI
  端到端路径均由合成夹具通过。
- **Lobby 实包验证通过**：六份捕获中三份完成 `0x1002` 自动取 key 与 `0x4013`
  AES-128-CBC 全量解密，共得到 534 条标准记录和 73 个扩展头帧；另外三份无可用
  `0x1002` key。使用镜像内原始 `FileDescriptorProto` 对全部标准记录和扩展 body
  （含 0..64 字节偏移）做完备性扫描，`Ezdata.ez` 命中均为 0。
- **UDP GCM 实包认证通过**：`1233.pcap` 的 `0x1002` → `0x4013` → DS allocation
  `AesKeyStr` 链自动恢复同局 UDP key，10,837/10,843 个 UDP 数据报通过
  AES-256-GCM 标签认证；另 6 个为未匹配或非该会话明文。认证明文已完成完整
  UE4 packet/Bunch、export/content、RepLayout、字段状态与目录映射。
- **自备明文接入与 Ezdata 输出通过**：`ue4_session.py` 输出的安全 UDP JSONL
  可直接交给完整 schema 状态重放；实包得到 367 个目录身份绑定、31 个 AI 与
  1 个本地玩家，并生成 3,047 帧 `Ezdata.ez` protobuf 时间线。

原始输入保持不变：

- `Ez_ABINetanalyze.exe`：26,512,384 字节，SHA-256
  `9037281364a1923c0de5c8454766f00b9ff3d33826d6e37c2300e9778887ab24`
- `BaseItem.Bin`：231,580 字节，SHA-256
  `ab8eed3c5d6d793421eb3b65e93e0c7b19fecc577abd46d8164066580f5c7237`
- `BaseContainer.Bin`：19,518 字节，SHA-256
  `d2dfb6fb4eb2f28b4c9d3537804476bd0e3b0fd9d5c89c01c79156e40ba95be4`

实包验证输入保持不变：

- `暗区123.pcap`：7,002,986 字节，SHA-256
  `7da340cb88f29458b43a674898ff1c1c8048223ba16b569ea04a379be628ace2`
- `1233.pcap`：6,089,612 字节，SHA-256
  `e2e153322ff1ff1a1800b8cf6ac8b6d5c1bd2028d0d95cba92d9ff30c4eed62b`

## 1233.pcap 实包认证与解析结果

### 网络会话材料

Lobby 端口 28062 的 14,973 个包中，660 个属于 TCP 会话，重组为 439 帧：

- `0x1002` ServerHello 1 帧，取得 16 字节 Lobby key；
- `0x4013` 380/380 帧通过 AES-128-CBC 解密，0 失败；
- 243 条标准记录、32 个 `f4/f8` 扩展头帧、1 个 DS allocation；
- allocation 位于 `0x080001A1` 内嵌资源消息的 field 5，内容为 32 字符
  `AesKeyStr`；其 SHA-256 前缀为 `7cef7fbcb865f975`；
- UDP key 为 `SHA-256(KEY_SALT || AesKeyStr)`；16 字节 `0x1002` key 只参与
  Lobby 的 AES-128-CBC，不是 UDP key。

分配消息给出 DS 地址和端口；测试构建对该端口共找到 10,843 个 UDP 数据报：

| 项目 | 数量 |
| --- | ---: |
| AES-256-GCM 标签认证成功 | 10,837 |
| 未匹配或非该会话明文 | 6 |
| c2s / s2c | 4,068 / 6,769 |

自建 `ue4_session.py` 与独立的
`ue4_aesgcm_decrypt.py` 对 10,837 条输出逐字段比较，0 差异。
输出 JSONL 的 `packet_index` 统一为 1 基 Wireshark 帧号。工具只输出
`aesKeyStrSha256Prefix`，不打印 Lobby key、`AesKeyStr` 或派生 UDP key；带有原始
Lobby identifier 的中间文件已从交付输出移除。

### 认证明文到状态对象

自建 `replication_pipeline.py` 对认证 packet bytes 的边界解码结果：

| 层级 | 结果 |
| --- | ---: |
| packet 精确 tiling | 10,837 / 10,837，0 错误 |
| export Bunch | 1,103 |
| 服务端逻辑 Bunch | 9,582 |
| content block | 19,623 |
| actor / subobject block | 8,262 / 11,361 |
| RepLayout block | 6,195 |
| 完成重组链 | 1,099，0 未完成 |

完整字段 schema 重放位于 `uagame_state_replay.py`，同一份
自建 UDP JSONL 实跑结果为：

- 10,837/10,837 tiled，0 schema error；
- export 路径来源：`short_name_index` 11,170、`guid_lookup` 860、`string` 392；
- 本地身份：成功绑定本地 actor、PlayerState、名称和 Team 引用；本仓库不保存该局的
  名称、actor 编号和 Team 编号；
- 角色分类：32 个角色，31 个 AI、1 个玩家、0 unknown；
- 本地移动 2,386 条、枪械 RPC 6 条、距离观测 217 条、弹药增量 51 条、
  物品栏事件 378 条、通用物品栏事件 53 条、丢弃事件 2 条；
- 扩展状态 1,143 条、角色状态 215 条、装备事件 47 条；
- 目录身份绑定 367 条：PAK Blueprint 339、TCP InstId 9、同局 archetype 13、
  审计资产指纹 5、死亡命中护甲 1；冲突拒绝，未解析实例 0。

这份由自建 `ue4_session.py` JSONL 产生的报告，与直接从 PCAP 重放的报告相比，
21 个 summary 字段，以及 ground/equipment/inventory/ammo/local-movement/
character-state/entities 七份报告逐对象完全一致。

地面物资观测绑定到 `itemId=408050027`（缓降器），rarity 4、
catalog value 13,701，由独立 TCP 身份与 PAK 资产映射共同确认（本仓库不保存该局
实例编号）。Ezdata 中 `item.id=5` 仍是地面物资绘制类别，
`catalog_id` 与 `actor_guid` 保留在 `frames.jsonl` 的
`details.ground_item_identity` 中，两者没有混用。

### Ezdata 雷达输出

`radar_ezdata_bridge.py` 把完整状态报告投影成程序原始 `Ezdata.ez` protobuf：

- `ezdata.ezstream`：3,047 帧，使用无符号 varint 长度前缀；
- `frames.jsonl`：每帧精确解码后的 protobuf 对象，以及 ground item 的
  `catalog_id/actor_guid`、尸体盒与诊断；
- `snapshots/ezdata-13777.ez`：地面物资可见时的原始消息，3,083 字节；
- `manifest.json`：字段语义、哈希、事件数、未投影字段和 timing 资格说明。

最终时间线使用 `--timing-capture 1233.pcap` 写入真实抓包时间戳；只有 UDP
JSONL 而没有原始抓包时，桥接器会明确标注 `synthetic_packet_index`，仅用于按帧号
排序与定位，不冒充捕获时间。

玩家字段映射绑定到已验证来源：`x/y/z/e` 为世界 cm 与朝向经
`0x140163190` 换算；`n` 为名称；`h` 只在显式 body-part ratio 完整时输出；
`t` 是 Team actor NetGUID，不用 `team_index` 顶替；`w` 为当前武器名；`an`
为观测剩余弹药；`hl/bl` 为头盔/防弹衣防护等级；`hh/bh` 为原始耐久；
`mhh/mbh` 只在观测到上限时输出；`ai/bs` 为已验证分类；`id` 为局内
actor NetGUID。`st/ae/al/am/kill/c` 未用猜测值填充。尸体盒保留在
`details.corpses`；当前帧没有可验证 `con` 身份，因此没有伪装成地图容器。

完整复现入口：

```powershell
# 自动从 Lobby 0x1002/0x4013 发现同局材料并认证 UDP；不打印密钥
python ue4_session.py `
  'C:\captures\1233.pcap' `
  --output-jsonl output\1233\udp-recovered.jsonl

# 自备 UDP 认证明文进入完整 schema、目录资源映射与状态重放
python uagame_state_replay.py `
  --udp output\1233\udp-recovered.jsonl `
  --capture 'C:\captures\1233.pcap' `
  --catalog evidence\items.json `
  --output-dir output\1233\report

# 状态报告投影为 Ezdata protobuf 帧流
python radar_ezdata_bridge.py `
  --report-dir output\1233\report `
  --output-dir output\1233\ezdata `
  --timing-capture 'C:\captures\1233.pcap' `
  --raw-packet 13777
```

## 资源解密与映射

### 封装与解码

加载器位于 RVA `0x14008ca80`（BaseItem）和 `0x14008dea0`（BaseContainer）。
封装布局如下：

| 偏移 | 大小 | 字段 |
| ---: | ---: | --- |
| `0x00` | 4 | magic：`NABI` 或 `NABC` |
| `0x04` | 4 | 小端版本号，当前为 1 |
| `0x08` | 4 | 小端解压后 JSON 长度 |
| `0x0c` | 12 | AES-GCM nonce |
| `0x18` | 16 | AES-GCM tag |
| `0x28` | 剩余 | AES-GCM ciphertext |

前 12 字节头同时作为 GCM AAD。密钥为固定域字符串的 SHA-256：

- Item：`Ez_Netanalyze::BaseItemBin::v1::2026`
- Container：`Ez_Netanalyze::BaseContainerBin::v1::2026`

认证解密后数据由 `0x14007acd0` 进入 workspace 解压器。动态函数槽证明其调用
`Cabinet.dll!CreateDecompressor(format=5)`、`Cabinet.dll!Decompress` 与
`CloseDecompressor`，因此第二层是 LZMS，不是普通 DEFLATE 或
`RtlDecompressBufferEx`。

实际解码结果：

| 包 | 密文大小 | 解压后大小 | 记录数 | 解压后 SHA-256 |
| --- | ---: | ---: | ---: | --- |
| BaseItem | 231,540 | 2,722,518 | 4,121 个物品 | `c208a9a6fb7559ebd80b0cef3df85adf6c75bcca9abf55db15ee9e2007c75e8e` |
| BaseContainer | 19,478 | 188,573 | 40 个箱体、513 个条目 | `88a52769151d0f66510417f8835aad7235259700f6861688bf30fcc5092768f8` |

输出位于 `evidence/ez-resources/BaseItem.json` 和
`evidence/ez-resources/BaseContainer.json`。

### 查询顺序与归一化

Item 字符串查询顺序：规范化后 `packages` → 数字 token 的 `itemId` → `classNames`
→ `slugs` / `catalog.slugTableKeys`。Container 查询顺序：整型 `boxId`；字符串
`entries.packages` → `boxes.containerSlug/slugs` → `entries.classNames` →
`entries.locKeys` → 全数字 `boxId`。

字符串先去空白，再把反斜杠转正斜杠、取 basename、移除 `.uasset` / `.json`、
`Default__` 前缀及 `_C` 后缀，最后仅对 ASCII 字母转小写。

32 条 `itemId=0` 记录是占位项，不能通过字符串 `"0"` 命中，也不能折叠成同一物品；
它们仍可凭借真实 package/class 身份键解析。

旧 `boxId` 不存在时，原程序回退到 `radarBoxId`：35/40 → 14、36 → 25、
37/38 → 13、39 → 6，其余 → 3。

## UDP 与 Lobby 协议

### 抓包筛选和链路层

过滤串由 RVA `0x1401815d0` 生成：端口为 0 时使用
`tcp and src port 28062`；运行时 DS 端口 `p` 已知时使用
`(tcp and src port p) or (udp and port p)`。

RVA `0x14017d860` 解析链路与传输层。离线实现支持：

- DLT `0 / 0x6c`：带 4 字节地址族前缀的 loopback；
- DLT `0x0c / 0x65 / 0xe4`：原始 IPv4；
- DLT `1`：Ethernet，支持 `0x8100 / 0x88a8 / 0x9100` VLAN 与 QinQ；
- DLT `0x71`：Linux cooked v1，偏移 14..16 必须为 `0x0800`。

IPv4 只接收 IHL 合法的 TCP(6) / UDP(17) 包。UDP 端口必须匹配当前会话 DS 端口。
若 IPv4 total length 落在 `[ihl, captured]` 内，则按它截断；超界时与原函数一样
回退到捕获长度。UDP declared length 大于 7 时取 `min(available, length - 8)`；
小于 8 时回退到当前可用长度。UDP 明文仍必须通过 AES-GCM 认证，错误格式不会变成
已认证明文。

### 位还原与 AES-256-GCM

UDP 明文链为 RVA `0x140119520 → 0x1401d3760 → 0x1401d2050`。载荷从字节偏移
0 或 8 开始：

1. 起始字节的 `0x02` 位必须为 1；
2. 对后续 `N-1` 字节计算：
   `dst[i] = (src[i] >> 2) | (src[i+1] << 6)`；
3. 还原布局为 `IV[12] | TAG[16] | ciphertext[...]`；
4. 使用调用方提供的 32 字节 key、空 AAD 与 16 字节 tag 执行 AES-256-GCM；
5. tag 认证失败即拒绝，不输出猜测明文。

32 字节 key 由异步会话任务链
`0x140183130 → 0x14017bac0 → 0x1401db1b0` 返回并写入会话状态。当前离线工具要求
明确传入该局的 32 字节 key，不伪造本地 KDF，也不读取进程或外部服务。

原程序由方向参数决定从偏移 0 还是 8 解包。抓包没有方向状态时可自动尝试两个偏移，
但两者都通过认证会作为歧义拒绝；已知方向时可用 `--byte-offset 0|8` 固定。统计中
分别记录 `framingErrors`（marker/长度/解包失败）与 `authFailures`（GCM 认证失败）。

### Lobby TCP 引导链

RVA `0x140131a20` 处理引导消息，类型位于 payload 偏移 6 的大端 u16：

- `0x1002`：偏移 8 为 1、长度至少 `0x27`、偏移 `0x16` 为 `0x10`；偏移
  `0x17..0x27` 为 16 字节 AES key。
- `0x4013`：偏移 `0x0d..0x11` 为大端 u32 prefix length，其后密文必须按 16 字节
  对齐；在 `0x1002` 之前到达的片段会缓存。

RVA `0x140131fb0` 使用 AES-128-CBC，固定 IV
`000102030405060708090a0b0c0d0e0f`。解密明文末尾 6 字节固定为
`tsf4g || trim_len`：magic 位于 `[-6:-1]`，最后一个字节表示从末尾总共截去的
字节数，合法值为 6..21，且 `len - trim_len` 必须满足恢复代码的对齐公式；被截去
的字节不要求重复。它不是标准 PKCS#7 去填充格式。记录区是
`padded[:len(padded)-trim_len]`，magic 后面的尾部不会交给记录扫描。

离线入口 `decode_lobby_capture` / `lobby-capture` 会按方向重组 TCP，扫描
`33 66 00 0b 00 0b` 帧头，在 `0x1002` 到达前缓存 `0x4013`，到达后按原流程解密，
再逐帧调用 `scan_wire_records`。最初两份实包的逐流观测如下；后续 `暗区5.pcap`
另解密 175/175 帧并得到 101 条标准记录、17 个扩展头帧和 1 条 DS 分配：

| 捕获 | TCP 包 | 流 | `0x4013` 解密 | 标准记录 | 无标准记录帧 | 扩展头帧 | DS 分配 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `暗区123.pcap` | 544 | 2 | 300/300 | 190 | 110 | 24 | `ds-nj-prod01.ca.qq.com:32548` |
| `1233.pcap` | 660 | 2 | 380/380 | 243 | 137 | 32 | `ds-nj-prod05.ca.qq.com:34533` |

解密后的明文包含两类方向布局：一类记录直接从偏移 0 开始；另一类前 4 字节是递增
序号，标准记录从偏移 4 开始。`scan_wire_records` 的逐字节扫描同时覆盖这两类布局。
另有首 4 字节为 `f4 02 00 00` 或 `f8 02 00 00` 的 24/32/17 个扩展头帧，它们不属于
`0x130660` 的固定 `0x28` 记录布局。离线输出会提取其外层 magic、声明的总长度、
message_id、到 `abab` 为止的头部和后续原始 body；body 尚未获得与标准 TLV 等价的
完整字段解释，因此不把其中的值当作已解析事实。

### 明文记录与 TLV

RVA `0x140130660` 最多扫描 8 条记录：

```text
u32be length (1..0x100000) | u32be message_id | 0x1e bytes | 0xab 0xab | payload[length]
```

记录宽度为 `0x28 + length`。`0x080001A1` 的外层 TLV 字段号为 4，
`0x080001A7` 为 2；内层字段语义为：

- 2：路径/主机名锚点；
- 3：32 位无符号数字身份或端口；
- 5：32 字节可打印 ASCII 标识符。

字段 5 是资源 descriptor 的门控：必须先找到合法的 32 字节可打印 field 5，随后
才提取 field 2 与 field 3；缺失 field 5，或首个 wire type 2 的 field 5 长度/字符
非法时，路径和数字身份都保持为空，且不会改用后续 field 5。

`0x140132cf0` 支持 protobuf 风格 wire type 0、1、2、5，最多解析 `0x1001`
(4097) 个字段，之后停止。离线工具会保留已认证明文和原始 payload；已知描述符消息
的 TLV 损坏会记录为 `resource_error`，此前成功解析的完整字段写入
`resource_error_fields`，不会吞掉其余已认证记录。描述符消息缺少字段 3 时输出
`numeric_id=null` 与 `numeric_id_present=false`，显式值 0 保持为 `0`，避免把
“未出现”和“明确为 0”混为一谈。

实包表明 `0x080001A1` schema 被多种业务共用。两份捕获各有一条记录，其字段分别是
DS 主机名、DS 端口和 32 字节描述符标识；它不是物品路径。离线工具将其分类为
`descriptor_kind=ds_allocation`，不会拿端口或主机名去查 Item/Container 表；
非主机名格式仍按 `resource_descriptor` 进入映射链。

### 解密后消息体解析

`decode_message_payload` / `_record_to_json` 现在会继续解析标准 wire record 的
payload，而不是只输出十六进制：

- 通用消息按 `0x140132cf0` 的 wire type 0、1、2、5 递归展开；长度字段若整体构成
  合法 TLV 就继续递归，若为可打印 UTF-8 就输出文本，否则保留 hex 与字节数。
- `0x08100001` 的 `0x1401334f0`：外层 field 1（wire type 2）若可解则作为内层
  TLV；取 field 2 文本并应用 `0x1401326b0 → 0x140132930 → 0x140133b00` 的
  UTF-8、去空白与字符校验，再取 field 1（wire type 0）作为数值。实包输出示例为
  `text` 加一个数值字段。
- `0x08100003` 的 `0x1401337a0`：扫描 2..48 字节的 UTF-8 文本段，文本裁掉首尾
  `0x00`/空格后要求长度 2..32、至少含一个非数字，并仅允许字母数字、CJK 范围
  `U+4E00..U+9FFF` 以及 `_ - |`；随后在 24 字节窗口内寻找 8..24 位纯数字串作为
  数值。
- `0x080001A1/A7` 仍走专用 descriptor 解码与 DS 分配分类。

两份实包的 433 条标准记录中：`暗区123.pcap` 有 135 条完整通用 TLV、55 条
`0x08100003` 自定义体；`1233.pcap` 有 193 条完整通用 TLV、50 条
`0x08100003` 自定义体。`0x08100003` 的两份样本分别由文本扫描器识别出 6 条和
9 条有效文本，其余按原扫描规则没有形成有效候选。

### 映射联动

`--resolve-resources` 会一次性加载 Item/Container 表，并同时尝试消息携带的资源
路径与数字身份：

- 各锚点匹配到同一身份时视为交叉印证；
- 不同锚点给出不同身份时返回 `conflict` 并拒绝选择；
- 任一锚点存在歧义时返回 `ambiguous`，不会被另一锚点的命中覆盖；
- 所有尝试与原始 `matched_by` 都保留在 `attempts` 中。

字段 5 的 32 字节 `identifier` 保持为不透明关联值，写入 `opaque_fields`，不参与
路径或模糊查表；这样字符中的数字片段不会被误当成 `itemId`。`numeric_id=0` 对
Item 与字符串 `"0"` 一致返回 `missing`，零 ID 占位物品只能通过真实 package/class
命中。

`--resolve-resources` 跳过已分类为 `ds_allocation` 的记录，避免把
`ds-nj-prod*.ca.qq.com` 和端口错误报告成“资源映射缺失”。

“按多个锚点交叉校验并拒绝冲突/歧义”是离线映射层的保护策略。原程序下游业务消费者
对该三元组的具体选择顺序尚未通过真实捕获逐条观测，不能把该策略说成原程序行为。

## 坐标、物资与雷达输出链

### 分层结论

雷达坐标不是 Lobby `0x4013` 中某条未知 TLV 的字段。`0x080001A1/A7` 等记录属于
资源/战局分配层；`f4/f8` 扩展帧是另一种 Lobby 消息封装。镜像内 `Ezdata.ez` 的
1,049 字节 `FileDescriptorProto` 位于 RVA `0x14041dd30`，是程序在重建 UE 状态后
向雷达端发布的输出结构，而不是 Lobby 输入记录的类型。

对六份现有 PCAP 使用该原始 descriptor 动态建消息，并以“合法 protobuf + 外层存在
实体字段 3..9 + 丢弃 unknown 后长度不变 + 嵌套实体含 x/y/z”为严格判据：

| 捕获 | `0x4013` 解密 | 标准记录 | 扩展头帧 | `Ezdata.ez` 命中 |
| --- | ---: | ---: | ---: | ---: |
| `1233.pcap` | 380/380 | 243 | 32 | 0 |
| `暗区123.pcap` | 300/300 | 190 | 24 | 0 |
| `暗区5.pcap` | 175/175 | 101 | 17 | 0 |
| `暗区2/3/4.pcap` | 0 | 0 | 0 | 0 |

恢复阶段的探测位于原分析目录的 `probe_captures.py` 和 `summary.json`。该表只
证明旧 Lobby 输入记录本身不能直接拼成 Ezdata；`1233.pcap` 在后续 UDP 认证与
状态重放层已产生 3,047 帧 Ezdata，见上一节。

### 从 UDP 位流到世界坐标

在线分发链为：

```text
UDP payload
  -> 0x140119520 去两位位移 + AES-256-GCM 认证
  -> 0x140116a60 / 0x140116c80 位流拆帧
  -> 0x14011aef0 分片、去重、重组
  -> 0x14011c890 -> vtable 0x1404ca218 -> 0x14011a2c0
  -> 0x140108920 -> 0x140149f40 -> 0x140149c30
  -> 0x140147df0 解析复制状态
  -> 0x1401406f0 读取位置与旋转
```

`0x1401166f0` 按字节内低位优先读位。`0x1401406f0` 最多读取四个 presence 阶段：

- 第 0 阶段是位置：control bit 后的次位为 1 时读取压缩三元组；为 0 时读取
  12 个原始字节并作为三个 little-endian float32；
- 压缩三元组先读取范围 `[0,24)` 的 truncated binary 精度 `k`，令
  `N = 2^(k+1)`、`limit = 2N`，三个分量分别读取范围 `[0,limit)` 的
  truncated binary 无符号值 `q`，计算 `(q-N) * 0.1`；单位仍是 cm；
- 第 1 阶段是三个朝向分量：每个先读 presence bit，为 0 时为零，为 1 时读
  16 位并乘 `360/65536`；
- 第 2、3 阶段沿用同一 vector 位语法。位置写入状态对象 `+0x38/+0x3c/+0x40`；
  朝向编码分量 `[0]/[1]/[2]` 分别写入 `+0x48/+0x44/+0x4c`，`0x140108920`
  从 `+0x44` 取 heading，因此解码器使用 `rotation[1]`；位置有效标志写入 `+0x60`。

增量属性分支中的 `0x141a40` 还要先读 marker bit，再按 2 位 flags、truncated
`PackedVector` 位置、三个“presence + 8 位”朝向、速度向量以及可选 RepPhysics
附加向量解析。它的旋转字段落点与 `0x1406f0` 一致，同样以 `rotation[1]` 作为
heading。缺少 presence 位不能按显式零字节处理，否则会吞掉后续位。

`replication_position.py` 按这套位语法实现独立解码。合成往返
覆盖原始 float、压缩三元组、朝向和截断输入；`verify_movement_binary.py` 在
Unicorn 中直接执行镜像内原函数 `0x1401406f0`，79 位压缩位置/朝向夹具的游标、
坐标和朝向逐项一致。`1233.pcap` 的 10,837 条认证 UDP 明文随后在状态重放中产生
2,386 条本地移动事件和 215 条远端角色状态事件。

### 解密后复制流解析入口

`replication_pipeline.py` 现已把独立层连成可运行流水线：

```text
认证后的 UDP packet bytes
  -> replication_packets.decode_packet
  -> replication_content.ReplicationSession / Reassembler
  -> export、spawn prefix、content block
  -> replication_layout.decode_rep_layout（命中构建签名时）
     或保留 bounded RepLayout raw block
  -> state_projection.apply_layout_field
  -> Ezdata.ez
```

各层职责如下：

- `replication_packets.py`：NotifyPacket、ACK history、PacketInfo、Bunch header、
  分片标志、reliable sequence、channel、channel FName 与 bounded payload。
- `replication_content.py`：export 引用、GUID/outer/path/checksum、spawn transform、
  actor/subobject content block、删除块、partial bunch 重组与序列回绕。
- `path_catalog.py`：从本地镜像快照提取 17,108 条路径、4,585 个
  类名和 17,257 条稳定短路径；动态路径 ID 仍由 `PathResolver` 按到达顺序维护。
- `repl_parser.py`：`0x146da0` 四种 `tagA/tagB` 分支会被明确标注。只有
  `tagA=0,tagB=1` 且当前类满足角色路径条件时，bounded payload 才进入
  `0x141a40`；`tagA=1,tagB=0` 的七个原生存档/属性处理器和 `tagA=1,tagB=1`
  的类状态处理器保留原始位串，不再误当成通用 `(handle,length,value)`。
- `replication_layout.py`：面向普通 UE4 RepLayout 内容的严格 schema 解码器。
  schema 必须用精确 `class_path` 或 `(short_name_index, checksum)` 绑定；支持
  bool、整数、浮点、enum、FString/FName、对象引用、unique net id、packed vector、
  rotator、标准 FRepMovement 与数组增量更新。未命中 schema、checksum 启用、缺
  handle、句柄乱序、尾随位或未知 serializer 都会拒绝字段应用并保留原始 block。
- `state_projection.py`：把显式语义映射到角色姓名/队伍/生命/死亡/AI、位置朝向、
  物品和容器锚点、owner/parent、装备实例、容器子物品与移除事件。NetGUID 与目录
  `itemId`、`boxId`、`radarBoxId` 保持独立。

严格区分三类输入：普通 Bunch content 用签名门控 schema 解完整 RepLayout；
`0x146da0` 标记流目前只自动解角色运动，其余分支保留 raw；若调用方已有匹配构建的
SDK/usmap，可按 `replication_layout.py` 的 schema 文档格式生成映射，无需修改解码器。

### 物资与容器如何进入状态

`0x140108920` 将拆出的复制状态交给 actor、物品和容器处理函数；其中
`0x140149f40` 清理每帧临时表后重建：

- 角色位置和朝向；
- `BaseItem.Bin` 对应的物品实例、名称与容器归属；
- `BaseContainer.Bin` 对应的地图箱体、尸体盒和子槽位；
- 投射物/地图标记。

`0x140152270`、`0x1401523f0`、`0x1401524e0`、`0x1401525d0` 分别向雷达构造器提供
本地玩家、物品、容器/尸体盒和投射物快照。`0x140163830` 过滤无效坐标和本地玩家；
`0x1401639b0` 将内部实体转为 `Ezdata.player`，`0x140164240` 负责总装
`Ezdata.ez`。

### 世界坐标到雷达坐标

`0x140163190` 对角色、物品、容器和投射物共用同一转换：

- 默认刻度常量为 `100.0`，世界 `x/y/z` 除以 100，输出单位为米；
- 地图名 `"Lake_Main"` 的朝向减 90°，`"TVStation_Main"` 的朝向加 90°；
- 可选 xy 标定启用时，这两个地图交换 x/y 轴，其他地图不交换；随后分别应用
  `x * xScale + xOffset` 与 `y * yScale + yOffset`；
- 可选 bypass 标志启用时，x/y 直接沿用原值，z 仍除以 100。

`0x1639b0` 的输出落点是 `Ezdata.player.x/y/z/e`；物品坐标落点是
`item.x/y/z`，容器坐标落点是 `con.x/y/z`，标记坐标落点是 `pro.x/y/z`。

### `Ezdata.ez` 雷达 schema 与发送出口

从 RVA `0x14041dd30` 原始 `FileDescriptorProto` 提取出的完整 schema 保存在
`ezgame.proto`。顶层消息为：

| 字段 | 类型 | 含义 |
| ---: | --- | --- |
| 1 `s` | uint32 | 状态序号/计数 |
| 2 `m` | string | 当前地图名 |
| 3 `loc` | player | 本地玩家 |
| 4 `f` | repeated player | 队友/友方 |
| 5 `em` | repeated player | 敌方/AI |
| 6 `c` | repeated con | 容器/尸体盒及子项 |
| 7 `i` | repeated item | 地面或已解析物品 |
| 8 `e` | repeated exit | 撤离点 |
| 9 `p` | repeated pro | 投射物/地图标记 |

`0x140164240` 在栈上构造 `Ezdata::ez`（vtable RVA `0x1404bfbb0`），完成 `loc/f/em/
c/i/p` 填充后调用 `0x1402d5bb0` 执行 protobuf `SerializeToString`。
`0x140165b20` 是后台发布线程，唯一直接调用 `0x140164240`；取得序列化后的 bytes
后调用 `0x14015fb70`。`0x140196f80` 将 bytes 写入会话发送对象 `+0x50`、置
`+0x77=1`，再交给 `0x1401a2e50` 发送。当前 `Config.Bin` 中雷达配置为：
`IsLocalRadar=true`、`LocalIP=0.0.0.0`、`LocalPort=27316`、
`RemoteIP=127.0.0.1`、`RemotePort=17316`、`RemoteWEBPort=17416`。

因此雷达端收到的是一条完整 protobuf `Ezdata.ez`（由外层会话网络包承载），而不是
原始游戏包。`0x196f80` 的 `+0x50` 是 protobuf bytes 的明确落点。

可运行解码器为 `ezdata_schema.py`，不依赖 Google protobuf
runtime，支持 raw、varint、小端/大端 u32 长度前缀帧，并保留未知字段：

```powershell
# 解码雷达输出原始 protobuf；可直接压成渲染用实体列表
python ezdata_schema.py decode radar.bin --radar-view

# 解码十六进制片段
python ezdata_schema.py decode --hex 080712084c616b65

# 从 JSON 重新编码，用于构造回归包
python ezdata_schema.py encode fixture.json --output fixture.bin

# 查看复制位置位流解码器参数
python replication_position.py --help

# 用镜像原函数做压缩位置/朝向差分验证（需要可选包 unicorn）
python verify_movement_binary.py

# 自备 UDP 解密后，直接吃认证明文 packet bytes，并输出快照与 Ezdata.ez
python replication_pipeline.py decrypted.bin `
  --map Lake_Main --local-id 4 `
  --resource-dir evidence\ez-resources `
  --catalog evidence\ez-resources\path_catalog.json `
  --schemas schemas\target-build-layout.json `
  --snapshot-output output\snapshot.json `
  --ezdata-output output\ezdata.ez

# 直接输入 0x146da0 标记流（已从 Bunch 边界取出的 actor 位流）
python replication_pipeline.py tagged.bin `
  --payload-kind tagged-root --actor-id 4 `
  --class-path /Game/InBattle/Blueprints/AI/AICharacter/BP_UamAICharacter `
  --bit-length 1234 --map Lake_Main `
  --resource-dir evidence\ez-resources
```

`test_replication_layout.py` 给出 schema JSON 的完整格式样例：顶层
`{"format":1,"schemas":[...]}`，每个类给出 `class_path` 或
`short_name_index + checksum`，字段按升序 `handle` 定义 `kind`，需要写入状态的
字段再加 `semantic`（如 `movement`、`health`、`name`、`asset_path`、`box_id`、
`inventory_children`、`owned`、`equipped`、`remove`）。没有语义的字段只保存为
观察元数据，不会被猜成坐标或物资 ID。

`ezdata_schema.py` 的 9 项测试验证了 7 个消息类型与 `ez` 嵌套、中文文本、容器子项、
未知字段保留、截断拒绝、长度前缀、地图轴交换/标定/朝向修正，以及位置位流；
并用镜像内原始 `FileDescriptorProto` 与手动编码结果完成 Google protobuf 交叉
round-trip。恢复目录的 113 项测试已并入仓库自动化测试；原有 191 项测试也随之保留。

## 可运行入口

```powershell
# 解码两个资源包
python resource_mapping.py decode `
  --resource-dir . --output-dir evidence\ez-resources

# 查询单个物品/容器
python resource_mapping.py item 408150018 `
  --decoded-dir evidence\ez-resources
python resource_mapping.py container safebox `
  --decoded-dir evidence\ez-resources

# 自测
python udp_protocol.py self-test

# 解密 PCAP/PCAPNG 并联动资源映射
# 推荐用 --key-file 或 EZNET_UDP_KEY_HEX，避免把会话 key 写进命令历史
python udp_protocol.py capture CAPTURE_FILE `
  --port DS_PORT --key-file SESSION_KEY_FILE `
  --output-jsonl output\decoded.jsonl `
  --resolve-resources --resource-dir evidence\ez-resources `
  --byte-offset 0

# Lobby TCP 实包验证：自动使用当前捕获的 0x1002 key，不输出 key
python udp_protocol.py lobby-capture CAPTURE_FILE `
  --port 28062 `
  --output-jsonl output\lobby.jsonl `
  --resolve-resources --resource-dir evidence\ez-resources
```

## 验证矩阵

| 层级 | 覆盖内容 | 结果 |
| --- | --- | --- |
| 原始资源实样 | NABI/NABC 头、AES-GCM、Cabinet LZMS、JSON 计数与哈希 | 通过 |
| 资源映射 | Item/Container 查询顺序、归一化、零 ID 占位项、重复 boxId、回退 | 9 项通过 |
| 解密后解析/抓包合成夹具 | DLT/VLAN/QinQ、IPv4/UDP/TCP、bit-shift、GCM 错 tag、Lobby CBC、实包入口、递归 TLV、`0x08100001/3` 专用解码、扩展头提取、记录/TLV、PCAP/PCAPNG（含 Packet Block）、方向固定、CLI、冲突/歧义拒绝、输入哈希 | 25 项通过 |
| UDP packet/Bunch 与重组 | 两个上游真实位流向量、PacketInfo、reliable/open、partial 顺序、回绕、gap/reliability mismatch | 7 + 10 项通过 |
| 路径目录与 `0x146da0` | 38,950 条静态路径/类/稳定短路径、动态 ID、四类 tag 分支、varint、`0x141a40` marker/flags/朝向 presence/RepPhysics | 5 + 20 项通过 |
| 签名 RepLayout 与状态投影 | 精确签名选择、checksum 拒绝、基础类型、FString、FRepMovement、数组增量、物品/容器多锚点、容器子项与生命周期 | 6 + 8 + 5 项流水线测试通过 |
| Ezdata schema / 位置位流 | 9 个消息、中文文本、容器子项、未知字段、截断、长度前缀、地图转换、压缩与原始坐标、16 位朝向 | 9 项通过；原始 descriptor 交叉 round-trip、原 `0x1401406f0` 差分通过 |
| 真实 Lobby 实包 | 三份可解密 PCAP 的 TCP 重组、`0x1002` 自动取 key、`0x4013` 解密、标准记录扫描、扩展头提取、DS 分配分类 | 通过：855/855 帧解密，534 条标准记录、73 个扩展头帧 |
| 真实 Lobby → Ezdata 完备性 | 六份 PCAP 全部标准记录与扩展 body（含 0..64 字节偏移）按镜像原始 descriptor 严格解码 | `Ezdata.ez` 命中 0 |
| 真实 UDP AES-GCM | `0x1002` → `0x4013` → allocation `AesKeyStr` → UDP key 派生与 GCM 标签认证 | 通过：1233.pcap 认证 10,837/10,843；6 个未匹配或非该会话明文未被接收 |
| 自备 UDP JSONL 接入 | 1 基 Wireshark `packet_index`、完整 schema、TCP 目录关联与状态重放 | 通过：与上游解密逐字段 0 差异；367 个目录绑定、0 schema error |
| 实包 Ezdata 时间线 | 3,047 个事件帧的 protobuf 编码/解码、地面物品旁路目录身份、真实抓包时间戳 | 通过：47,779 条玩家帧记录、17 个地面物资帧、0 个非法坐标；`ezstream` 逐帧解码一致 |

复现命令：

```powershell
python -m pytest -q
python verify_movement_binary.py
```

## 剩余边界与所需最小证据

1. 当前捕获没有足够的显式事件来验证 `Ezdata.player` 的 `st`（完整姿态/倒地映射）、
   `ae`、`al`、`am`、`kill` 与队伍颜色 `c`。这些字段没有用猜测值回填。
2. 地面掉落与装备已有 367 个精确身份绑定；新构建或未出现资源仍需要匹配该构建的
   资产索引/独立身份锚点。现有绑定不作为跨版本持续有效的假设。
3. 当前捕获的 1 个尸体盒保留在 `details.corpses`；由于缺少可验证的 `Ezdata.con`
   目录身份/子项字段，没有伪装成地图容器。若要以 `con` 输出，需要匹配的箱体
   身份或对应字段证据。
4. `0x146da0` 中尚未逐字段命名的状态分支、以及 Lobby `f4/f8` 扩展头的完整业务
   结构仍保持 raw；不影响已经验证的 1233 UDP 玩家、装备、位置与地面物资链。
5. 仅提供 UDP JSONL 时可生成 `synthetic_packet_index` 时间线；真实秒数需要同时
   给桥接器 `--timing-capture` 原始 PCAP，或后续给 JSONL 增加可信逐包时间戳。

当前成果不包含 PAK key 恢复、存档解包、驱动读进程或外部网络探测，也不在日志或
交付物中保存 Lobby key、`AesKeyStr` 或派生 UDP key。
