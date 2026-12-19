# Ez 解析器物资与容器目录

本目录来自 Ez_ABINetanalyze 随附目录数据的离线解码和映射结果，供
`resource_mapping.py`、`replication_pipeline.py`、`state_projection.py` 与
`uagame_state_replay.py` 使用。

| 文件 | 内容 |
| --- | --- |
| `BaseItem.Bin` | 原始 NABI 资源包，231,540 字节 |
| `BaseContainer.Bin` | 原始 NABC 资源包，19,478 字节 |
| `BaseItem.json` | 4,121 条物品记录，4,090 个不同 `itemId`（其中 32 条 `itemId=0` 为占位记录）；1,676 条带 `catalog` 展示字段 |
| `BaseContainer.json` | 40 个容器盒、513 个容器条目；`boxId` 与 `radarBoxId` 分属不同字段 |
| `path_catalog.json` | 17,108 条路径、4,585 个类名、17,257 条稳定路径 |

`itemId` 是目录物品 ID，不是局内 actor NetGUID，也不是持久实例 `InstId`。
只有 `catalog` 中真实存在的 `quality`、`value`、`name` 等字段才作为目录展示信息；
没有 `catalog` 的条目仍可按 `itemId`、包路径和类名检索，但其品质和价值保持缺失。
`BaseItem.json` 的 `rarity` 是另一字段，不能改写成目录品质或防具防护等级。

资源解码可用：

```powershell
python resource_mapping.py decode `
  --resource-dir evidence/ez-resources `
  --output-dir output/ez-resources

python resource_mapping.py item 408150018
python resource_mapping.py container 36
```

`BaseContainer.json` 中 `boxId` 与 `radarBoxId` 可以不同；按 `boxId` 与按
`radarBoxId` 查询分别保留，冲突或歧义时不合并身份。`path_catalog.json` 是从本地
目标镜像生成的静态路径表，不包含会话密钥；原始镜像快照不随仓库分发。
