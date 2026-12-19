# ABS6 当前云端底图

本目录是 Ez_ABINetanalyze 当前前端所用的本地镜像，采用前端原有
`/maps/ABS6/<map>/{z}/{x}/{y}.webp` 与楼层图层布局；RadarWindows 的旧底图仍保留在
`maps/<map>/`，可通过恢复前端地图基址回退。

| 地图 | 本地地图文件 |
| --- | ---: |
| `Armory_Main` | 2,352 |
| `Farmland_715_Main` | 1,705 |
| `Lake_Main` | 1,516 |
| `Terminal_Main` | 2,921 |
| `TVStation_Main` | 1,370 |
| `Valley_715_Main` | 2,519 |
| `Cthulhu_Main` | 2,519 |
| **合计** | **14,902** |

`manifest.json` 保存来源 URL、逐文件路径、字节数、SHA-256、各图块网格和原始 404
清单。`Armory_Main/B1.webp` 与 `Terminal_Main/B1.webp` 在云端本来不存在；
`Valley_715_Main` 和 `Cthulhu_Main` 的 155 个稀疏楼层 PNG 是云端实际返回的全部文件，
其余楼层的 6,937 个候选路径为云端 404，并非本地下载缺失。

3D 场景不属于这套云端底图归档。仓库中的 3D 资源仍覆盖农场
(`Farmland_715_Main`)、机场 (`Terminal_Main`)、电视台 (`TVStation_Main`)；
其余地图没有可验证的原版 3D 场景文件，不能以 2D 地图或其它地图模型冒充。
