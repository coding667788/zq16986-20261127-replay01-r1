# revokecatalog

一个可恢复的合成虚拟权限目录。世界完全合成：对象按稳定 ID 寻址，目录项按
`(父对象 ID, 名称)` 寻址，同一对象可同时挂在多个父目录下（别名/硬链接）。
目录项携带单调递增的安全**世代**，ACL 授权（approval）拥有稳定 ID；撤回某个
授权会永久杀死所有经它打开的句柄——即使之后恢复完全相同的路径与 ACL 形状。

仅依赖 Python 3.12 标准库，所有盘面状态都是临时目录里的 JSON / JSONL 文件。

## 目录布局

```
revokecatalog/
├── run.py                 # CLI 入口（python -I run.py ...）
├── run_tests.py           # 全部 unittest 的入口
├── revokecatalog/
│   ├── model.py           # CatalogState：对象/目录项/授权/句柄
│   ├── engine.py          # 纯状态机：移动、别名、ACL 世代、句柄校验/重建
│   ├── audit.py           # 最短证明链、别名 BFS、历史快照审计
│   ├── disk.py            # 临时盘面模型 + 定点故障注入
│   ├── journal.py         # WAL 提交、崩溃点、重放与幂等恢复
│   ├── search.py          # 带记忆化的调度依赖性搜索
│   └── cli.py             # JSON 命令行
├── tools/make_synth.py    # 合成数据生成器
├── data/                  # 生成的合成世界、事务、搜索场景、CLI 请求样例
└── tests/                 # 29 个 unittest
```

## 核心模型

| 概念 | 标识 | 说明 |
| --- | --- | --- |
| 对象 | `oid` | 稳定 ID，`kind` 为 `dir` 或 `file`；卸载目录项不会删除对象 |
| 目录项 | `(parent, name)` | 指向某个对象，带 `gen` 安全世代；同一对象可有多条目录项 |
| 授权 approval | `aid`（A1, A2, …） | `(oid, right, subject)`，目录上的授权向其子树继承 |
| 句柄 handle | `hid`（H1, H2, …） | 打开时绑定路径上每个目录项的世代与所用授权 ID |

### 句柄的三种状态

* **alive**：世代绑定与授权都有效，可直接承载访问。
* **stale（可重建）**：目录项移动/卸载，或授权被新 ACL **取代（supersede）**。
  句柄未死，但必须在明确给出替换路径后调用 `rebind`，重新核验并重建世代绑定。
* **dead（永久死亡）**：所依赖的某个授权被**撤回（revoke）**。任何后续
  `rebind` 都被拒绝，即使相同路径和 ACL 随后恢复——新授权会有新的 `aid`，
  旧句柄的死亡事实不可撤销。

### 访问裁决（现场访问始终按当前持久状态）

`check_access` 沿 root 起逐条解析路径，校验：

1. 整条父目录链可达（任何一段缺失即 `unreachable`）；
2. 终点对象与句柄指向同一对象 ID（防止删除后同名重用冒充旧目标）；
3. 句柄绑定的每个目录项世代与当前一致（`stale_generation`）；
4. 句柄依赖的授权未撤回、未被取代、仍挂在当前路径上；
5. root/沿途目录/终点对象的有效授权中存在匹配的 `(right, subject)`。

### 事务与 WAL

每个事务在 `journals/<txn>.jsonl` 中顺序追加记录：

```
intent → write:0 … write:n → committed → [commit] → install → snapshot → receipt
```

* `committed` 记录先原子落盘，随后才检查 `commit` 崩溃点，因此“提交点断电”
  留下的是可恢复事务，而“提交前任一写断电”留下的是可丢弃残片。
* 所有写先在隔离的 scratch 状态上验证，任一操作失败则整体不落任何可见变更。
* 安装是单次内存替换；随后写快照、最后写回执。发布（提交可见）与回执（调用方
  确认）之间允许断电，恢复时补建回执并在 JSON 中标记 `"rebuilt": true`。
* 撤回的单调性由快照本身保证：被撤回的授权永远不会被重放“复活”。

### 崩溃点

`crashpoints` 子命令列出某事务的全部注入点：

```
<T>:intent, <T>:write:0..n, <T>:commit, <T>:install, <T>:snapshot, <T>:receipt
```

`tests/test_replay.py` 对多操作事务的**每一个**崩溃点逐一注入并恢复，断言结果
只能是“完整提交”或“完全不存在”，绝不会半应用；并验证重复恢复幂等、撤回不可
逆转、回执可错开补建。

### 审计与最短证明链

* `audit`（给路径）返回该路径的证明链、每个目录项的世代以及命中的授权。
* `audit`（给对象 ID + `at_txn`）在历史快照上对所有别名做 BFS，返回**最短**
  可达证明链；现场审计则始终基于当前持久状态。
* 历史查询把日志重放到一个独立 scratch 状态，不改动线上快照。

### 调度依赖性搜索

`search` 接受至多 4 个进程、每个至多 8 个事件；进程内 FIFO，进程间任意交错。
DFS 枚举所有满足局部顺序的全序，在每个叶子对固定请求集合作出允许性裁决。

记忆化键是规范三元组 **(持久结构状态, 活/停滞/死句柄绑定, 已消费输入前缀)**：
结构指纹排除事务簿记与分配计数器，使不同交错收敛到的同一目录只展开一次；
被剪枝的子树复用已缓存的叶子裁决，但每条可达全序仍单独计数并产出 trace。
当同一请求在不同全序下出现不同允许结果时，`schedule_dependent` 为 `true`。

## JSON CLI

所有子命令接收一个 JSON 请求文件（`-` 表示 stdin），向 stdout 打印一个 JSON
对象。崩溃注入返回退出码 2，业务错误返回 3，文件/JSON 错误返回 5。

```bash
# 初始化空目录
python -I run.py init     req.json     # {"root": "..."}

# 提交事务（可带 "crash_at": "T3:commit"）
python -I run.py submit   req.json

# 重放恢复
python -I run.py recover  req.json

# 现场访问裁决（先恢复再按当前状态裁决）
python -I run.py access   req.json

# 审计：当前路径，或 "at_txn": "T3" 的历史最短证明
python -I run.py audit    req.json

# 调度依赖性搜索
python -I run.py search   req.json

# 枚举某事务的全部崩溃点
python -I run.py crashpoints req.json

# 读取（可能被恢复补建的）回执
python -I run.py receipt  req.json
```

### 操作词汇

```jsonc
{"op": "mkobj",       "oid": "f", "kind": "file"}
{"op": "mkdir",       "oid": "d"}
{"op": "link",        "parent": "d", "name": "x", "oid": "f"}
{"op": "unlink",      "parent": "d", "name": "x"}
{"op": "move",        "src_parent": "d", "src_name": "x",
                      "dst_parent": "d", "dst_name": "x2"}
{"op": "replace_acl", "oid": "d",
                      "grants": [{"right": "read", "subject": "alice"}]}
{"op": "revoke",      "aid": "A2"}
{"op": "open",        "hid": "H1", "path": ["d", "x"],
                      "right": "read", "subject": "alice"}
{"op": "rebind",      "hid": "H1", "path": ["d", "x2"],
                      "right": "read", "subject": "alice"}
```

## 合成数据

```bash
python -I tools/make_synth.py data
```

生成：

* `world_init.json`：建目录骨架、对象与别名、初始 ACL；
* `transactions.json`：完整故事 T1–T9，涵盖单事务 rename、多对象 ACL 替换、
  句柄重绑、显式撤回（H2 永久死亡）、删除后同名重用（新对象 ID）、目录暂时
  不可达后重新挂接；
* `search_scenarios.json`：收敛场景、删除-重用调度敏感场景、四进程争用场景；
* `cli_requests.json`：每个 CLI 子命令的请求样例。

## 运行测试

```bash
python -I run_tests.py
```

29 个 unittest 覆盖：逐崩溃点重放与幂等、撤回单调性、发布/回执错开、句柄世代
绑定与别名共享祖先、取代后显式重绑、删除同名重用、事务内暂时不可达、目录环
拒绝、BFS 最短证明、历史事务快照、调度搜索的记忆化计数与小规模全序参照。
