# PVE 权限角色说明

本文档说明 `dsh-pve-access` 使用的三个 PVE 角色：

- `DSHPVE_Read`
- `DSHPVE_Operate`
- `PVEVMAdmin`

文档以 **Proxmox VE 8.4.21** 的内置角色与权限定义为准。PVE 的角色和权限会随版本变化；升级 PVE 后应以目标版本的 `pveum role list` 和 PVE 源码/文档为准。

## 1. 总览

| 插件级别 | PVE 角色 | 角色来源 | 包含权限 | 交互式 console | 典型用途 |
| --- | --- | --- | --- | --- | --- |
| `read` | `DSHPVE_Read` | 插件创建的自定义角色 | `VM.Audit` | 否 | 查看 VM/CT 状态、配置、快照列表、性能数据 |
| `operate` | `DSHPVE_Operate` | 插件创建的自定义角色 | `VM.Audit`、`VM.PowerMgmt`、`VM.Snapshot`、`VM.Snapshot.Rollback` | 否 | 只读查看、开关机、创建/回滚快照 |
| `manage` | `PVEVMAdmin` | PVE 内置角色 | 全部 18 项 `VM.*` 权限 | 是（需要用户凭据） | 完整管理 VM/CT，包括配置、console、Guest Agent、迁移、克隆等 |

这里的“级别”是插件对用户的抽象；**真正生效的权限来自 PVE ACL 把角色分配给一个授权身份**。当前插件为每个授权创建一个独立的临时 PVE 用户，角色只挂在该用户获批的 `/vms/<vmid>` 路径上。旧版本（v0.1.x）的共享服务账号/API token 授权在升级时会被收回并清理，不再用于新授权。

## 2. 三个角色共有的授权边界

### 2.1 授权路径

角色只是权限集合，必须通过 PVE ACL 才能生效。插件对每个批准的目标 VMID 添加：

```text
路径: /vms/<vmid>
角色: DSHPVE_Read | DSHPVE_Operate | PVEVMAdmin
主体: 本次授权的临时 PVE 用户
传播: 开启
```

因此：

- 只对批准过的 VMID 生效；
- 一个授权包含多个 VMID 时，会为每个 VMID 各加一条 ACL；
- 不会添加 `/nodes`、`/storage`、`/access`、`/` 等路径的 ACL；
- 不会加入 PVE 组，也不会授予修改 ACL、用户或角色的权限。

### 2.2 不包含的权限

三个角色都不包含以下权限，除非管理员另外修改 PVE 配置：

| 权限/路径 | 影响 |
| --- | --- |
| `Sys.Console` | 不能进入 PVE 节点宿主机 shell |
| `Sys.Audit` | 不能读取节点级状态、节点日志等 |
| `Sys.PowerMgmt` | 不能重启/关闭 PVE 节点 |
| `Datastore.*` | 通常不能直接浏览或管理存储内容；依赖存储权限的操作可能仍会失败 |
| `Permissions.Modify`、`User.Modify` | 不能修改 ACL、用户、角色或权限 |
| `Realm.Allocate` | 不能创建/修改认证 realm |
| `Pool.Allocate`、`SDN.*`、`Mapping.*` | 不能管理资源池、SDN、资源映射 |

注意：`PVEVMAdmin` 虽然包含 `VM.Backup`、`VM.Clone`、`VM.Migrate` 等 VM 权限，但 PVE 的某些接口还会检查 `Datastore.*`、节点路径或其它附加权限。遇到这类接口时，即使拥有对应 `VM.*` 权限，也可能返回权限错误；本插件不会为了绕过该限制而扩大 ACL。

### 2.3 授权身份的隔离

- 每个授权一个独立 PVE 用户，密码随机生成，带用户过期时间，只拥有目标 VMID 的 ACL，不加入组、不创建 token。
- 旧 v0.1.x 方案曾使用共享服务账号和按授权独立的 API token；升级后插件会回收这些旧 token/ACL，并把旧服务账号中和，避免遗留访问。

授权结束后清理流程会先移除目标 ACL，再删除临时用户；后台复核会检查权限漂移。仅设置用户过期或禁用并不足以立即吊销已经签发的 PVE ticket，因此清理流程以删除 ACL 为第一优先步骤。

## 3. `DSHPVE_Read`

### 3.1 定义

| 项目 | 内容 |
| --- | --- |
| 角色来源 | 插件在保存/校验连接时创建的自定义 PVE 角色 |
| 权限集合 | `VM.Audit` |
| 登录 console | 不允许（缺少 `VM.Console`） |
| 修改状态 | 不允许 |
| 典型命令 | `pve.py ls`、`status`、`config`、`snaps`、`rrd` |

### 3.2 允许的典型操作

- 读取虚拟机/容器状态：`GET /nodes/{node}/qemu/{vmid}/status/current`、LXC 对应接口；
- 读取当前配置和 pending 配置；
- 列出现有快照；
- 读取 RRD 性能数据；
- 列出与该 VM 相关的可读信息；
- 读取任务状态（取决于接口附加权限）；
- 观察 VM 的 CPU、内存、磁盘、运行状态等。

### 3.3 不允许的典型操作

- 启动、停止、重启、关机、暂停；
- 创建、删除、回滚快照；
- 修改 VM 配置、磁盘、网卡、CPU、内存、cloud-init；
- 克隆、迁移、备份、恢复、删除 VM；
- 打开 VNC / termproxy console；
- 调用 QEMU Guest Agent 执行命令；
- 读取节点状态或节点 shell；
- 修改用户、ACL、角色。

### 3.4 使用示例

```bash
python3 scripts/pve.py status 101
python3 scripts/pve.py config 101
python3 scripts/pve.py snaps 101
python3 scripts/pve.py rrd 101 --timeframe day
```

## 4. `DSHPVE_Operate`

### 4.1 定义

| 项目 | 内容 |
| --- | --- |
| 角色来源 | 插件创建的自定义 PVE 角色 |
| 权限集合 | `VM.Audit`、`VM.PowerMgmt`、`VM.Snapshot`、`VM.Snapshot.Rollback` |
| 登录 console | 不允许（默认没有 `VM.Console`） |
| 修改状态 | 允许开关机与快照操作；不允许改配置 |
| 典型命令 | `pve.py start`、`stop`、`shutdown`、`reboot`、`snapshot`、`rollback` |

### 4.2 权限逐项说明

| 权限 | 典型用途 |
| --- | --- |
| `VM.Audit` | 读取虚拟机/容器状态、配置、快照、性能数据等 |
| `VM.PowerMgmt` | 启动、停止、重启、关机、暂停/恢复等电源操作 |
| `VM.Snapshot` | 创建快照、删除快照、读取快照相关状态（具体接口可能同时要求其它权限） |
| `VM.Snapshot.Rollback` | 回滚到已有快照 |

### 4.3 允许的典型操作

- `DSHPVE_Read` 的全部只读操作；
- 启动 VM/CT；
- 优雅关机（shutdown）或强制停止（stop）；
- 重启（reboot）；
- 创建快照；
- 删除快照（如接口只需要 `VM.Snapshot`）；
- 回滚到指定快照；
- 通过 `pve.py raw` 调用只要求上述权限的接口。

### 4.4 不允许的典型操作

- 修改 VM 配置、磁盘、网卡、CPU、内存；
- 进入 VNC / termproxy console；
- 使用 QEMU Guest Agent 执行命令；
- 克隆、迁移、备份、恢复、删除 VM（这些通常需要对应 `VM.Clone`、`VM.Migrate`、`VM.Backup`、`VM.Allocate` 等权限）；
- 节点级操作、存储管理、用户/ACL 管理。

### 4.5 使用示例

```bash
python3 scripts/pve.py start 101
python3 scripts/pve.py shutdown 101 --timeout 60
python3 scripts/pve.py snapshot 101 before-change -d "pre upgrade"
python3 scripts/pve.py rollback 101 before-change --yes
```

## 5. `PVEVMAdmin`

### 5.1 定义

| 项目 | 内容 |
| --- | --- |
| 角色来源 | PVE 内置角色（不是插件创建） |
| 权限集合 | PVE 8.4.21 的完整 `VM.*` 权限，见下表 |
| 登录 console | 允许，但必须使用 PVE 用户 ticket 认证；PVE 8.4.21 的 API token 不能访问 console |
| 修改状态 | 允许全部 VM 级操作 |
| 典型用途 | 需要完整管理指定 VM 的授权，包括 console |

PVE 8.4.21 中 `PVEVMAdmin` 的完整权限如下（来自 PVE `pve-access-control` 的 `VM` 权限组）：

### 5.2 权限逐项说明

| 权限 | 类别 | 典型用途 |
| --- | --- | --- |
| `VM.Audit` | 查看 | 读取 VM/CT 状态、配置、日志、性能数据等 |
| `VM.PowerMgmt` | 运行 | 启动、停止、重启、关机、暂停/恢复 |
| `VM.Snapshot` | 快照 | 创建/删除快照 |
| `VM.Snapshot.Rollback` | 快照 | 回滚快照 |
| `VM.Config.Disk` | 配置 | 添加/移除/调整磁盘 |
| `VM.Config.CPU` | 配置 | 修改 CPU 配置 |
| `VM.Config.Memory` | 配置 | 修改内存/balloon 配置 |
| `VM.Config.Network` | 配置 | 修改网卡配置 |
| `VM.Config.HWType` | 配置 | 修改硬件类型/设备模型等 |
| `VM.Config.Options` | 配置 | 修改其它 VM 配置项 |
| `VM.Config.CDROM` | 配置 | 修改 CD-ROM 挂载 |
| `VM.Config.Cloudinit` | 配置 | 修改 cloud-init 配置 |
| `VM.Allocate` | 资源 | 分配/删除 VM 资源（具体接口可能同时要求路径或存储权限） |
| `VM.Clone` | 生命周期 | 克隆 VM |
| `VM.Migrate` | 生命周期 | 迁移 VM |
| `VM.Backup` | 备份 | 备份/恢复相关操作（实际执行可能还要求 `Datastore.*` 权限） |
| `VM.Monitor` | 调试/代理 | 访问 QEMU monitor；在 PVE 8 中 QEMU Guest Agent 接口也要求该权限 |
| `VM.Console` | 控制台 | 打开 VNC/SPICE/termproxy 等 VM console |

### 5.3 允许的典型操作

- `DSHPVE_Read` 和 `DSHPVE_Operate` 的全部操作；
- 修改 VM 的 CPU、内存、磁盘、网卡、CD-ROM、cloud-init 等配置；
- 打开 VNC / termproxy console（必须使用用户凭据或用户 ticket，不能用 PVE 8.4.21 的 API token）；
- 在已安装并运行 `qemu-guest-agent` 的 QEMU VM 中，通过 Guest Agent 执行命令（PVE 8 需要 `VM.Monitor`）；
- 克隆、迁移、备份、恢复等 VM 级操作（是否还需要存储/节点级权限，取决于 PVE 接口）；
- 删除已授权的 VM（通常需要 `VM.Allocate` 等权限，且 ACL 必须覆盖目标路径）。

### 5.4 仍然不允许的典型操作

- 进入 PVE 节点宿主机 shell（需要 `Sys.Console`）；
- 读取节点状态、节点日志（通常需要 `Sys.Audit`）；
- 重启/关闭 PVE 节点（需要 `Sys.PowerMgmt`）；
- 管理存储内容、创建/删除存储（需要 `Datastore.*`）；
- 创建/修改用户、组、角色、ACL（需要 `User.Modify`、`Permissions.Modify` 等）；
- 管理 SDN、资源池、资源映射（需要对应权限）；
- 创建新的跨 VMID 授权或修改本插件管理的 ACL。

### 5.5 版本兼容说明

- `PVEVMAdmin` 是 PVE 内置角色，插件不会覆盖或改写它的权限定义；插件只检查该角色存在。
- PVE 8 使用 `VM.Monitor` 控制 Guest Agent；PVE 9 将其拆分出 `VM.GuestAgent.*` 等更细粒度权限，角色定义和具体接口权限可能随版本变化。
- 文档只描述 PVE 8.4.21 的定义；升级 PVE 后应以实际版本的权限目录为准。

## 6. 操作能力对照表

| 操作 | `DSHPVE_Read` | `DSHPVE_Operate` | `PVEVMAdmin` |
| --- | --- | --- | --- |
| 查看 VM/CT 状态 | 允许 | 允许 | 允许 |
| 查看配置、快照列表、性能数据 | 允许 | 允许 | 允许 |
| 开关机、重启、关机 | 不允许 | 允许 | 允许 |
| 创建快照 | 不允许 | 允许 | 允许 |
| 回滚/删除快照 | 不允许 | 允许 | 允许 |
| 修改 CPU/内存/磁盘/网络配置 | 不允许 | 不允许 | 允许 |
| 克隆/迁移/备份 | 不允许 | 不允许 | 通常允许，取决于附加权限 |
| 进入 VNC/termproxy console | 不允许 | 不允许 | 允许，但必须用用户凭据/ticket |
| Guest Agent 执行命令（PVE 8） | 不允许 | 不允许 | 允许（`VM.Monitor`） |
| 节点状态、节点 shell、存储管理 | 不允许 | 不允许 | 不允许 |
| 用户/ACL/角色管理 | 不允许 | 不允许 | 不允许 |

## 7. 角色校验与漂移检测

插件在保存连接时会确保：

1. `DSHPVE_Read` 存在且权限集合严格等于 `VM.Audit`；
2. `DSHPVE_Operate` 存在且权限集合严格等于 `VM.Audit,VM.PowerMgmt,VM.Snapshot,VM.Snapshot.Rollback`；
3. 内置角色 `PVEVMAdmin` 存在。

运行期间后台复核会检查：

- 自定义角色的权限集合是否被修改；如果被修改，相关授权会进入安全违规处理流程；
- 目标授权身份是否只有预期 VMID 的 ACL，是否存在额外路径或额外角色；
- 是否存在组成员、额外 token、禁用/过期、用户缺失等身份漂移；
- 从授权身份实际读取到的有效权限是否和角色定义一致（使用临时用户的用户名/密码登录后调用 `/access/permissions` 做校验）。

管理员在 PVE 侧修改角色权限、移动 ACL、加入组或修改用户状态，都会被当作权限漂移，插件会按照安全策略吊销相关授权并写入审计。

## 8. PVE 侧操作示例

查看角色：

```bash
pveum role list
```

查看某用户/角色的有效权限：

```bash
pveum user permissions <userid> --path /vms/101
```

为临时用户添加 ACL 的语义示例：

```text
路径: /vms/101
用户: dsh-<grantid>@pve
角色: DSHPVE_Operate
```

实际添加/删除 ACL 由插件通过 PVE 的 `/access/acl` 接口完成，并校验结果。

## 9. 与临时 PVE 用户方案的关系

当前实现使用临时 PVE 用户方案：

- 每个授权创建一个独立的 `pve` realm 用户，而不是共享账号或 API token；
- 该用户会获得上述三个角色之一在目标 `/vms/<vmid>` 上的 ACL；
- 用户名和密码用于 PVE 登录（ticket 认证），因此 `PVEVMAdmin` 的 `VM.Console` 可以直接生效；
- `DSHPVE_Read` 和 `DSHPVE_Operate` 默认仍不包含 `VM.Console`，所以这两个级别仍然不能进入 console；
- 是否给 `DSHPVE_Operate` 增加 `VM.Console` 属于产品权限策略调整，不属于本次文档对现有三个角色定义的描述。

临时用户的生命周期、密码保存、过期清理和 PVE ticket 限制见插件 README 的安全模型与已知限制；核心原则是：**先删除目标 ACL，再删除用户；不能只依赖用户 `expire` 字段或禁用标记，因为已经签发的 PVE ticket 不会因用户过期而必然立即失效。**
