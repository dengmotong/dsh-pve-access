# dsh-pve-access

按对话审批的 Proxmox VE（PVE）访问代理，面向 DSH Web。

它让 DSH 能直接管理 PVE，同时不把管理员密码或试用账号交给模型。用户在界面里连接 PVE 主机；每个对话在获批后只会拿到一个**仅限指定虚拟机、指定权限级别、有有效期、可随时删除的临时 PVE 用户**。`manage` 级别包含 `VM.Console`，可以通过 console 管理虚拟机/容器；所有签发、吊销和权限复核都会写入安全审计。

## 界面

- **设置 → Proxmox VE 授权访问**：连接 PVE、查看节点/虚拟机/存储状态、调整授权策略、查看所有有效授权并吊销、执行安全校验、查看安全审计。
- **对话输入栏的「PVE」按钮**：点击后在按钮上方弹出浮动面板（portal 到页面顶层，不挤压或顶起对话输入框）。面板包含：
  - **状态**：节点、虚拟机、存储的当前状态（CPU、内存、磁盘、运行时间、仲裁等）；打开时读取并支持手动刷新，服务端短暂缓存，默认标签页；
  - **授权**：当前对话的有效授权、手动授权入口和历史记录；
  - **连接**：PVE 连接配置。
- 未配置连接时，打开浮动面板会直接显示连接表单。
- 当原生审批、提问或计划确认接管输入区时，浮层会自动收起，不会遮挡提示。

### PVE 状态

「状态」页展示：

- PVE 版本、集群名称和仲裁状态；
- 每个节点的在线状态、CPU / 内存 / 磁盘占用和运行时间；
- 每台 LXC/QEMU 虚拟机的状态、CPU / 内存占用和所属节点；
- 每个存储的可用状态和容量。

状态数据由管理员凭据通过插件后台读取，只对已认证的 Web 界面所有者开放；代理工具不暴露全量 PVE 清单。刷新时只重新读取状态，不影响当前授权。

## 安装与连接

从 dsh-market 安装，或直接安装 GitHub Release 中的离线包：

```bash
dsh plugin --profile web add \
  https://github.com/dengmotong/dsh-pve-access/releases/download/v0.2.1/dsh-pve-access-0.2.1.tgz
```

安装后在 DSH 的「插件」页确认 `dsh-pve-access` 已启用；当前 profile 禁用 HMR 时需要重启 DSH。以目录或链接方式安装时，不要把插件目录移动到别处。

插件自带匹配版本的 `proxmox-vm-ops` 技能（说明与脚本都在包的 `skill/proxmox-vm-ops/` 中）。启用插件后，该技能会自动出现在 DSH 的技能目录里，无需另外复制到 `$DSH_HOME/skills`；停用插件时它随之消失。项目级同名技能仍然优先，用户目录里的同名旧版技能会被插件内置版本覆盖。

然后：

1. 进入 **设置 → Proxmox VE 授权访问**。
2. 填写：
   - PVE 主机或 IP（HTTPS，默认端口 8006）
   - 管理员账号（例如 `root@pam`）和密码
   - 是否校验 TLS 证书（默认开启；PVE 使用自签证书时需要关闭）
3. 点「测试连接」，再点「保存」。

管理员账号需要能管理 PVE 用户、角色和 ACL（`root@pam` 或等价权限），因为插件需要：
- 创建自定义角色 `DSHPVE_Read`、`DSHPVE_Operate`；
- 为每个授权创建临时 `pve` 域用户并设置随机密码、过期时间和 `/vms/<id>` ACL；
- 复核临时用户的实际权限，并在异常、过期或吊销时先删除 ACL 再删除用户。

管理员密码和每个授权临时用户的密码只保存在 DSH 的凭据服务中，不写入 profile 的 `cordis.patch.yml`、插件状态文件或审计日志。授权策略（不敏感）保存在 `$DSH_HOME/pve-access/state.json`。

## 给对话授予权限

### 方式一：代理申请，用户同意

代理在需要访问 PVE 时调用 `pve_access_request`，指定 VMID、级别、时长和原因。调用会触发 **DSH 原生审批提示**（「等待审批」条，支持「允许一次 / 拒绝」），并接管输入区等待用户处理。DSH 的通知渠道可以提醒用户，用户也可以停止当前轮次来取消申请。

- 允许一次：插件在 PVE 上创建临时用户和 ACL，工具立即返回用户名、密码环境变量，任务继续；
- 拒绝：工具返回明确的拒绝结果，不创建用户；
- 取消或停止轮次：申请取消，不创建用户。

如果待审批记录因断开连接等原因先被取消，原生审批提示也会被撤回；此时点击提示不会创建临时用户。

原生审批请求会经过 DSH 的 `approval/request` 事件；已安装的通知插件（例如 `dsh-notify-me`）可以在页面外发送提醒，支持时还可以直接在通知上允许或拒绝。

审批请求会在 DSH 会话日志中留下 `approval/asked` 和 `approval/decided` 事件；插件的安全审计日志也会记录 `request.created` / `request.approved` / `request.denied` / `request.cancelled` 和后续的 `grant.created`。

### 方式二：用户直接授予

点击对话输入栏的「PVE」按钮，进入「授权」页，点「授予访问…」，勾选或手填 VMID，选择级别和分钟数后点「授权」。当前对话会得到自己的临时 PVE 用户；代理可以用 `pve_access_status` 看到它，用 `pve_access_env` 取回环境变量。

### 权限级别

| 级别 | PVE 角色（仅作用于所选 VM） | 可用能力 |
| --- | --- | --- |
| `read` | `DSHPVE_Read` = `VM.Audit` | 查看状态、配置 |
| `operate` | `DSHPVE_Operate` = `VM.Audit` + `VM.PowerMgmt` + `VM.Snapshot` + `VM.Snapshot.Rollback` | 启停、快照/回滚 |
| `manage` | `PVEVMAdmin` | 该 VM 上的全部 VM 级操作（配置、克隆、备份、console 等） |

三个角色的完整权限清单、操作对照表和安全边界见 [docs/roles.md](./docs/roles.md)。

每个授权创建一个独立的临时 PVE 用户：随机密码、设置过期时间、不加入任何组、不创建 API token，只把上表对应的角色挂在目标 `/vms/<id>` 上。`manage` 使用内置 `PVEVMAdmin`，包含 `VM.Console`，因此可以走 `pve_console.py` 的 termproxy/VNC console；`read` 和 `operate` 默认不包含 `VM.Console`，仍只提供 REST API 权限。授权结束或吊销时插件先删除 ACL，再删除用户，并删除本地保存的密码。

## 与 proxmox-vm-ops 配合

授权成功后，工具返回：

```bash
PVE_HOST=https://pve.example.com:8006
PVE_USER=dsh-1a2b3c4d5e6f7a8b@pve
PVE_PASSWORD=<temporary password>
PVE_VERIFY=0
```

插件内置的 `proxmox-vm-ops` 使用这些用户名/密码登录 PVE 并获取短期 ticket；`pve_console.py` 同样使用该用户凭据。启用插件即可使用，不需要单独安装或升级该技能。示例：

```bash
python3 scripts/pve.py ls
python3 scripts/pve.py status 101
python3 scripts/pve.py snapshot 101 before-upgrade
python3 scripts/pve_console.py exec 101 'uptime'   # 仅 manage 级别
```

**控制台限制与说明**：PVE 8.4.21 的 API token 不能访问 `termproxy`/VNC，因此本插件不再签发 token，而是签发临时 PVE 用户。`manage` 级的 `PVEVMAdmin` 包含 `VM.Console`，所以可以直接使用 console；`read`/`operate` 级没有 `VM.Console`，仍不能进入 console。节点/宿主机层权限（`Sys.*`）不在任何级别中。

**来宾登录提示**：PVE console 是虚拟机/容器自己的控制台，不是宿主机 shell。LXC 默认 `cmode=tty` 会停在来宾的 `login:` 提示；脚本此时会停止并向代理返回 `login_required`，不会把命令继续送给登录提示。可按内置技能指引向用户申请来宾账号密码（通过 `PVE_GUEST_USER` / `PVE_GUEST_LOGIN_PASSWORD` 环境变量），或由用户自行登录，或经用户明确批准后将 LXC 切到 `cmode=shell` 并重启；不要在登录提示上反复重试。

**吊销说明**：删除临时用户会阻止之后的新登录，但 PVE 不会自动终止已经建立的终端会话；PVE 8 的 ticket 默认约 2 小时有效。插件删除 ACL 是立即切断新 API 权限的关键步骤，仍不能强制断开已经打开的 console 会话。需要严格即时断开时，需要另外实现由插件代理 console 连接的方案。

## 安全模型

1. **管理员密码不进入模型上下文。** 它只用于插件后台管理用户、角色和 ACL。
2. **每授权一个临时用户。** 用户名为 `dsh-<grantId>@pve`，密码随机生成，有明确过期时间，不加入任何组，不拥有 API token；仅在用户批准后创建。
3. **最小 ACL。** 临时用户只获得目标 `/vms/<id>` 的上表角色权限。`read`/`operate` 不含 `VM.Console`；`manage` 才包含 console 所需的 `VM.Console`。
4. **强校验。** 每次签发后和周期复核时都会检查：
   - 临时用户存在、启用、未过期且过期时间不晚于授权期限；
   - 用户没有组成员，没有被插件之外创建的 API token；
   - ACL 只能覆盖已授权的 `/vms/<id>`，且角色正确；
   - 用临时用户实际登录并调用 `/access/permissions`，有效权限路径和权限集合必须与授权级别完全一致；
   - 自定义角色 `DSHPVE_Read`/`DSHPVE_Operate` 的权限不能被改动。
5. **周期复核与自动吊销。** 默认每 60 秒复核一次（可在设置里调整），取凭据前也会核对。发现任何越权迹象立即吊销：先删除 ACL，再删除临时用户和本地密码；失败会在后续周期重试。插件还会定期清理带插件标记但没有有效授权的孤儿临时用户。
6. **按对话隔离。** 临时用户与对话 ID 绑定；向另一个对话索取或吊销本对话的凭据会被拒绝并写入严重级审计。
7. **审计。** 连接、申请、同意/拒绝、签发、取凭据、吊销、失败、异常和策略变更都写入 `$DSH_HOME/pve-access/audit.jsonl`，并可在设置页查看。日志不包含密码。
8. **待审批申请绑定目标。** 申请记录创建时的 PVE 主机和端口；获批时若目标已变，申请会被取消而不是签发给另一台 PVE。断开连接会取消所有待审批申请。原生审批提示和插件审计共享同一个目标绑定。

### 管理员账号只用于插件后台

插件不注册任何“用管理员权限操作 PVE”的代理工具。代理能调用的只有：

- `pve_access_request`：申请授权（需要用户审批）；
- `pve_access_status`：查看当前对话的授权；
- `pve_access_env`：取回当前对话的临时用户凭据环境变量；
- `pve_access_release`：释放当前对话自己的授权。

审批本身走 DSH 原生审批流程；插件 HTTP 路由只接受已认证的 Web 会话所有者，代理不能通过这些路由自己批准申请。

## 已知限制

- **console 仅在 `manage` 级别可用**（需要 `VM.Console`）；`read`/`operate` 只能使用 REST API。节点级 shell/状态不在授权范围内。
- 临时用户创建在 `pve` realm；如果该 realm 强制要求 TFA，临时用户没有第二因素，密码登录会失败。管理员登录也不支持 TFA，请使用不受 TFA 限制的专用管理账号。
- 临时用户与 `pve` 域绑定，插件只会自动创建 `pve` 域账号。
- 修改 PVE 主机或端口前，必须先吊销全部有效授权，并等待/取消所有待审批申请（设置页有「吊销全部授权」）。
- 断开连接会自动吊销所有有效授权、取消所有待审批申请，并删除所有临时用户及其 ACL；确认框会明确说明前两项。
- 发现临时用户被手动加入组、增加 ACL 或创建 token 时，插件会吊销该授权并删除该用户。
- 临时用户密码为了交给模型使用，会出现在工具结果和会话日志中。它可以登录 PVE API/console，且能访问的范围就是本次批准的目标 VM；PVE 登录 ticket 默认约 2 小时有效。已建立的 console 会话不会因为删除用户而自动终止；删除 ACL 是立即切断新 API 请求的关键步骤。不要把工作区里的其他 PVE 凭据交给会话。
- 本插件只能约束它自己创建的临时用户。请删除或轮换工作区内遗留的 PVE 测试账号/硬编码密码，并检查其他 PVE 相关插件或技能是否提供了绕过路径；否则会话可以绕过本插件直接使用那些凭据。
- DSH 主机操作系统层面的文件隔离仍由 DSH 沙箱/权限决定；插件只能保证 PVE API 层的授权边界。

## 数据位置

- 授权元数据（不含密钥）：`$DSH_HOME/pve-access/state.json`
- 安全审计：`$DSH_HOME/pve-access/audit.jsonl`
- 管理员密码、连接信息、每个授权临时用户的密码：DSH 凭据服务记录
  - `pve-access/connection`
  - `pve-access/grant-<grantId>`

凭据记录键必须是 DSH 0.3.x 要求的 `<scope>/<id>` 形式，两个段都只能匹配 `[a-z][a-z0-9-]*`；冒号、下划线或额外斜杠都会导致凭据服务在下次启动时加载失败。插件在构造这些 key 时会在启动阶段直接校验，避免再次写入不合规记录。

默认 `$DSH_HOME` 是 `~/.dsh`。状态文件和审计文件权限为 `0600`，目录为 `0700`。

## 开发与测试

代码不依赖外部 npm 包：

- `index.js`：Host 入口、工具和 HTTP 路由；
- `lib/service.js`：连接、临时用户/ACL 生命周期、复核/吊销、审计和状态；
- `lib/api.js`：PVE HTTPS 传输、输入校验、环境变量构造；
- `client.js`：设置页、对话输入栏触发按钮、浮动状态/授权面板；
- `test/`：模拟 PVE 和测试。

```bash
node --check index.js
node --check client.js
node --test test/service.test.mjs test/skill-integration.mjs test/skill.test.mjs \
  test/console-login.test.mjs test/routes.test.mjs test/client-static.test.mjs
```

`test/live-pve-check.mjs` 可用环境变量对真实 PVE 做只读连接/清单检查：

```bash
PVE_HOST=pve.example.com PVE_USER=admin@pve PVE_PASSWORD='…' \
  node test/live-pve-check.mjs
```

不要在测试文件里写死真实凭据。

`test/skill-integration.mjs` 默认调用插件内置 `skill/proxmox-vm-ops/` 下的 `scripts/pve.py` 和 `scripts/pve_console.py`；也可以通过 `PVE_OPS_SKILL_DIR` 指向另一个技能目录（例如用户自己安装的版本）。指定的外部目录缺少脚本时，该测试会跳过而不是失败。
