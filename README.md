# dsh-pve-access

按对话审批的 Proxmox VE（PVE）访问代理，面向 DSH Web。

它让 DSH 能直接管理 PVE，同时不把管理员密码或试用账号交给模型。用户在界面里连接 PVE 主机；每个对话在获批后只拿到**仅限指定虚拟机、指定权限级别、在有效期内且启用 PVE 权限隔离（privsep）的 API 令牌**。所有签发、使用、吊销和权限复核都会写入安全审计。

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
  https://github.com/dengmotong/dsh-pve-access/releases/download/v0.1.2/dsh-pve-access-0.1.2.tgz
```

安装后在 DSH 的「插件」页确认 `dsh-pve-access` 已启用；当前 profile 禁用 HMR 时需要重启 DSH。以目录或链接方式安装时，不要把插件目录移动到别处。

插件自带匹配版本的 `proxmox-vm-ops` 技能（说明与脚本都在包的 `skill/proxmox-vm-ops/` 中）。启用插件后，该技能会自动出现在 DSH 的技能目录里，无需另外复制到 `$DSH_HOME/skills`；停用插件时它随之消失。项目级同名技能仍然优先，用户目录里的同名旧版技能会被插件内置版本覆盖。

然后：

1. 进入 **设置 → Proxmox VE 授权访问**。
2. 填写：
   - PVE 主机或 IP（HTTPS，默认端口 8006）
   - 管理员账号（例如 `root@pam`）和密码
   - 服务账号（默认 `dsh-access@pve`，必须是 `pve` 域的专用账号）
   - 是否校验 TLS 证书（默认开启；PVE 使用自签证书时需要关闭）
3. 点「测试连接」，再点「保存」。

管理员账号需要能管理 PVE 用户、角色和 ACL（`root@pam` 或等价权限），因为插件需要：
- 创建/维护专用服务账号；
- 创建自定义角色 `DSHPVE_Read`、`DSHPVE_Operate`；
- 为每个对话签发的令牌添加 `/vms/<id>` ACL；
- 复核令牌的实际权限并在异常时吊销。

管理员密码和所有令牌密钥只保存在 DSH 的凭据服务中，不写入 profile 的 `cordis.patch.yml`、插件状态文件或审计日志。授权策略（不敏感）保存在 `$DSH_HOME/pve-access/state.json`。

## 给对话授予权限

### 方式一：代理申请，用户同意

代理在需要访问 PVE 时调用 `pve_access_request`，指定 VMID、级别、时长和原因。调用会触发 **DSH 原生审批提示**（「等待审批」条，支持「允许一次 / 拒绝」），并接管输入区等待用户处理。DSH 的通知渠道可以提醒用户，用户也可以停止当前轮次来取消申请。

- 允许一次：插件在 PVE 上创建令牌，工具立即返回环境变量，任务继续；
- 拒绝：工具返回明确的拒绝结果，不创建任何令牌；
- 取消或停止轮次：申请取消，不创建任何令牌。

如果待审批记录因断开连接等原因先被取消，原生审批提示也会被撤回；此时点击提示不会签发令牌。

原生审批请求会经过 DSH 的 `approval/request` 事件；已安装的通知插件（例如 `dsh-notify-me`）可以在页面外发送提醒，支持时还可以直接在通知上允许或拒绝。

审批请求会在 DSH 会话日志中留下 `approval/asked` 和 `approval/decided` 事件；插件的安全审计日志也会记录 `request.created` / `request.approved` / `request.denied` / `request.cancelled` 和后续的 `grant.created`。

### 方式二：用户直接授予

点击对话输入栏的「PVE」按钮，进入「授权」页，点「授予访问…」，勾选或手填 VMID，选择级别和分钟数后点「授权」。当前对话会得到自己的令牌；代理可以用 `pve_access_status` 看到它，用 `pve_access_env` 取回环境变量。

### 权限级别

| 级别 | PVE 角色（仅作用于所选 VM） | 可用能力 |
| --- | --- | --- |
| `read` | `DSHPVE_Read` = `VM.Audit` | 查看状态、配置 |
| `operate` | `DSHPVE_Operate` = `VM.Audit` + `VM.PowerMgmt` + `VM.Snapshot` + `VM.Snapshot.Rollback` | 启停、快照/回滚 |
| `manage` | `PVEVMAdmin` | 该 VM 上的全部 VM 级操作（配置、克隆、备份等） |

每个令牌都带 `privsep=1` 和过期时间。PVE 对权限隔离令牌的有效权限是**用户权限 ∩ 令牌权限**；插件为服务账号补上与当前有效授权相同的 ACL，因此令牌有效权限恰好等于上表，不会超出。

## 与 proxmox-vm-ops 配合

授权成功后，工具返回：

```bash
PVE_HOST=https://pve.example.com:8006
PVE_USER=dsh-access@pve!dsh-1a2b3c4d
PVE_PASSWORD=<token secret>
PVE_API_TOKEN=dsh-access@pve!dsh-1a2b3c4d=<token secret>
PVE_VERIFY=0
```

插件内置的 `proxmox-vm-ops` 已支持这些变量（检测到令牌形式的用户名或 `PVE_API_TOKEN` 后改用 `PVEAPIToken` 头，而不是申请 ticket），启用插件即可使用，不需要单独安装或升级该技能。示例：

```bash
python3 scripts/pve.py ls
python3 scripts/pve.py status 101
python3 scripts/pve.py snapshot 101 before-upgrade
```

**重要限制**：PVE 不允许 API 令牌访问虚拟机/节点控制台端点（`termproxy`、VNC）。因此 `pve_console.py` 在令牌模式下会明确拒绝。需要进入虚拟机执行命令时，必须另外提供基于用户密码的凭据；本插件不提供这种凭据。`pve.py` 的状态、配置、电源、快照、RRD 等 REST API 操作不受影响。

## 安全模型

1. **管理员密码不进入模型上下文。** 它只用于插件后台管理用户、角色、ACL 和令牌。
2. **专用服务账号。** `dsh-access@pve` 的密码随机生成且不保存、不使用，不加入任何组；插件的令牌只属于这个账号。
3. **每授权一个令牌，且只带该授权的 ACL。** 服务账号也只获得与当前有效授权相同的直接 ACL，授权结束即回收。
4. **强校验。** 每次签发后都会用令牌实际调用 `/access/permissions`，检查：
   - 令牌 `privsep` 必须为启用；
   - 令牌过期时间不得晚于授权期限；
   - 令牌 ACL 与服务账号 ACL 只能覆盖已授权的 `/vms/<id>`；
   - 令牌的有效权限路径和权限集合必须与授权级别完全一致；
   - 服务账号不能有插件之外的令牌或多余 ACL/组；
   - 自定义角色的权限不能被改动。
5. **周期复核与自动吊销。** 默认每 60 秒复核一次（可在设置里调整），取凭据前也会核对。发现任何越权迹象立即吊销；服务账号被改动时吊销其全部授权并移除直接 ACL/组成员关系，避免残留访问。
6. **按对话隔离。** 令牌与对话 ID 绑定；向另一个对话索取或吊销本对话的令牌会被拒绝并写入严重级审计。
7. **审计。** 连接、申请、同意/拒绝、签发、取凭据、吊销、失败、异常和策略变更都写入 `$DSH_HOME/pve-access/audit.jsonl`，并可在设置页查看。日志不包含密码或令牌密钥。
8. **待审批申请绑定目标。** 申请记录创建时的 PVE 主机、端口和服务账号；获批时若目标已变，申请会被取消而不是签发给另一台 PVE。断开连接会取消所有待审批申请。原生审批提示和插件审计共享同一个目标绑定。

### 管理员账号只用于插件后台

插件不注册任何“用管理员权限操作 PVE”的代理工具。代理能调用的只有：

- `pve_access_request`：申请授权（需要用户审批）；
- `pve_access_status`：查看当前对话的授权；
- `pve_access_env`：取回当前对话的令牌环境变量；
- `pve_access_release`：释放当前对话自己的授权。

审批本身走 DSH 原生审批流程；插件 HTTP 路由只接受已认证的 Web 会话所有者，代理不能通过这些路由自己批准申请。

## 已知限制

- **API 令牌不能开控制台**（PVE 设计限制），因此本插件只做 REST API 授权，不提供控制台会话。需要控制台时请改用单独的用户凭据，并自行承担其权限范围。
- 管理员登录不支持 PVE 的 TOTP/二次验证；请使用不受 TFA 限制的专用管理账号，或先在 PVE 侧处理 TFA。
- 服务账号必须使用 `pve` 域。插件只会自动创建 `pve` 域账号。
- 修改 PVE 主机、端口或服务账号前，必须先吊销全部有效授权，并等待/取消所有待审批申请（设置页有「吊销全部授权」）。
- 断开连接会自动吊销所有有效授权、取消所有待审批申请，并清理服务账号的直接 ACL/组成员关系；确认框会明确说明前两项。
- 发现服务账号被手动加了未知令牌或 ACL 时，插件会吊销并阻断后续签发；需要在 PVE 里清理未知令牌/ACL 后重试。
- 令牌密钥为了交给模型使用，会出现在工具结果和会话日志中。它只在授权期限内有效，并被 PVE 限制在指定 VM。不要把工作区里的其他 PVE 凭据交给会话。
- 本插件只能约束它自己签发的令牌。请删除或轮换工作区内遗留的 PVE 测试账号/硬编码密码，并检查其他 PVE 相关插件或技能是否提供了绕过路径；否则会话可以绕过本插件直接使用那些凭据。
- DSH 主机操作系统层面的文件隔离仍由 DSH 沙箱/权限决定；插件只能保证 PVE API 层的授权边界。

## 数据位置

- 授权元数据（不含密钥）：`$DSH_HOME/pve-access/state.json`
- 安全审计：`$DSH_HOME/pve-access/audit.jsonl`
- 管理员密码、连接信息、每个授权的令牌密钥：DSH 凭据服务记录
  - `pve-access/connection`
  - `pve-access/grant-<grantId>`

凭据记录键必须是 DSH 0.3.x 要求的 `<scope>/<id>` 形式，两个段都只能匹配 `[a-z][a-z0-9-]*`；冒号、下划线或额外斜杠都会导致凭据服务在下次启动时加载失败。插件在构造这些 key 时会在启动阶段直接校验，避免再次写入不合规记录。

默认 `$DSH_HOME` 是 `~/.dsh`。状态文件和审计文件权限为 `0600`，目录为 `0700`。

## 开发与测试

代码不依赖外部 npm 包：

- `index.js`：Host 入口、工具和 HTTP 路由；
- `lib/service.js`：连接、令牌签发/复核/吊销、审计和状态；
- `lib/api.js`：PVE HTTPS 传输、输入校验、环境变量构造；
- `client.js`：设置页、对话输入栏触发按钮、浮动状态/授权面板；
- `test/`：模拟 PVE 和测试。

```bash
node --check index.js
node --check client.js
node --test test/service.test.mjs test/token-skill-integration.mjs test/skill.test.mjs \
  test/routes.test.mjs test/client-static.test.mjs
```

`test/live-pve-check.mjs` 可用环境变量对真实 PVE 做只读连接/清单检查：

```bash
PVE_HOST=pve.example.com PVE_USER=admin@pve PVE_PASSWORD='…' \
  node test/live-pve-check.mjs
```

不要在测试文件里写死真实凭据。

`test/token-skill-integration.mjs` 默认调用插件内置 `skill/proxmox-vm-ops/` 下的 `scripts/pve.py` 和 `scripts/pve_console.py`；也可以通过 `PVE_OPS_SKILL_DIR` 指向另一个技能目录（例如用户自己安装的版本）。指定的外部目录缺少脚本时，该测试会跳过而不是失败。
