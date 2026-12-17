/**
 * Browser half of dsh-pve-access.
 *
 * Two surfaces share one Host service:
 *   • the PVE trigger in `conversation.input.left` opens a document-portal
 *     popover with PVE status, the grants of this conversation, manual grants
 *     and connection settings;
 *   • the settings section `settings.section` owns the PVE connection, the
 *     grant policy, the inventory and the security audit.
 *
 * Agent access requests use the native DSH approval prompt and are not answered
 * by this module. All state comes from the exact authenticated routes registered
 * by the Host half. Administrator credentials and temporary user passwords never reach this module.
 */
window.__ModuleLoader__.load({
  id: 'dsh-pve-access',
  factory(require) {
    const React = require('react')
    const h = React.createElement
    const { useCallback, useEffect, useMemo, useRef, useState } = React

    const LOCALE_NS = 'pve-access-ui'
    const LEVELS = ['read', 'operate', 'manage']

    const zh = {
      'dock.title': 'PVE 授权',
      'dock.notConfigured': '未配置',
      'dock.ready': 'PVE {host}（已配置）',
      'dock.connectionError': '连接需要处理',
      'dock.expand': '详情',
      'dock.collapse': '收起',
      'dock.pending': '{count} 个待审批',
      'dock.grants': '{count} 个有效授权',
      'dock.loading': '加载中…',
      'dock.loadError': '无法读取 PVE 授权状态：{error}',
      'dock.retry': '重试',
      'dock.grantAccess': '授予访问…',
      'dock.connection': '连接设置…',
      'dock.close': '关闭',
      'dock.pendingTitle': '待审批申请',
      'dock.noPending': '没有待审批的申请。',
      'dock.grantsTitle': '当前对话的授权',
      'dock.noGrants': '当前对话没有有效的授权。',
      'dock.recentTitle': '最近结束',
      'dock.consoleNote': '提示：manage 级别包含 VM.Console，可用 pve_console.py 进入虚拟机/容器 console；read 和 operate 级别仅 REST API。',
      'dock.requestFor': '申请访问虚拟机 {vmids}',
      'dock.pendingTarget': '目标：{host}:{port}',
      'dock.reason': '原因',
      'dock.minutes': '{minutes} 分钟',
      'dock.expires': '有效期至 {time}',
      'dock.lastVerified': '权限校验于 {time}',
      'dock.approve': '同意',
      'dock.deny': '拒绝',
      'dock.approving': '正在同意…',
      'dock.denying': '正在拒绝…',
      'dock.deciding': '处理中…',
      'dock.revoke': '吊销',
      'dock.revoking': '正在移除临时用户…',
      'dock.revokePending': '本地已移除访问；PVE 侧清理待重试。',
      'dock.revokeConfirm': '吊销虚拟机 {vmids} 的 PVE 授权？',
      'dock.granted': '已同意并签发临时访问凭据。',
      'dock.denied': '已拒绝该申请。',
      'dock.revoked': '已吊销授权。',
      'dock.actionFailed': '操作失败：{error}',
      'dock.statusActive': '有效',
      'dock.statusRevoking': '吊销中',
      'dock.statusRevoked': '已吊销',
      'dock.statusExpired': '已到期',
      'dock.session': '对话 {id}',
      'level.read': '只读',
      'level.operate': '操作',
      'level.manage': '管理',
      'trigger.aria': 'PVE 状态与授权',
      'trigger.ariaWithCount': 'PVE 状态与授权（{count} 个有效授权）',
      'trigger.stateConfigured': '已配置',
      'trigger.stateError': '连接异常',
      'trigger.stateNotConfigured': '未配置',
      'popover.title': 'Proxmox VE',
      'popover.configured': 'PVE {host}',
      'popover.notConfigured': '未配置',
      'popover.close': '关闭',
      'tab.status': '状态',
      'tab.grants': '授权',
      'tab.connection': '连接',

      'connection.title': 'PVE 连接',
      'connection.intro': '管理员密码由 DSH 凭据服务保存，不写入插件配置。每个对话授权都会创建一个独立的临时 PVE 用户，并以目标虚拟机 ACL 限定权限；授权结束或吊销时会删除该用户。',
      'connection.host': '主机或 IP',
      'connection.hostPlaceholder': '例如 pve.example.com',
      'connection.port': '端口',
      'connection.user': '管理员账号',
      'connection.userHint': '例如 root@pam',
      'connection.password': '管理员密码',
      'connection.passwordKeep': '留空则保留已保存的密码',
      'connection.passwordPlaceholder': 'PVE 密码',
      'connection.verifyTls': '校验 TLS 证书',
      'connection.verifyTlsHint': '仅在 PVE 使用自签证书时关闭。',
      'connection.adminHint': '管理员账号需要用户、角色和 ACL 管理权限（root@pam 或等价权限）。',
      'connection.tfaHint': '不支持需要 TOTP/WebAuthn 二次验证的账号登录；请使用不受 TFA 限制的专用管理账号。',
      'connection.test': '测试连接',
      'connection.save': '保存',
      'connection.remove': '断开连接',
      'connection.removeConfirm': '断开会移除已保存的 PVE 连接，吊销所有有效授权，并取消所有待审批申请。继续？',
      'connection.saving': '正在保存…',
      'connection.removing': '正在断开…',
      'connection.testing': '正在测试…',
      'connection.testOk': '已连接 PVE {version}。',
      'connection.saved': '连接已保存并验证。',
      'connection.removed': '连接已移除。',
      'connection.notConfigured': '尚未连接 PVE 主机。',
      'connection.storedError': '已保存的连接有错误：{error}',
      'connection.actionFailed': '连接操作失败：{error}',
      'connection.activeGrantsError': '更改 PVE 主机或端口前，请先吊销全部有效授权（设置页有“吊销全部授权”）。',
      'connection.pendingRequestsError': '更改 PVE 主机或端口前，请先处理或取消所有待审批的访问申请。',
      'connection.targetRequestsError': '更改 PVE 主机或端口前，请先吊销全部有效授权，并处理或取消所有待审批的访问申请。',

      'grant.title': '为当前对话授予访问',
      'grant.intro': '当前对话会拿到仅限所选虚拟机和权限级别的独立临时 PVE 用户；任务完成后请吊销，插件会删除该用户及其 ACL。',
      'grant.vmids': '虚拟机（勾选或手填 ID）',
      'grant.manualVmids': '其他虚拟机 ID（逗号分隔）',
      'grant.manualVmidsPlaceholder': '101, 102',
      'grant.level': '权限级别',
      'grant.level.readHint': 'VM.Audit：查看状态和配置。',
      'grant.level.operateHint': '增加 VM.PowerMgmt 及快照/回滚。',
      'grant.level.manageHint': '仅在所选虚拟机上授予 PVEVMAdmin。',
      'grant.minutes': '分钟',
      'grant.reason': '原因',
      'grant.reasonDefault': '在本次对话中授予',
      'grant.submit': '授权',
      'grant.submitting': '正在授权…',
      'grant.success': '已为虚拟机 {vmids} 授予访问。',
      'grant.needVmids': '请至少选择一个或填写一个虚拟机 ID。',
      'grant.invalidVmids': '虚拟机 ID 必须是正整数。',
      'grant.invalidMinutes': '分钟数必须是 1 到 {max} 之间的整数。',
      'grant.actionFailed': '授权失败：{error}',
      'grant.inventoryLoading': '正在读取 PVE 清单…',
      'grant.inventoryEmpty': '未返回虚拟机列表，请手动填写 ID。',
      'grant.inventoryFailed': '无法读取清单：{error}',
      'grant.guestMeta': '{type} · {status}',
      'grant.unnamed': '未命名',

      'settings.title': 'Proxmox VE 授权访问',
      'settings.subtitle': '连接并查看 PVE 主机，管理按对话创建的临时用户授权，并查看安全审计。对话永远拿不到管理员密码。',
      'settings.tokensNote': '每个授权创建一个仅限目标虚拟机的临时 PVE 用户；manage 级别包含 console，read/operate 级别仅提供 REST API 权限。',
      'settings.connectionTitle': '连接',
      'settings.statusTitle': 'PVE 状态',
      'settings.version': 'PVE {version}',
      'settings.nodes': '节点',
      'settings.guests': '虚拟机',
      'settings.noGuests': '管理员账号看不到任何虚拟机。',
      'settings.inventoryWarning': '清单读取警告：{error}',
      'settings.inventoryFailed': '无法读取清单：{error}',
      'settings.notConnected': '请先在上方连接 PVE 主机以查看清单。',
      'settings.pendingRequests': '对话中还有 {count} 个待审批的 PVE 访问申请。更改主机或端口前，请先在对应对话中处理或取消它们。',
      'settings.policyTitle': '授权策略',
      'settings.maxGrantMinutes': '最长授权分钟数',
      'settings.approvalTimeoutSeconds': '审批等待（秒）',
      'settings.verifyIntervalSeconds': '权限复核间隔（秒）',
      'settings.policyHint': '最长授权时间和权限复核间隔在整个插件中生效。访问申请使用 DSH 原生审批提示，可以在对话中等待、发送通知或中断。',
      'settings.savePolicy': '保存策略',
      'settings.policySaved': '策略已保存。',
      'settings.invalidPolicy': '请输入允许范围内的整数（最长授权 1–1440 分钟，复核间隔 10–600 秒）。',
      'settings.grantsTitle': '有效授权',
      'settings.noGrants': '没有有效授权。',
      'settings.revokeAll': '吊销全部授权',
      'settings.revokeAllConfirm': '吊销所有对话中的全部 PVE 授权？',
      'settings.revokeAllDone': '已吊销 {count} 个授权。',
      'settings.revokePending': '{count} 个清理操作仍待重试。',
      'settings.verify': '执行安全校验',
      'settings.verifying': '正在校验…',
      'settings.verifyDone': '已校验 {checked} 个授权，{failed} 个失败。',
      'settings.auditTitle': '安全审计',
      'settings.auditEmpty': '还没有审计记录。',
      'settings.auditRefresh': '刷新审计',
      'settings.loading': '正在加载设置…',
      'settings.loadError': '无法加载设置：{error}',
      'settings.refresh': '刷新',
      'settings.refreshing': '正在刷新…',
      'settings.revokeConfirm': '吊销虚拟机 {vmids} 的 PVE 授权？',
      'status.quorum': '仲裁：{state}',
      'status.quorate': '正常',
      'status.notQuorate': '异常',
      'status.clusterName': '集群 {name}',
      'status.refresh': '刷新',
      'status.refreshing': '刷新中…',
      'status.loading': '正在读取 PVE 状态…',
      'status.error': '无法读取 PVE 状态：{error}',
      'status.partial': '部分状态不可用：{error}',
      'status.empty': '暂无状态数据',
      'status.guestCount': '{running} 台运行 / 共 {total} 台',
      'status.updated': '更新于 {time}',
      'status.nodes': '节点',
      'status.guests': '虚拟机',
      'status.storage': '存储',
      'status.noNodes': '没有节点',
      'status.noGuests': '没有虚拟机',
      'status.noStorage': '没有存储',
      'status.resourcesUnavailable': '虚拟机与存储清单不可用',
      'status.cpu': 'CPU',
      'status.memory': '内存',
      'status.disk': '磁盘',
      'status.uptime': '运行 {uptime}',
      'status.guestMeta': 'CPU {cpu} · 内存 {memory}',
      'status.days': '天',
      'status.hours': '小时',
      'status.minutes': '分钟',
      'status.online': '在线',
      'status.offline': '离线',
      'status.running': '运行中',
      'status.stopped': '已停止',
      'status.paused': '已暂停',
      'status.available': '可用',
      'status.unknown': '未知',
      'statusValue.online': '在线',
      'statusValue.offline': '离线',
      'statusValue.running': '运行中',
      'statusValue.stopped': '已停止',
      'statusValue.paused': '已暂停',
      'statusValue.available': '可用',
      'statusValue.unavailable': '不可用',
      'statusValue.unknown': '未知',

      'audit.severity.info': '信息',
      'audit.severity.warn': '警告',
      'audit.severity.critical': '严重',
      'audit.connection.saved': '已保存 PVE 连接（{host}，管理员 {user}）。',
      'audit.connection.removed': '已移除 PVE 连接（{host}）。',
      'audit.request.created': '申请 {requestId}：虚拟机 {vmids}，{level}，{minutes} 分钟。{reason}',
      'audit.request.approved': '已同意申请 {requestId}：虚拟机 {vmids}（{level}）。',
      'audit.request.denied': '已拒绝申请 {requestId}：虚拟机 {vmids}。',
      'audit.request.expired': '申请 {requestId}（虚拟机 {vmids}）已超时。',
      'audit.request.cancelled': '申请 {requestId}（虚拟机 {vmids}）已取消。',
      'audit.request.failed': '申请 {requestId} 已同意，但创建临时 PVE 用户失败：{error}',
      'audit.grant.created': '授权 {grantId}：虚拟机 {vmids}，级别 {level}，有效期至 {expires}；临时用户 {userId}。',
      'audit.grant.failed': '授权 {grantId} 失败：{error}',
      'audit.grant.revoking': '正在吊销授权 {grantId}：虚拟机 {vmids}（{reason}）。',
      'audit.grant.revoked': '已吊销授权 {grantId}：虚拟机 {vmids}（{reason}）。',
      'audit.grant.expired': '授权 {grantId}（虚拟机 {vmids}）已到期。',
      'audit.grant.revoke-failed': '无法完成授权 {grantId} 的吊销：{error}',
      'audit.grant.cleanup-failed': '安全：授权 {grantId} 失败后的清理也失败：{error}',
      'audit.grant.violation': '安全：授权 {grantId} 校验失败（{violations}），已吊销临时用户。',
      'audit.grant.env': '已向对话提供授权 {grantId}（虚拟机 {vmids}）的临时用户凭据。',
      'audit.account.created': '已创建 PVE 服务账号 {tokenUser}。',
      'audit.account.role-created': '已创建 PVE 角色 {roleid}，权限 [{privileges}]。',
      'audit.account.violation': '安全：服务账号 {tokenUser} 校验失败（{violations}），其全部授权已吊销。',
      'audit.account.neutralized': '已隔离服务账号 {tokenUser}：移除其直接 ACL 和组成员关系。',
      'audit.access.cross-session': '安全：对话 {sessionId} 试图使用其他对话的授权。',
      'audit.grants.revoked-all': '已吊销全部授权：{count} 个，待清理：{pending} 个。',
      'audit.policy.updated': '授权策略已更新。',
      'audit.state.recovered': '授权状态文件损坏，已备份。',
      'audit.state.grants-dropped': '丢弃了 {count} 条无效授权记录。',
      'audit.state.migrated': '已将旧版令牌授权迁移为待清理状态（{legacyGrants} 条记录，{legacyAccounts} 个旧服务账号）。',
      'audit.legacy.cleaned': '已清理旧版 API 令牌授权（账号：{accounts}，授权记录：{grantRecords} 条）。',
      'audit.grant.orphan-removed': '已删除孤立的临时 PVE 用户 {userId}。',
      'audit.grant.orphan-cleanup-failed': '安全：清理孤立临时 PVE 用户 {userId} 失败：{message}',
      'audit.security.verified': '已执行安全校验：{checked} 个授权，{failed} 个失败。',
    }

    const en = {
      'dock.title': 'PVE access',
      'dock.notConfigured': 'Not configured',
      'dock.ready': 'PVE {host} (configured)',
      'dock.connectionError': 'Connection needs attention',
      'dock.expand': 'Details',
      'dock.collapse': 'Hide',
      'dock.pending': '{count} pending',
      'dock.grants': '{count} active',
      'dock.loading': 'Loading…',
      'dock.loadError': 'Could not read the PVE access state: {error}',
      'dock.retry': 'Retry',
      'dock.grantAccess': 'Grant access…',
      'dock.connection': 'Connection…',
      'dock.close': 'Close',
      'dock.pendingTitle': 'Pending requests',
      'dock.noPending': 'No pending requests.',
      'dock.grantsTitle': 'Grants for this conversation',
      'dock.noGrants': 'No active grants for this conversation.',
      'dock.recentTitle': 'Recently ended',
      'dock.consoleNote': 'Note: the manage level includes VM.Console for VM/CT consoles through pve_console.py; read and operate are REST only.',
      'dock.requestFor': 'Access requested for VM {vmids}',
      'dock.pendingTarget': 'Target: {host}:{port}',
      'dock.reason': 'Reason',
      'dock.minutes': '{minutes} min',
      'dock.expires': 'Expires {time}',
      'dock.lastVerified': 'Permissions verified {time}',
      'dock.approve': 'Approve',
      'dock.deny': 'Deny',
      'dock.approving': 'Approving…',
      'dock.denying': 'Denying…',
      'dock.deciding': 'Processing…',
      'dock.revoke': 'Revoke',
      'dock.revoking': 'Removing temporary user…',
      'dock.revokePending': 'Local access removed; PVE-side cleanup is pending.',
      'dock.revokeConfirm': 'Revoke the PVE grant for VM {vmids}?',
      'dock.granted': 'Approved and issued temporary credentials.',
      'dock.denied': 'The request was denied.',
      'dock.revoked': 'Grant revoked.',
      'dock.actionFailed': 'Action failed: {error}',
      'dock.statusActive': 'active',
      'dock.statusRevoking': 'revoking',
      'dock.statusRevoked': 'revoked',
      'dock.statusExpired': 'expired',
      'dock.session': 'Conversation {id}',
      'level.read': 'Read',
      'level.operate': 'Operate',
      'level.manage': 'Manage',
      'trigger.aria': 'PVE status and access',
      'trigger.ariaWithCount': 'PVE status and access ({count} active grants)',
      'trigger.stateConfigured': 'configured',
      'trigger.stateError': 'connection error',
      'trigger.stateNotConfigured': 'not configured',
      'popover.title': 'Proxmox VE',
      'popover.configured': 'PVE {host}',
      'popover.notConfigured': 'Not configured',
      'popover.close': 'Close',
      'tab.status': 'Status',
      'tab.grants': 'Access',
      'tab.connection': 'Connection',

      'connection.title': 'PVE connection',
      'connection.intro': "The administrator password is stored by DSH's credential service, never in plugin configuration. Each conversation grant creates a temporary PVE user with ACLs only on the approved VMs; ending or revoking the grant deletes that user.",
      'connection.host': 'Host or IP',
      'connection.hostPlaceholder': 'e.g. pve.example.com',
      'connection.port': 'Port',
      'connection.user': 'Admin user',
      'connection.userHint': 'For example root@pam',
      'connection.password': 'Admin password',
      'connection.passwordKeep': 'Leave blank to keep the saved password',
      'connection.passwordPlaceholder': 'PVE password',
      'connection.verifyTls': 'Verify the TLS certificate',
      'connection.verifyTlsHint': 'Disable only for a PVE host with a self-signed certificate.',
      'connection.adminHint': 'The admin account needs user, role and ACL management permissions (root@pam or equivalent).',
      'connection.tfaHint': 'Accounts with TOTP/WebAuthn two-factor login are not supported; use a dedicated admin account without TFA.',
      'connection.test': 'Test connection',
      'connection.save': 'Save',
      'connection.remove': 'Disconnect',
      'connection.removeConfirm': 'Disconnect removes the saved PVE connection, revokes all active grants, and cancels all pending requests. Continue?',
      'connection.saving': 'Saving…',
      'connection.removing': 'Disconnecting…',
      'connection.testing': 'Testing…',
      'connection.testOk': 'Connected to PVE {version}.',
      'connection.saved': 'Connection saved and verified.',
      'connection.removed': 'Connection removed.',
      'connection.notConfigured': 'No PVE host is connected.',
      'connection.storedError': 'Saved connection error: {error}',
      'connection.actionFailed': 'Connection action failed: {error}',
      'connection.activeGrantsError': 'Revoke all active grants before changing the PVE host or port (Settings has a "Revoke all grants" action).',
      'connection.pendingRequestsError': 'Answer or cancel all pending PVE access requests before changing the PVE host or port.',
      'connection.targetRequestsError': 'Revoke all active grants and answer or cancel all pending PVE access requests before changing the PVE host or port.',

      'grant.title': 'Grant access to this conversation',
      'grant.intro': 'This conversation receives its own temporary PVE user for exactly the selected VMs and level. Revoke it when the task is done; the plugin deletes the user and its ACLs.',
      'grant.vmids': 'VMs (select or type ids)',
      'grant.manualVmids': 'Additional VMIDs (comma separated)',
      'grant.manualVmidsPlaceholder': '101, 102',
      'grant.level': 'Level',
      'grant.level.readHint': 'VM.Audit: status and configuration.',
      'grant.level.operateHint': 'Adds VM.PowerMgmt and snapshot/rollback.',
      'grant.level.manageHint': 'PVEVMAdmin on the selected VM only.',
      'grant.minutes': 'Minutes',
      'grant.reason': 'Reason',
      'grant.reasonDefault': 'Granted in this conversation',
      'grant.submit': 'Grant',
      'grant.submitting': 'Granting…',
      'grant.success': 'Access granted for VM {vmids}.',
      'grant.needVmids': 'Select or enter at least one VMID.',
      'grant.invalidVmids': 'VMIDs must be positive integers.',
      'grant.invalidMinutes': 'Minutes must be a whole number between 1 and {max}.',
      'grant.actionFailed': 'Grant failed: {error}',
      'grant.inventoryLoading': 'Loading the PVE inventory…',
      'grant.inventoryEmpty': 'No guests were returned; type the VMIDs manually.',
      'grant.inventoryFailed': 'Could not load the inventory: {error}',
      'grant.guestMeta': '{type} · {status}',
      'grant.unnamed': 'unnamed',

      'settings.title': 'Proxmox VE access',
      'settings.subtitle': 'Connect and inspect a PVE host, manage per-conversation temporary-user grants and review the security audit. Conversations never receive the administrator password.',
      'settings.tokensNote': 'Each grant creates a temporary PVE user restricted to the target VMs; manage includes console, while read and operate are REST only.',
      'settings.connectionTitle': 'Connection',
      'settings.statusTitle': 'PVE status',
      'settings.version': 'PVE {version}',
      'settings.nodes': 'Nodes',
      'settings.guests': 'Guests',
      'settings.noGuests': 'No guests are visible to the administrator account.',
      'settings.inventoryWarning': 'Inventory warning: {error}',
      'settings.inventoryFailed': 'Could not load the inventory: {error}',
      'settings.notConnected': 'Connect a PVE host above to see its inventory.',
      'settings.pendingRequests': '{count} PVE access request(s) are waiting in conversations. Answer or cancel them before changing the host or port.',
      'settings.policyTitle': 'Grant policy',
      'settings.maxGrantMinutes': 'Maximum grant minutes',
      'settings.approvalTimeoutSeconds': 'Request timeout (seconds)',
      'settings.verifyIntervalSeconds': 'Permission recheck interval (seconds)',
      'settings.policyHint': 'The maximum grant duration and permission recheck interval apply across the plugin. Access requests use the native DSH approval prompt, so they can wait, notify, or be interrupted in the conversation.',
      'settings.savePolicy': 'Save policy',
      'settings.policySaved': 'Policy saved.',
      'settings.invalidPolicy': 'Enter whole numbers in range (max grant 1–1440 minutes, recheck interval 10–600 seconds).',
      'settings.grantsTitle': 'Active grants',
      'settings.noGrants': 'No active grants.',
      'settings.revokeAll': 'Revoke all grants',
      'settings.revokeAllConfirm': 'Revoke every active PVE grant in every conversation?',
      'settings.revokeAllDone': 'Revoked {count} grant(s).',
      'settings.revokePending': '{count} cleanup operation(s) are still pending.',
      'settings.verify': 'Run security check',
      'settings.verifying': 'Checking…',
      'settings.verifyDone': 'Checked {checked} grant(s); {failed} failed.',
      'settings.auditTitle': 'Security audit',
      'settings.auditEmpty': 'No audit events yet.',
      'settings.auditRefresh': 'Refresh audit',
      'settings.loading': 'Loading settings…',
      'settings.loadError': 'Could not load settings: {error}',
      'settings.refresh': 'Refresh',
      'settings.refreshing': 'Refreshing…',
      'settings.revokeConfirm': 'Revoke the PVE grant for VM {vmids}?',
      'status.quorum': 'Quorum: {state}',
      'status.quorate': 'OK',
      'status.notQuorate': 'degraded',
      'status.clusterName': 'Cluster {name}',
      'status.refresh': 'Refresh',
      'status.refreshing': 'Refreshing…',
      'status.loading': 'Loading PVE status…',
      'status.error': 'Could not read PVE status: {error}',
      'status.partial': 'Some status data is unavailable: {error}',
      'status.empty': 'No status data',
      'status.guestCount': '{running} running / {total} guests',
      'status.updated': 'Updated {time}',
      'status.nodes': 'Nodes',
      'status.guests': 'Guests',
      'status.storage': 'Storage',
      'status.noNodes': 'No nodes',
      'status.noGuests': 'No guests',
      'status.noStorage': 'No storage',
      'status.resourcesUnavailable': 'Guest and storage inventory unavailable',
      'status.cpu': 'CPU',
      'status.memory': 'Memory',
      'status.disk': 'Disk',
      'status.uptime': 'Up {uptime}',
      'status.guestMeta': 'CPU {cpu} · memory {memory}',
      'status.days': 'd',
      'status.hours': 'h',
      'status.minutes': 'm',
      'status.online': 'online',
      'status.offline': 'offline',
      'status.running': 'running',
      'status.stopped': 'stopped',
      'status.paused': 'paused',
      'status.available': 'available',
      'status.unknown': 'unknown',
      'statusValue.online': 'online',
      'statusValue.offline': 'offline',
      'statusValue.running': 'running',
      'statusValue.stopped': 'stopped',
      'statusValue.paused': 'paused',
      'statusValue.available': 'available',
      'statusValue.unavailable': 'unavailable',
      'statusValue.unknown': 'unknown',

      'audit.severity.info': 'Info',
      'audit.severity.warn': 'Warning',
      'audit.severity.critical': 'Critical',
      'audit.connection.saved': 'Saved the PVE connection ({host}, admin {user}).',
      'audit.connection.removed': 'Removed the PVE connection ({host}).',
      'audit.request.created': 'Request {requestId}: VM(s) {vmids}, {level}, {minutes} min. {reason}',
      'audit.request.approved': 'Approved request {requestId} for VM(s) {vmids} ({level}).',
      'audit.request.denied': 'Denied request {requestId} for VM(s) {vmids}.',
      'audit.request.expired': 'Request {requestId} for VM(s) {vmids} expired.',
      'audit.request.cancelled': 'Request {requestId} for VM(s) {vmids} was cancelled.',
      'audit.request.failed': 'Request {requestId} was approved but temporary-user creation failed: {error}',
      'audit.grant.created': 'Grant {grantId}: VM(s) {vmids} at {level} until {expires}; temporary user {userId}.',
      'audit.grant.failed': 'Grant {grantId} failed: {error}',
      'audit.grant.revoking': 'Revoking grant {grantId} for VM(s) {vmids} ({reason}).',
      'audit.grant.revoked': 'Revoked grant {grantId} for VM(s) {vmids} ({reason}).',
      'audit.grant.expired': 'Grant {grantId} for VM(s) {vmids} expired.',
      'audit.grant.revoke-failed': 'Could not finish revoking grant {grantId}: {error}',
      'audit.grant.cleanup-failed': 'SECURITY: cleanup after failed grant {grantId} failed: {error}',
      'audit.grant.violation': 'SECURITY: grant {grantId} failed verification ({violations}). Its temporary user was revoked.',
      'audit.grant.env': 'Handed the temporary user credentials of grant {grantId} (VM(s) {vmids}) to the conversation.',
      'audit.account.created': 'Created the PVE service account {tokenUser}.',
      'audit.account.role-created': 'Created PVE role {roleid} with [{privileges}].',
      'audit.account.violation': 'SECURITY: service account {tokenUser} failed verification ({violations}). All its grants were revoked.',
      'audit.account.neutralized': 'Neutralised service account {tokenUser}: removed its direct ACLs and group memberships.',
      'audit.access.cross-session': 'SECURITY: conversation {sessionId} tried to use a grant from another conversation.',
      'audit.grants.revoked-all': 'Revoked all grants: {count}, pending cleanup: {pending}.',
      'audit.policy.updated': 'Grant policy updated.',
      'audit.state.recovered': 'The grant state file was corrupt and has been backed up.',
      'audit.state.grants-dropped': 'Dropped {count} invalid grant record(s).',
      'audit.state.migrated': 'Migrated legacy token grants to pending cleanup ({legacyGrants} record(s), {legacyAccounts} old service account(s)).',
      'audit.legacy.cleaned': 'Cleaned up legacy API token grants (account(s): {accounts}, grant records: {grantRecords}).',
      'audit.grant.orphan-removed': 'Removed orphaned temporary PVE user {userId}.',
      'audit.grant.orphan-cleanup-failed': 'SECURITY: failed to clean up orphaned temporary PVE user {userId}: {message}',
      'audit.security.verified': 'Ran a security check on {checked} grant(s); {failed} failed.',
    }

    const CSS = `
.dsh-pve-access { color: var(--dsw-alias-label-primary); font-size: 12px; line-height: 1.5; text-align: left; }
.dsh-pve-access * { box-sizing: border-box; }
.dsh-pve-access .pve-dock { border: 1px solid var(--dsw-alias-border-l1); background: var(--dsw-alias-bg-layer-1); border-radius: 10px; padding: 6px 10px; margin-top: 4px; }
.dsh-pve-access .pve-card { border: 1px solid var(--dsw-alias-border-l1); background: var(--dsw-alias-bg-layer-1); border-radius: 10px; padding: 10px 12px; }
.dsh-pve-access .pve-dock .pve-card { border: 0; padding: 0; background: transparent; border-radius: 0; }
.dsh-pve-access .pve-settings { display: flex; flex-direction: column; gap: 12px; padding: 4px 0 28px; max-width: 940px; }
.dsh-pve-access h2 { font-size: 17px; font-weight: 600; margin: 0 0 4px; }
.dsh-pve-access h3 { font-size: 13px; font-weight: 600; margin: 0 0 6px; }
.dsh-pve-access p { margin: 0 0 6px; }
.dsh-pve-access .pve-row { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; min-width: 0; }
.dsh-pve-access .pve-between { justify-content: space-between; }
.dsh-pve-access .pve-grow { flex: 1 1 auto; min-width: 0; }
.dsh-pve-access .pve-title { font-weight: 600; }
.dsh-pve-access .pve-muted { color: var(--dsw-alias-label-secondary); }
.dsh-pve-access .pve-small { font-size: 11px; }
.dsh-pve-access .pve-note { color: var(--dsw-alias-label-secondary); font-size: 11px; }
.dsh-pve-access .pve-mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11px; word-break: break-all; }
.dsh-pve-access .pve-badge { border: 1px solid var(--dsw-alias-border-l1); border-radius: 999px; padding: 0 6px; font-size: 11px; color: var(--dsw-alias-label-secondary); white-space: nowrap; }
.dsh-pve-access .pve-badge-warn { color: var(--dsw-alias-state-warn-primary); border-color: currentColor; }
.dsh-pve-access .pve-badge-ok { color: var(--dsw-alias-state-success-primary); border-color: currentColor; }
.dsh-pve-access .pve-badge-error { color: var(--dsw-alias-state-error-primary); border-color: currentColor; }
.dsh-pve-access .pve-dot { width: 8px; height: 8px; border-radius: 50%; background: var(--dsw-alias-state-idle-primary); flex: none; }
.dsh-pve-access .pve-dot.ok { background: var(--dsw-alias-state-success-primary); }
.dsh-pve-access .pve-dot.warn { background: var(--dsw-alias-state-warn-primary); }
.dsh-pve-access .pve-dot.error { background: var(--dsw-alias-state-error-primary); }
.dsh-pve-access button { font: inherit; color: var(--dsw-alias-label-primary); background: var(--dsw-alias-bg-layer-2); border: 1px solid var(--dsw-alias-border-l2); border-radius: 6px; padding: 2px 8px; cursor: pointer; }
.dsh-pve-access button:hover:not(:disabled) { border-color: var(--dsw-alias-brand-primary); }
.dsh-pve-access button:disabled { opacity: 0.55; cursor: default; }
.dsh-pve-access button:focus-visible { outline: 2px solid var(--dsw-alias-brand-primary); outline-offset: 1px; }
.dsh-pve-access button.pve-primary { background: var(--dsw-alias-brand-primary); color: var(--dsw-alias-bg-base); border-color: var(--dsw-alias-brand-primary); }
.dsh-pve-access .pve-section { margin-top: 8px; }
.dsh-pve-access .pve-section + .pve-section { border-top: 1px solid var(--dsw-alias-border-l1); padding-top: 8px; }
.dsh-pve-access .pve-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 8px; }
.dsh-pve-access .pve-field { display: flex; flex-direction: column; gap: 3px; min-width: 0; }
.dsh-pve-access .pve-field > span { font-size: 11px; color: var(--dsw-alias-label-secondary); }
.dsh-pve-access input[type="text"], .dsh-pve-access input[type="password"], .dsh-pve-access input[type="number"], .dsh-pve-access select {
  background: var(--dsw-alias-bg-base); color: var(--dsw-alias-label-primary);
  border: 1px solid var(--dsw-alias-border-l2); border-radius: 6px; padding: 3px 6px; font: inherit; min-width: 0; width: 100%;
}
.dsh-pve-access input::placeholder { color: var(--dsw-alias-label-secondary); }
.dsh-pve-access input[type="checkbox"] { accent-color: var(--dsw-alias-brand-primary); }
.dsh-pve-access .pve-check { display: inline-flex; align-items: center; gap: 6px; cursor: pointer; }
.dsh-pve-access .pve-error { color: var(--dsw-alias-state-error-primary); }
.dsh-pve-access .pve-ok { color: var(--dsw-alias-state-success-primary); }
.dsh-pve-access .pve-warn { color: var(--dsw-alias-state-warn-primary); }
.dsh-pve-access .pve-list { display: flex; flex-direction: column; gap: 6px; }
.dsh-pve-access .pve-pending { border: 1px solid var(--dsw-alias-state-warn-primary); border-radius: 8px; padding: 6px 8px; background: var(--dsw-alias-bg-layer-2); display: flex; flex-direction: column; gap: 4px; }
.dsh-pve-access .pve-grant { border: 1px solid var(--dsw-alias-border-l1); border-radius: 8px; padding: 6px 8px; background: var(--dsw-alias-bg-layer-2); display: flex; flex-direction: column; gap: 2px; }
.dsh-pve-access .pve-scrollbox { max-height: 220px; overflow: auto; border: 1px solid var(--dsw-alias-border-l1); border-radius: 8px; padding: 6px; }
.dsh-pve-access .pve-audit { display: flex; flex-direction: column; }
.dsh-pve-access .pve-audit-entry { display: flex; gap: 8px; align-items: flex-start; padding: 5px 0; border-bottom: 1px solid var(--dsw-alias-border-l1); }
.dsh-pve-access .pve-audit-entry:last-child { border-bottom: 0; }
.dsh-pve-access .pve-audit-time { color: var(--dsw-alias-label-secondary); font-size: 11px; white-space: nowrap; }
.dsh-pve-access .pve-audit-body { flex: 1; min-width: 0; }
.dsh-pve-access .pve-audit-message { word-break: break-word; }
.dsh-pve-access .pve-actions { display: flex; gap: 6px; flex-wrap: wrap; align-items: center; }
.dsh-pve-access .pve-full { width: 100%; }
.dsh-pve-access.pve-trigger-wrap { display: inline-flex; align-items: center; }
.dsh-pve-access .pve-trigger { height: 28px; padding: 0 8px; border: 1px solid transparent; border-radius: 8px; background: transparent; color: var(--dsw-alias-label-secondary); display: inline-flex; align-items: center; gap: 6px; font: inherit; font-weight: 500; line-height: 1; cursor: pointer; }
.dsh-pve-access .pve-trigger:hover:not(:disabled), .dsh-pve-access .pve-trigger.is-open { background: var(--dsw-alias-interactive-bg-hover, var(--dsw-alias-bg-layer-2)); color: var(--dsw-alias-label-primary); border-color: transparent; }
.dsh-pve-access .pve-trigger .pve-dot { width: 7px; height: 7px; }
.dsh-pve-access .pve-trigger-count { min-width: 16px; height: 16px; padding: 0 4px; border-radius: 999px; background: var(--dsw-alias-brand-primary); color: var(--dsw-alias-bg-base); font-size: 10px; line-height: 16px; display: inline-flex; align-items: center; justify-content: center; }
.dsh-pve-access.pve-popover { position: fixed; z-index: 1050; display: flex; flex-direction: column; overflow: hidden; border: 1px solid var(--dsw-alias-border-l1); border-radius: var(--dsw-radius-xl, 14px); background: var(--dsw-alias-bg-overlay); box-shadow: var(--dsw-shadow-lv2, 0 12px 32px color-mix(in srgb, var(--dsw-alias-label-primary) 16%, transparent)); }
.dsh-pve-access .pve-popover-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 10px 12px 8px; border-bottom: 1px solid var(--dsw-alias-border-l1); }
.dsh-pve-access .pve-popover-title { font-size: 13px; font-weight: 600; }
.dsh-pve-access .pve-icon-button { width: 24px; height: 24px; padding: 0; border: 0; border-radius: 6px; background: transparent; color: var(--dsw-alias-label-secondary); display: inline-flex; align-items: center; justify-content: center; font-size: 17px; line-height: 1; }
.dsh-pve-access .pve-icon-button:hover:not(:disabled) { background: var(--dsw-alias-interactive-bg-hover, var(--dsw-alias-bg-layer-2)); border-color: transparent; color: var(--dsw-alias-label-primary); }
.dsh-pve-access .pve-tabs { display: flex; gap: 4px; padding: 6px 10px; border-bottom: 1px solid var(--dsw-alias-border-l1); }
.dsh-pve-access .pve-tab { flex: 1 1 0; min-width: 0; padding: 4px 8px; border: 1px solid transparent; border-radius: 8px; background: transparent; color: var(--dsw-alias-label-secondary); font: inherit; cursor: pointer; white-space: nowrap; }
.dsh-pve-access .pve-tab:hover { background: var(--dsw-alias-interactive-bg-hover, var(--dsw-alias-bg-layer-2)); color: var(--dsw-alias-label-primary); border-color: transparent; }
.dsh-pve-access .pve-tab.is-active { background: var(--dsw-alias-bg-base); border-color: var(--dsw-alias-border-l1); color: var(--dsw-alias-label-primary); font-weight: 500; }
.dsh-pve-access .pve-tabs .pve-tab:hover { border-color: transparent; }
.dsh-pve-access .pve-tabs .pve-tab.is-active:hover { border-color: var(--dsw-alias-border-l1); }
.dsh-pve-access .pve-tabs-single .pve-tab { flex: 0 0 auto; }
.dsh-pve-access .pve-popover-body { flex: 1 1 auto; min-height: 0; padding: 10px 12px 12px; overflow-y: auto; overscroll-behavior: contain; }
.dsh-pve-access .pve-tab-content { display: flex; flex-direction: column; gap: 2px; }
.dsh-pve-access.pve-popover .pve-card { border: 0; padding: 0; background: transparent; border-radius: 0; }
.dsh-pve-access .pve-status { display: flex; flex-direction: column; gap: 2px; }
.dsh-pve-access .pve-status-summary { display: flex; flex-wrap: wrap; gap: 4px 10px; margin: 8px 0 2px; }
.dsh-pve-access .pve-status-section { margin-top: 8px; }
.dsh-pve-access .pve-status-section h4 { font-size: 11px; font-weight: 600; color: var(--dsw-alias-label-secondary); margin: 0 0 6px; }
.dsh-pve-access .pve-node-card { border: 1px solid var(--dsw-alias-border-l1); border-radius: 10px; padding: 8px 10px; background: var(--dsw-alias-bg-layer-1); display: flex; flex-direction: column; gap: 8px; }
.dsh-pve-access .pve-meters { display: grid; grid-template-columns: repeat(auto-fit, minmax(110px, 1fr)); gap: 8px 12px; }
.dsh-pve-access .pve-meter { display: flex; flex-direction: column; gap: 4px; min-width: 0; }
.dsh-pve-access .pve-meter-head { display: flex; align-items: baseline; justify-content: space-between; gap: 6px; font-size: 11px; line-height: 1.3; }
.dsh-pve-access .pve-meter-value { color: var(--dsw-alias-label-primary); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.dsh-pve-access .pve-bar { height: 5px; border-radius: 999px; background: var(--dsw-alias-bg-layer-2); overflow: hidden; }
.dsh-pve-access .pve-bar-fill { height: 100%; border-radius: inherit; background: var(--dsw-alias-brand-primary); }
.dsh-pve-access .pve-bar-fill.is-warn { background: var(--dsw-alias-state-warn-primary); }
.dsh-pve-access .pve-bar-fill.is-error { background: var(--dsw-alias-state-error-primary); }
.dsh-pve-access .pve-guest-list { max-height: 240px; }
.dsh-pve-access .pve-guest-row { padding: 5px 0; border-bottom: 1px solid var(--dsw-alias-border-l1); display: flex; flex-direction: column; gap: 2px; }
.dsh-pve-access .pve-guest-row:last-child { border-bottom: 0; }
.dsh-pve-access .pve-storage-row { border: 1px solid var(--dsw-alias-border-l1); border-radius: 8px; padding: 6px 8px; background: var(--dsw-alias-bg-layer-1); display: flex; flex-direction: column; gap: 2px; }
`

    function messageOf(error) {
      return String(error?.message ?? error)
    }

    async function requestJson(url, options) {
      const response = await fetch(url, {
        cache: 'no-store',
        credentials: 'same-origin',
        ...options,
        headers: {
          accept: 'application/json',
          ...(options?.headers ?? {}),
        },
      })
      let data
      try {
        data = await response.json()
      } catch {
        throw new Error(`HTTP ${response.status}`)
      }
      if (!response.ok || data === null || typeof data !== 'object' || data.ok === false) {
        const error = new Error(
          typeof data?.error === 'string' && data.error !== '' ? data.error : `HTTP ${response.status}`,
        )
        if (typeof data?.code === 'string') error.code = data.code
        throw error
      }
      return data
    }

    function getState(sessionId, all) {
      const params = new URLSearchParams()
      if (typeof sessionId === 'string' && sessionId !== '') params.set('sessionId', sessionId)
      if (all) params.set('all', '1')
      const query = params.toString()
      return requestJson(`/api/pve-access/state${query === '' ? '' : `?${query}`}`)
    }

    function getInventory() {
      return requestJson('/api/pve-access/inventory')
    }

    function getAudit(limit) {
      const params = new URLSearchParams()
      if (Number.isFinite(limit)) params.set('limit', String(limit))
      const query = params.toString()
      return requestJson(`/api/pve-access/audit${query === '' ? '' : `?${query}`}`)
    }

    function postAction(action, payload) {
      return requestJson('/api/pve-access/action', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ action, ...(payload ?? {}) }),
      })
    }

    function activeLocale(ctx) {
      try {
        return ctx?.locale?.getSnapshot?.()?.active ?? 'en'
      } catch {
        return 'en'
      }
    }

    function localeTag(ctx) {
      const id = activeLocale(ctx)
      if (id === 'zh' || String(id).startsWith('zh-')) return 'zh-CN'
      if (id === 'en' || String(id).startsWith('en-')) return 'en-US'
      return id
    }

    function formatTime(ms, ctx) {
      const value = Number(ms)
      if (!Number.isFinite(value)) return '?'
      try {
        return new Date(value).toLocaleString(localeTag(ctx), {
          month: '2-digit',
          day: '2-digit',
          hour: '2-digit',
          minute: '2-digit',
          second: '2-digit',
        })
      } catch {
        return new Date(value).toISOString()
      }
    }

    function shortId(id) {
      const text = String(id ?? '')
      if (text.length <= 10) return text
      return `${text.slice(0, 8)}…`
    }

    function formatBytes(input) {
      if (input === null || input === undefined) return '—'
      const bytes = Number(input)
      if (!Number.isFinite(bytes) || bytes < 0) return '—'
      if (bytes === 0) return '0 B'
      const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB']
      let value = bytes
      let index = 0
      while (value >= 1024 && index < units.length - 1) {
        value /= 1024
        index += 1
      }
      return `${value >= 100 ? value.toFixed(0) : value.toFixed(1)} ${units[index]}`
    }

    function formatPercent(ratio) {
      if (ratio === null || ratio === undefined) return '—'
      const value = Number(ratio)
      if (!Number.isFinite(value)) return '—'
      return `${Math.round(Math.max(0, Math.min(1, value)) * 100)}%`
    }

    function ratioOf(used, total) {
      if (used === null || used === undefined || total === null || total === undefined) return undefined
      const numerator = Number(used)
      const denominator = Number(total)
      if (!Number.isFinite(numerator) || !Number.isFinite(denominator) || denominator <= 0) return undefined
      return Math.max(0, Math.min(1, numerator / denominator))
    }

    function formatUptime(t, seconds) {
      const total = Number(seconds)
      if (!Number.isFinite(total) || total <= 0) return '—'
      const days = Math.floor(total / 86400)
      const hours = Math.floor((total % 86400) / 3600)
      const minutes = Math.floor((total % 3600) / 60)
      const parts = []
      if (days > 0) parts.push(`${days}${t('status.days')}`)
      if (hours > 0) parts.push(`${hours}${t('status.hours')}`)
      if (parts.length === 0) parts.push(`${minutes}${t('status.minutes')}`)
      return parts.join(' ')
    }

    function statusLabel(t, status) {
      const text = String(status ?? '')
      if (text === '') return '—'
      const key = `statusValue.${text}`
      const translated = t(key)
      return translated === key ? text : translated
    }

    function levelLabel(t, level) {
      const key = `level.${level}`
      const text = t(key)
      return text === key ? String(level) : text
    }

    function useLocaleSubscription(ctx) {
      const [, setRevision] = useState(0)
      useEffect(() => {
        if (typeof ctx?.locale?.subscribe !== 'function') return undefined
        return ctx.locale.subscribe(() => setRevision((value) => value + 1))
      }, [ctx])
    }

    function usePveState(sessionId, all, pollMs = 5000) {
      const [state, setState] = useState(null)
      const [error, setError] = useState('')
      const [loading, setLoading] = useState(true)
      const generation = useRef(0)
      const requestSequence = useRef(0)
      const currentSession = useRef(sessionId)
      currentSession.current = sessionId
      const load = useCallback(async (soft) => {
        const current = generation.current
        const request = ++requestSequence.current
        const requestedSession = sessionId
        try {
          const data = await getState(sessionId, all)
          if (current !== generation.current || request !== requestSequence.current || currentSession.current !== requestedSession) return
          setState(data)
          setError('')
        } catch (failure) {
          if (current !== generation.current || request !== requestSequence.current || currentSession.current !== requestedSession) return
          setError(messageOf(failure))
        } finally {
          if (!soft && current === generation.current && request === requestSequence.current && currentSession.current === requestedSession) {
            setLoading(false)
          }
        }
      }, [sessionId, all])
      useEffect(() => {
        generation.current += 1
        let stopped = false
        setLoading(true)
        setState(null)
        setError('')
        let timer = null
        const run = async (soft) => {
          await load(soft)
          if (stopped) return
          timer = setTimeout(() => { void run(true) }, pollMs)
        }
        void run(false)
        return () => {
          stopped = true
          if (timer !== null) clearTimeout(timer)
        }
      }, [load])
      const reload = useCallback(() => load(false), [load])
      return { state, error, loading, reload }
    }

    function useSettingsData() {
      const [data, setData] = useState({ state: null, inventory: null, audit: null })
      const [errors, setErrors] = useState({ state: '', inventory: '', audit: '' })
      const [loading, setLoading] = useState(true)
      const refresh = useCallback(async () => {
        setLoading(true)
        const results = await Promise.allSettled([
          getState(undefined, true),
          getInventory(),
          getAudit(200),
        ])
        const nextErrors = { state: '', inventory: '', audit: '' }
        const keys = ['state', 'inventory', 'audit']
        results.forEach((result, index) => {
          if (result.status !== 'fulfilled') nextErrors[keys[index]] = messageOf(result.reason)
        })
        setData((previous) => ({
          state: results[0].status === 'fulfilled' ? results[0].value : previous.state,
          inventory: results[1].status === 'fulfilled' ? results[1].value : previous.inventory,
          audit: results[2].status === 'fulfilled' ? results[2].value : previous.audit,
        }))
        setErrors(nextErrors)
        setLoading(false)
      }, [])
      useEffect(() => {
        void refresh()
      }, [refresh])
      return { ...data, errors, loading, refresh }
    }

    function useInventory(active) {
      const [inventory, setInventory] = useState(null)
      const [error, setError] = useState('')
      const [loading, setLoading] = useState(false)
      const generation = useRef(0)
      const refresh = useCallback(async () => {
        const current = ++generation.current
        setLoading(true)
        try {
          const data = await getInventory()
          if (current !== generation.current) return
          setInventory(data)
          setError('')
        } catch (failure) {
          if (current !== generation.current) return
          setError(messageOf(failure))
        } finally {
          if (current === generation.current) setLoading(false)
        }
      }, [])
      useEffect(() => {
        if (active) void refresh()
      }, [active, refresh])
      return { inventory, error, loading, refresh }
    }

    function ConnectionForm({ ctx, t, connection, onChanged }) {
      const configured = connection?.configured === true
      const [host, setHost] = useState(configured ? connection.host : '')
      const [port, setPort] = useState(configured ? String(connection.port ?? 8006) : '8006')
      const [user, setUser] = useState(configured ? connection.user : 'root@pam')
      const [password, setPassword] = useState('')
      const [verifyTls, setVerifyTls] = useState(configured ? connection.verifyTls !== false : true)
      const [busy, setBusy] = useState('')
      const [error, setError] = useState('')
      const [message, setMessage] = useState('')

      useEffect(() => {
        if (connection?.configured === true) {
          setHost(connection.host ?? '')
          setPort(String(connection.port ?? 8006))
          setUser(connection.user ?? '')
          setVerifyTls(connection.verifyTls !== false)
          setPassword('')
        } else if (connection?.configured === false) {
          setHost('')
          setPort('8006')
          setUser('root@pam')
          setVerifyTls(true)
          setPassword('')
        }
      }, [connection?.configured, connection?.host, connection?.port, connection?.user, connection?.verifyTls])

      const payload = () => ({
        host,
        port: String(port).trim() === '' ? undefined : Number(port),
        user,
        password,
        verifyTls,
      })

      const run = async (kind) => {
        if (busy !== '') return
        setError('')
        setMessage('')
        setBusy(kind)
        try {
          const result = await postAction(kind === 'test' ? 'test-connection' : 'save-connection', payload())
          if (kind === 'test') {
            setMessage(t('connection.testOk', { version: result.version ?? '?' }))
          } else {
            setMessage(t('connection.saved'))
            setPassword('')
            onChanged?.('saved')
          }
        } catch (failure) {
          if (failure?.code === 'active-grants') setError(t('connection.activeGrantsError'))
          else if (failure?.code === 'pending-requests') setError(t('connection.pendingRequestsError'))
          else if (failure?.code === 'target-requests') setError(t('connection.targetRequestsError'))
          else setError(t('connection.actionFailed', { error: messageOf(failure) }))
        } finally {
          setBusy('')
        }
      }

      const disconnect = async () => {
        if (busy !== '') return
        if (!window.confirm(t('connection.removeConfirm'))) return
        setError('')
        setMessage('')
        setBusy('remove')
        try {
          await postAction('remove-connection')
          setMessage(t('connection.removed'))
          setPassword('')
          onChanged?.('removed')
        } catch (failure) {
          setError(t('connection.actionFailed', { error: messageOf(failure) }))
        } finally {
          setBusy('')
        }
      }

      return h('div', { className: 'pve-card' },
        h('h3', null, t('connection.title')),
        h('p', { className: 'pve-note' }, t('connection.intro')),
        configured ? null : h('p', { className: 'pve-warn pve-small' }, t('connection.notConfigured')),
        connection?.error ? h('p', { className: 'pve-warn pve-small' }, t('connection.storedError', { error: connection.error })) : null,
        h('form', {
          onSubmit: (event) => {
            event.preventDefault()
            void run('save')
          },
        },
        h('div', { className: 'pve-grid' },
          h('label', { className: 'pve-field' },
            h('span', null, t('connection.host')),
            h('input', {
              type: 'text',
              value: host,
              required: true,
              placeholder: t('connection.hostPlaceholder'),
              autoComplete: 'off',
              onChange: (event) => setHost(event.target.value),
            }),
          ),
          h('label', { className: 'pve-field' },
            h('span', null, t('connection.port')),
            h('input', {
              type: 'number',
              min: 1,
              max: 65535,
              required: true,
              value: port,
              onChange: (event) => setPort(event.target.value),
            }),
          ),
          h('label', { className: 'pve-field' },
            h('span', null, t('connection.user')),
            h('input', {
              type: 'text',
              value: user,
              required: true,
              placeholder: t('connection.userHint'),
              autoComplete: 'off',
              onChange: (event) => setUser(event.target.value),
            }),
          ),
          h('label', { className: 'pve-field' },
            h('span', null, t('connection.password')),
            h('input', {
              type: 'password',
              value: password,
              required: !configured,
              placeholder: configured ? t('connection.passwordKeep') : t('connection.passwordPlaceholder'),
              autoComplete: 'new-password',
              onChange: (event) => setPassword(event.target.value),
            }),
          ),
        ),
        h('div', { className: 'pve-row', style: { marginTop: '8px' } },
          h('label', { className: 'pve-check pve-small' },
            h('input', {
              type: 'checkbox',
              checked: verifyTls,
              onChange: (event) => setVerifyTls(event.target.checked),
            }),
            h('span', null, t('connection.verifyTls')),
          ),
        ),
        h('p', { className: 'pve-note' }, t('connection.verifyTlsHint')),
        h('p', { className: 'pve-note' }, t('connection.adminHint')),
        h('p', { className: 'pve-note' }, t('connection.tfaHint')),
        error ? h('p', { className: 'pve-error', role: 'alert' }, error) : null,
        message ? h('p', { className: 'pve-ok', role: 'status', 'aria-live': 'polite' }, message) : null,
        h('div', { className: 'pve-actions' },
          h('button', {
            type: 'button',
            disabled: busy !== '',
            onClick: () => { void run('test') },
          }, busy === 'test' ? t('connection.testing') : t('connection.test')),
          h('button', {
            type: 'submit',
            className: 'pve-primary',
            disabled: busy !== '',
          }, busy === 'save' ? t('connection.saving') : t('connection.save')),
          configured ? h('button', {
            type: 'button',
            disabled: busy !== '',
            onClick: () => { void disconnect() },
          }, busy === 'remove' ? t('connection.removing') : t('connection.remove')) : null,
        ),
        ),
      )
    }

    function parseManualIds(text) {
      const ids = []
      for (const part of String(text ?? '').split(/[,\s]+/)) {
        if (part === '') continue
        const value = Number(part)
        if (!Number.isInteger(value) || value < 1 || value > 999_999_999) return undefined
        if (!ids.includes(value)) ids.push(value)
      }
      return ids
    }

    function GrantForm({ t, sessionId, settings, onChanged }) {
      const [inventory, setInventory] = useState(null)
      const [inventoryError, setInventoryError] = useState('')
      const [inventoryLoading, setInventoryLoading] = useState(true)
      const [selected, setSelected] = useState([])
      const [manual, setManual] = useState('')
      const [level, setLevel] = useState('read')
      const [minutes, setMinutes] = useState(String(Math.min(30, settings?.maxGrantMinutes ?? 30)))
      const [reason, setReason] = useState(t('grant.reasonDefault'))
      const [busy, setBusy] = useState(false)
      const [error, setError] = useState('')
      const [message, setMessage] = useState('')
      const mounted = useRef(true)

      useEffect(() => {
        mounted.current = true
        return () => { mounted.current = false }
      }, [])

      const loadInventory = useCallback(async () => {
        setInventoryLoading(true)
        setInventoryError('')
        try {
          const data = await getInventory()
          if (mounted.current) setInventory(data)
        } catch (failure) {
          if (mounted.current) setInventoryError(messageOf(failure))
        } finally {
          if (mounted.current) setInventoryLoading(false)
        }
      }, [])

      useEffect(() => {
        void loadInventory()
      }, [loadInventory])

      const maxMinutes = settings?.maxGrantMinutes ?? 120
      const guests = useMemo(() => {
        const list = Array.isArray(inventory?.guests) ? [...inventory.guests] : []
        return list.sort((left, right) => left.vmid - right.vmid)
      }, [inventory])
      const inventoryWarnings = Array.isArray(inventory?.errors)
        ? inventory.errors.map((item) => `${item.endpoint}: ${item.message}`)
        : []
      const inventoryProblem = inventoryError !== ''
        ? inventoryError
        : inventoryWarnings.length > 0
          ? inventoryWarnings.join('; ')
          : ''

      const toggle = (vmid) => {
        setSelected((current) => current.includes(vmid)
          ? current.filter((value) => value !== vmid)
          : [...current, vmid])
      }

      const submit = async (event) => {
        event.preventDefault()
        if (busy) return
        setError('')
        setMessage('')
        const manualIds = parseManualIds(manual)
        if (manualIds === undefined) {
          setError(t('grant.invalidVmids'))
          return
        }
        const vmids = Array.from(new Set([...selected, ...manualIds])).sort((left, right) => left - right)
        if (vmids.length === 0) {
          setError(t('grant.needVmids'))
          return
        }
        const minutesValue = Number(minutes)
        if (!Number.isInteger(minutesValue) || minutesValue < 1 || minutesValue > maxMinutes) {
          setError(t('grant.invalidMinutes', { max: String(maxMinutes) }))
          return
        }
        const reasonText = String(reason ?? '').trim() || t('grant.reasonDefault')
        setBusy(true)
        try {
          await postAction('grant', {
            sessionId,
            vmids,
            level,
            minutes: minutesValue,
            reason: reasonText,
          })
          setMessage(t('grant.success', { vmids: vmids.join(', ') }))
          setSelected([])
          setManual('')
          setReason(t('grant.reasonDefault'))
          onChanged?.()
        } catch (failure) {
          setError(t('grant.actionFailed', { error: messageOf(failure) }))
        } finally {
          setBusy(false)
        }
      }

      return h('form', {
        className: 'pve-card',
        onSubmit: (event) => { void submit(event) },
      },
      h('h3', null, t('grant.title')),
      h('p', { className: 'pve-note' }, t('grant.intro')),
      h('div', { className: 'pve-field' },
        h('div', { className: 'pve-row pve-between' },
          h('span', null, t('grant.vmids')),
          h('button', {
            type: 'button',
            disabled: inventoryLoading,
            onClick: () => { void loadInventory() },
          }, t('settings.refresh')),
        ),
        inventoryLoading
          ? h('div', { className: 'pve-muted pve-small' }, t('grant.inventoryLoading'))
          : guests.length > 0
            ? h('div', { className: 'pve-scrollbox' }, guests.map((guest) => h('label', { key: guest.vmid, className: 'pve-check' },
              h('input', {
                type: 'checkbox',
                checked: selected.includes(guest.vmid),
                onChange: () => toggle(guest.vmid),
              }),
              h('span', null, `#${guest.vmid} ${guest.name || t('grant.unnamed')}`),
              h('span', { className: 'pve-muted pve-small' },
                `${t('grant.guestMeta', { type: guest.type, status: guest.status })}${guest.node ? ` · ${guest.node}` : ''}`),
            )))
            : h('div', { className: 'pve-muted pve-small' }, inventoryProblem !== ''
              ? t('grant.inventoryFailed', { error: inventoryProblem })
              : t('grant.inventoryEmpty')),
        guests.length > 0 && inventoryProblem !== ''
          ? h('div', { className: 'pve-warn pve-small' }, t('grant.inventoryFailed', { error: inventoryProblem }))
          : null,
      ),
      h('div', { className: 'pve-grid', style: { marginTop: '8px' } },
        h('label', { className: 'pve-field' },
          h('span', null, t('grant.manualVmids')),
          h('input', {
            type: 'text',
            value: manual,
            placeholder: t('grant.manualVmidsPlaceholder'),
            onChange: (event) => setManual(event.target.value),
          }),
        ),
        h('label', { className: 'pve-field' },
          h('span', null, t('grant.level')),
          h('select', { value: level, onChange: (event) => setLevel(event.target.value) },
            LEVELS.map((value) => h('option', { key: value, value }, levelLabel(t, value))),
          ),
        ),
        h('label', { className: 'pve-field' },
          h('span', null, t('grant.minutes')),
          h('input', {
            type: 'number',
            min: 1,
            max: maxMinutes,
            required: true,
            value: minutes,
            onChange: (event) => setMinutes(event.target.value),
          }),
        ),
        h('label', { className: 'pve-field' },
          h('span', null, t('grant.reason')),
          h('input', {
            type: 'text',
            value: reason,
            onChange: (event) => setReason(event.target.value),
          }),
        ),
      ),
      h('p', { className: 'pve-note' }, t(`grant.level.${level}Hint`)),
      error ? h('p', { className: 'pve-error', role: 'alert' }, error) : null,
      message ? h('p', { className: 'pve-ok', role: 'status', 'aria-live': 'polite' }, message) : null,
      h('div', { className: 'pve-actions' },
        h('button', { type: 'submit', className: 'pve-primary', disabled: busy },
          busy ? t('grant.submitting') : t('grant.submit')),
      ),
      )
    }

    function GrantRow({ ctx, t, grant, showSession, busy, onRevoke }) {
      const active = grant.status === 'active'
      const statusKey = grant.status === 'active'
        ? 'dock.statusActive'
        : grant.status === 'revoking'
          ? 'dock.statusRevoking'
          : grant.status === 'revoked'
            ? 'dock.statusRevoked'
            : 'dock.statusExpired'
      return h('div', { className: 'pve-grant' },
        h('div', { className: 'pve-row' },
          h('span', { className: 'pve-title' }, `VM ${grant.vmids.join(', ')}`),
          h('span', { className: 'pve-badge' }, levelLabel(t, grant.level)),
          h('span', { className: active ? 'pve-badge pve-badge-ok' : 'pve-badge pve-badge-warn' }, t(statusKey)),
          showSession && grant.sessionId ? h('span', { className: 'pve-badge pve-mono' }, t('dock.session', { id: shortId(grant.sessionId) })) : null,
          h('span', { className: 'pve-grow' }),
          active && typeof onRevoke === 'function'
            ? h('button', {
              type: 'button',
              disabled: busy !== '',
              onClick: () => onRevoke(grant),
            }, busy === `revoke:${grant.id}` ? t('dock.revoking') : t('dock.revoke'))
            : null,
        ),
        h('div', { className: 'pve-muted pve-small' },
          `${t('dock.expires', { time: formatTime(grant.expiresAt, ctx) })} · ${grant.userId ?? grant.id}`),
        active && grant.verifiedAt
          ? h('div', { className: 'pve-muted pve-small' }, t('dock.lastVerified', { time: formatTime(grant.verifiedAt, ctx) }))
          : null,
        grant.status === 'revoking'
          ? h('div', { className: 'pve-warn pve-small' }, t('dock.revokePending'))
          : null,
      )
    }

    function PveMeter({ t, label, value, ratio }) {
      const percent = ratio === undefined ? 0 : Math.round(Math.max(0, Math.min(1, ratio)) * 100)
      const tone = ratio !== undefined && ratio >= 0.9
        ? ' is-error'
        : ratio !== undefined && ratio >= 0.75
          ? ' is-warn'
          : ''
      return h('div', { className: 'pve-meter' },
        h('div', { className: 'pve-meter-head' },
          h('span', { className: 'pve-muted' }, label),
          h('span', { className: 'pve-meter-value' }, value),
        ),
        h('div', { className: 'pve-bar' },
          h('div', { className: `pve-bar-fill${tone}`, style: { width: `${percent}%` } }),
        ),
      )
    }

    function PveStatusView({ ctx, t, inventory, error, loading, onRefresh }) {
      const nodes = Array.isArray(inventory?.nodes) ? inventory.nodes : []
      const guests = Array.isArray(inventory?.guests) ? inventory.guests : []
      const storage = Array.isArray(inventory?.storage) ? inventory.storage : []
      const serverErrors = Array.isArray(inventory?.errors) ? inventory.errors : []
      const cluster = inventory?.cluster
      const runningGuests = guests.filter((guest) => guest.status === 'running').length
      const warnings = serverErrors.map((item) => `${item.endpoint}: ${item.message}`)
      const failedEndpoints = new Set(serverErrors.map((item) => item.endpoint))
      const resourcesFailed = failedEndpoints.has('/cluster/resources')
      const nodesFailed = failedEndpoints.has('/nodes')
      const versionKnown = typeof inventory?.version === 'string' && inventory.version !== ''
      return h('div', { className: 'pve-status' },
        h('div', { className: 'pve-row pve-between' },
          h('div', { className: 'pve-row' },
            inventory !== null
              ? h('span', { className: `pve-badge ${versionKnown ? 'pve-badge-ok' : 'pve-badge-warn'}` },
                t('settings.version', { version: versionKnown ? inventory.version : '?' }))
              : null,
            cluster
              ? h('span', { className: cluster.quorate ? 'pve-badge pve-badge-ok' : 'pve-badge pve-badge-warn' },
                t('status.quorum', { state: cluster.quorate ? t('status.quorate') : t('status.notQuorate') }))
              : null,
            cluster?.name
              ? h('span', { className: 'pve-muted pve-small' }, t('status.clusterName', { name: cluster.name }))
              : null,
          ),
          onRefresh
            ? h('button', {
              type: 'button',
              disabled: loading,
              onClick: () => { void onRefresh() },
            }, loading ? t('status.refreshing') : t('status.refresh'))
            : null,
        ),
        error ? h('p', { className: 'pve-warn pve-small', role: 'alert' }, t('status.error', { error })) : null,
        warnings.length > 0
          ? h('p', { className: 'pve-warn pve-small' }, t('status.partial', { error: warnings.join('; ') }))
          : null,
        inventory === null && loading
          ? h('div', { className: 'pve-muted pve-small' }, t('status.loading'))
          : null,
        inventory === null && !loading && !error
          ? h('div', { className: 'pve-muted pve-small' }, t('status.empty'))
          : null,
        inventory
          ? h(React.Fragment, null,
            h('div', { className: 'pve-status-summary' },
              h('span', { className: 'pve-muted pve-small' },
                resourcesFailed
                  ? t('status.resourcesUnavailable')
                  : t('status.guestCount', { running: String(runningGuests), total: String(guests.length) })),
              inventory.fetchedAt
                ? h('span', { className: 'pve-muted pve-small' },
                  t('status.updated', { time: formatTime(inventory.fetchedAt, ctx) }))
                : null,
            ),
            nodes.length > 0 || !nodesFailed
              ? h('div', { className: 'pve-status-section' },
                h('h4', null, t('status.nodes')),
                nodes.length === 0
                  ? h('div', { className: 'pve-muted pve-small' }, t('status.noNodes'))
                  : h('div', { className: 'pve-list' }, nodes.map((node) => h('div', { key: node.node, className: 'pve-node-card' },
                  h('div', { className: 'pve-row pve-between' },
                    h('span', { className: 'pve-row' },
                      h('span', {
                        className: `pve-dot ${node.status === 'online' ? 'ok' : node.status ? 'error' : ''}`,
                        'aria-hidden': 'true',
                      }),
                      h('span', { className: 'pve-title' }, node.node),
                      h('span', { className: 'pve-muted pve-small' }, statusLabel(t, node.status)),
                    ),
                    h('span', { className: 'pve-muted pve-small' },
                      t('status.uptime', { uptime: formatUptime(t, node.uptime) })),
                  ),
                  h('div', { className: 'pve-meters' },
                    h(PveMeter, {
                      t,
                      label: t('status.cpu'),
                      value: formatPercent(node.cpu),
                      ratio: node.cpu === null || node.cpu === undefined ? undefined : Number(node.cpu),
                    }),
                    h(PveMeter, {
                      t,
                      label: t('status.memory'),
                      value: `${formatBytes(node.mem)} / ${formatBytes(node.maxmem)}`,
                      ratio: ratioOf(node.mem, node.maxmem),
                    }),
                    h(PveMeter, {
                      t,
                      label: t('status.disk'),
                      value: `${formatBytes(node.disk)} / ${formatBytes(node.maxdisk)}`,
                      ratio: ratioOf(node.disk, node.maxdisk),
                    }),
                  ),
                ))),
              )
              : null,
            guests.length > 0 || !resourcesFailed
              ? h('div', { className: 'pve-status-section' },
                h('h4', null, t('status.guests')),
                guests.length === 0
                  ? h('div', { className: 'pve-muted pve-small' }, t('status.noGuests'))
                  : h('div', { className: 'pve-scrollbox pve-guest-list' },
                    guests.map((guest) => h('div', { key: guest.vmid, className: 'pve-guest-row' },
                      h('div', { className: 'pve-row' },
                        h('span', { className: 'pve-title' }, `#${guest.vmid} ${guest.name || t('grant.unnamed')}`),
                        h('span', { className: 'pve-muted pve-small' }, guest.type),
                        h('span', { className: `pve-badge${guest.status === 'running' ? ' pve-badge-ok' : ''}` },
                          statusLabel(t, guest.status)),
                        guest.node ? h('span', { className: 'pve-muted pve-small' }, guest.node) : null,
                      ),
                      h('div', { className: 'pve-muted pve-small' },
                        t('status.guestMeta', {
                          cpu: formatPercent(guest.cpu),
                          memory: `${formatBytes(guest.mem)} / ${formatBytes(guest.maxmem)}`,
                        })),
                    )),
                  ),
              )
              : null,
            storage.length > 0 || !resourcesFailed
              ? h('div', { className: 'pve-status-section' },
                h('h4', null, t('status.storage')),
                storage.length === 0
                  ? h('div', { className: 'pve-muted pve-small' }, t('status.noStorage'))
                  : h('div', { className: 'pve-list' }, storage.map((item) => h('div', {
                    key: `${item.node}:${item.storage}`,
                    className: 'pve-storage-row',
                  },
                  h('div', { className: 'pve-row pve-between' },
                    h('span', { className: 'pve-row' },
                      h('span', { className: 'pve-title' }, item.storage),
                      h('span', { className: 'pve-muted pve-small' }, item.node),
                    ),
                    h('span', { className: `pve-badge${item.status === 'available' ? ' pve-badge-ok' : ' pve-badge-warn'}` },
                      statusLabel(t, item.status)),
                  ),
                  h('div', { className: 'pve-muted pve-small' },
                    `${formatBytes(item.disk)} / ${formatBytes(item.maxdisk)}`),
                  ))),
              )
              : null,
          )
          : null,
      )
    }

    function PendingItem({ t, ctx, item, busy, onApprove, onDeny }) {
      const deciding = item.state === 'deciding'
      const blocked = deciding || busy !== ''
      return h('div', { className: 'pve-pending' },
        h('div', { className: 'pve-row' },
          h('span', { className: 'pve-title' }, t('dock.requestFor', { vmids: item.vmids.join(', ') })),
          h('span', { className: 'pve-badge' }, levelLabel(t, item.level)),
          h('span', { className: 'pve-badge' }, t('dock.minutes', { minutes: String(item.minutes) })),
          h('span', { className: 'pve-grow' }),
          h('span', { className: 'pve-muted pve-small' }, t('dock.expires', { time: formatTime(item.expiresAt, ctx) })),
        ),
        item.host
          ? h('div', { className: 'pve-muted pve-small' },
            t('dock.pendingTarget', { host: item.host, port: String(item.port ?? '?') }))
          : null,
        h('div', { className: 'pve-small' }, `${t('dock.reason')}: ${item.reason}`),
        h('div', { className: 'pve-row' },
          deciding ? h('span', { className: 'pve-muted pve-small' }, t('dock.deciding')) : null,
          h('span', { className: 'pve-grow' }),
          h('button', {
            type: 'button',
            className: 'pve-primary',
            disabled: blocked,
            onClick: () => onApprove(item),
          }, busy === `approve:${item.id}` ? t('dock.approving') : t('dock.approve')),
          h('button', {
            type: 'button',
            disabled: blocked,
            onClick: () => onDeny(item),
          }, busy === `deny:${item.id}` ? t('dock.denying') : t('dock.deny')),
        ),
      )
    }

    function PveAccessPanel({ sessionId, ctx, t }) {
      useLocaleSubscription(ctx)
      const { state, error, loading, reload } = usePveState(sessionId, false)
      const [open, setOpen] = useState(false)
      const [showGrant, setShowGrant] = useState(false)
      const [showConnection, setShowConnection] = useState(false)
      const [busy, setBusy] = useState('')
      const [message, setMessage] = useState('')
      const [actionError, setActionError] = useState('')
      const lastPending = useRef({ sessionId: null, count: 0 })
      const toggleRef = useRef(null)
      const sessionRef = useRef(sessionId)
      sessionRef.current = sessionId
      const pending = Array.isArray(state?.pending) ? state.pending : []
      const allGrants = Array.isArray(state?.grants) ? state.grants : []
      const grants = allGrants.filter((grant) => grant.status === 'active' || grant.status === 'revoking')
      const serverNow = typeof state?.now === 'number' ? state.now : Date.now()
      const recentGrants = allGrants
        .filter((grant) =>
          (grant.status === 'revoked' || grant.status === 'expired')
          && typeof grant.revokedAt === 'number'
          && serverNow - grant.revokedAt <= 5 * 60 * 1000)
        .sort((left, right) => right.revokedAt - left.revokedAt)
        .slice(0, 5)
      const connection = state?.connection
      const configured = connection?.configured === true

      useEffect(() => {
        setOpen(false)
        setShowGrant(false)
        setShowConnection(false)
        setMessage('')
        setActionError('')
        lastPending.current = { sessionId: null, count: 0 }
      }, [sessionId])

      useEffect(() => {
        const previous = lastPending.current
        if (pending.length > 0 && (previous.sessionId !== sessionId || pending.length > previous.count)) {
          setOpen(true)
        }
        lastPending.current = { sessionId, count: pending.length }
      }, [sessionId, pending.length])

      const runRequestAction = async (kind, item) => {
        if (busy !== '') return
        const startedSession = sessionId
        setBusy(`${kind}:${item.id}`)
        setMessage('')
        setActionError('')
        try {
          await postAction(kind, { requestId: item.id, sessionId })
          if (sessionRef.current !== startedSession) return
          setMessage(kind === 'approve' ? t('dock.granted') : t('dock.denied'))
          await reload()
          if (sessionRef.current !== startedSession) return
          if (typeof toggleRef.current?.focus === 'function') toggleRef.current.focus()
        } catch (failure) {
          if (sessionRef.current !== startedSession) return
          setActionError(t('dock.actionFailed', { error: messageOf(failure) }))
          await reload()
        } finally {
          setBusy('')
        }
      }

      const revoke = async (grant) => {
        if (busy !== '') return
        if (!window.confirm(t('dock.revokeConfirm', { vmids: grant.vmids.join(', ') }))) return
        const startedSession = sessionId
        setBusy(`revoke:${grant.id}`)
        setMessage('')
        setActionError('')
        try {
          const result = await postAction('revoke', { grantId: grant.id, sessionId })
          if (sessionRef.current !== startedSession) return
          setMessage(result.grant?.status === 'revoking' ? t('dock.revokePending') : t('dock.revoked'))
          await reload()
          if (sessionRef.current !== startedSession) return
          if (typeof toggleRef.current?.focus === 'function') toggleRef.current.focus()
        } catch (failure) {
          if (sessionRef.current !== startedSession) return
          setActionError(t('dock.actionFailed', { error: messageOf(failure) }))
          await reload()
        } finally {
          setBusy('')
        }
      }

      const dot = error || connection?.error
        ? 'error'
        : configured
          ? 'ok'
          : 'warn'
      const statusText = loading && state === null
        ? t('dock.loading')
        : configured
          ? t('dock.ready', { host: connection.host })
          : connection?.error
            ? t('dock.connectionError')
            : t('dock.notConfigured')

      const pendingSection = h('div', { className: 'pve-section' },
        h('h3', null, t('dock.pendingTitle')),
        pending.length === 0
          ? h('div', { className: 'pve-muted pve-small' }, t('dock.noPending'))
          : h('div', { className: 'pve-list' }, pending.map((item) => h(PendingItem, {
            key: item.id,
            t,
            ctx,
            item,
            busy,
            onApprove: (value) => { void runRequestAction('approve', value) },
            onDeny: (value) => { void runRequestAction('deny', value) },
          }))),
      )

      return h('div', { className: 'dsh-pve-access' },
        h('section', { className: 'pve-dock', 'aria-label': t('dock.title') },
          h('div', { className: 'pve-row' },
            h('span', { className: `pve-dot ${dot}` }),
            h('span', { className: 'pve-title' }, t('dock.title')),
            h('span', { className: 'pve-muted pve-small' }, statusText),
            pending.length > 0 ? h('span', { className: 'pve-badge pve-badge-warn' }, t('dock.pending', { count: String(pending.length) })) : null,
            grants.length > 0 ? h('span', { className: 'pve-badge' }, t('dock.grants', { count: String(grants.length) })) : null,
            h('span', { className: 'pve-grow' }),
            h('button', {
              ref: toggleRef,
              type: 'button',
              'aria-expanded': open,
              onClick: () => setOpen((value) => !value),
            }, open ? t('dock.collapse') : t('dock.expand')),
          ),
          open ? h('div', { className: 'pve-section' },
            error ? h('div', { className: 'pve-row' },
              h('span', { className: 'pve-error pve-small', role: 'alert' }, t('dock.loadError', { error })),
              h('button', { type: 'button', onClick: () => { void reload() } }, t('dock.retry')),
            ) : null,
            loading && state === null ? h('div', { className: 'pve-muted pve-small' }, t('dock.loading')) : null,
            message ? h('p', { className: 'pve-ok pve-small', role: 'status', 'aria-live': 'polite' }, message) : null,
            actionError ? h('p', { className: 'pve-error pve-small', role: 'alert' }, actionError) : null,
            state === null ? null : !configured
              ? h(React.Fragment, null,
                pending.length > 0 ? pendingSection : null,
                h(ConnectionForm, { ctx, t, connection, onChanged: reload }),
              )
              : h(React.Fragment, null,
                h('p', { className: 'pve-note pve-small' }, t('dock.consoleNote')),
                pendingSection,
                h('div', { className: 'pve-section' },
                  h('h3', null, t('dock.grantsTitle')),
                  grants.length === 0
                    ? h('div', { className: 'pve-muted pve-small' }, t('dock.noGrants'))
                    : h('div', { className: 'pve-list' }, grants.map((grant) => h(GrantRow, {
                      key: grant.id,
                      ctx,
                      t,
                      grant,
                      showSession: false,
                      busy,
                      onRevoke: (value) => { void revoke(value) },
                    }))),
                ),
                recentGrants.length > 0
                  ? h('div', { className: 'pve-section' },
                    h('h3', null, t('dock.recentTitle')),
                    h('div', { className: 'pve-list' }, recentGrants.map((grant) => h(GrantRow, {
                      key: grant.id,
                      ctx,
                      t,
                      grant,
                      showSession: false,
                      busy,
                    }))),
                  )
                  : null,
                h('div', { className: 'pve-section' },
                  h('div', { className: 'pve-actions' },
                    h('button', {
                      type: 'button',
                      'aria-expanded': showGrant,
                      onClick: () => { setShowGrant((value) => !value) },
                    }, t('dock.grantAccess')),
                    h('button', {
                      type: 'button',
                      'aria-expanded': showConnection,
                      onClick: () => { setShowConnection((value) => !value) },
                    }, t('dock.connection')),
                  ),
                  showGrant ? h(GrantForm, {
                    t,
                    sessionId,
                    settings: state?.settings,
                    onChanged: () => { void reload() },
                  }) : null,
                  showConnection ? h(ConnectionForm, {
                    ctx,
                    t,
                    connection,
                    onChanged: reload,
                  }) : null,
                ),
              ),
          ) : null,
        ),
      )
    }

    function PveStatusTab({ ctx, t }) {
      useLocaleSubscription(ctx)
      const { inventory, error, loading, refresh } = useInventory(true)
      return h(PveStatusView, { ctx, t, inventory, error, loading, onRefresh: refresh })
    }

    function PveGrantsTab({ ctx, t, sessionId, state, onChanged }) {
      useLocaleSubscription(ctx)
      const [showGrant, setShowGrant] = useState(false)
      const [busy, setBusy] = useState('')
      const [message, setMessage] = useState('')
      const [actionError, setActionError] = useState('')
      const sessionRef = useRef(sessionId)
      sessionRef.current = sessionId
      useEffect(() => {
        setShowGrant(false)
        setBusy('')
        setMessage('')
        setActionError('')
      }, [sessionId])
      const allGrants = Array.isArray(state?.grants) ? state.grants : []
      const grants = allGrants.filter((grant) => grant.status === 'active' || grant.status === 'revoking')
      const serverNow = typeof state?.now === 'number' ? state.now : Date.now()
      const recentGrants = allGrants
        .filter((grant) =>
          (grant.status === 'revoked' || grant.status === 'expired')
          && typeof grant.revokedAt === 'number'
          && serverNow - grant.revokedAt <= 5 * 60 * 1000)
        .sort((left, right) => right.revokedAt - left.revokedAt)
        .slice(0, 5)

      const revoke = async (grant) => {
        if (busy !== '') return
        if (!window.confirm(t('dock.revokeConfirm', { vmids: grant.vmids.join(', ') }))) return
        const startedSession = sessionId
        setBusy(`revoke:${grant.id}`)
        setMessage('')
        setActionError('')
        try {
          const result = await postAction('revoke', { grantId: grant.id, sessionId })
          if (sessionRef.current !== startedSession) return
          setMessage(result.grant?.status === 'revoking' ? t('dock.revokePending') : t('dock.revoked'))
          await onChanged?.()
        } catch (failure) {
          if (sessionRef.current !== startedSession) return
          setActionError(t('dock.actionFailed', { error: messageOf(failure) }))
          await onChanged?.()
        } finally {
          setBusy('')
        }
      }

      return h('div', { className: 'pve-tab-content' },
        h('p', { className: 'pve-note pve-small' }, t('dock.consoleNote')),
        message ? h('p', { className: 'pve-ok pve-small', role: 'status', 'aria-live': 'polite' }, message) : null,
        actionError ? h('p', { className: 'pve-error pve-small', role: 'alert' }, actionError) : null,
        h('div', { className: 'pve-section' },
          h('div', { className: 'pve-row pve-between' },
            h('h3', null, t('dock.grantsTitle')),
            h('button', {
              type: 'button',
              'aria-expanded': showGrant,
              onClick: () => { setShowGrant((value) => !value) },
            }, showGrant ? t('dock.close') : t('dock.grantAccess')),
          ),
          showGrant
            ? h(GrantForm, {
              t,
              sessionId,
              settings: state?.settings,
              onChanged: () => { void onChanged?.() },
            })
            : null,
          grants.length === 0
            ? h('div', { className: 'pve-muted pve-small' }, t('dock.noGrants'))
            : h('div', { className: 'pve-list' }, grants.map((grant) => h(GrantRow, {
              key: grant.id,
              ctx,
              t,
              grant,
              showSession: false,
              busy,
              onRevoke: (value) => { void revoke(value) },
            }))),
        ),
        recentGrants.length > 0
          ? h('div', { className: 'pve-section' },
            h('h3', null, t('dock.recentTitle')),
            h('div', { className: 'pve-list' }, recentGrants.map((grant) => h(GrantRow, {
              key: grant.id,
              ctx,
              t,
              grant,
              showSession: false,
              busy,
            }))),
          )
          : null,
      )
    }

    function PveTrigger({ sessionId, ctx, t, useDocumentPortal, useSessionStatus }) {
      useLocaleSubscription(ctx)
      const { state, error, reload } = usePveState(sessionId, false)
      const pendingInteraction = useSessionStatus((snapshot) =>
        sessionId === undefined ? undefined : snapshot.get(sessionId)?.pendingInteraction)
      const [open, setOpen] = useState(false)
      const [tab, setTab] = useState('status')
      const [coords, setCoords] = useState(null)
      const triggerRef = useRef(null)
      const popoverRef = useRef(null)
      const tabButtons = useRef({})
      const previousConfigured = useRef(null)
      const Portal = useDocumentPortal()
      const connection = state?.connection
      const configured = connection?.configured === true
      const allGrants = Array.isArray(state?.grants) ? state.grants : []
      const activeCount = allGrants.filter((grant) => grant.status === 'active' || grant.status === 'revoking').length
      const dot = error || connection?.error ? 'error' : configured ? 'ok' : 'warn'
      const stateLabel = error || connection?.error
        ? t('trigger.stateError')
        : configured
          ? t('trigger.stateConfigured')
          : t('trigger.stateNotConfigured')
      const accessibleLabel = `${activeCount > 0
        ? t('trigger.ariaWithCount', { count: String(activeCount) })
        : t('trigger.aria')} · ${stateLabel}`

      const updatePosition = useCallback(() => {
        if (typeof window === 'undefined') return
        const rect = triggerRef.current?.getBoundingClientRect()
        if (!rect || rect.width === 0 || rect.height === 0) {
          setOpen(false)
          return
        }
        const viewport = window.visualViewport
        const viewHeight = viewport?.height ?? window.innerHeight
        const offsetTop = viewport?.offsetTop ?? 0
        const gap = 10
        const margin = 12
        const width = Math.min(440, window.innerWidth - margin * 2)
        const left = Math.max(margin, Math.min(rect.left, window.innerWidth - width - margin))
        const above = rect.top - offsetTop - gap - margin
        const below = viewHeight - (rect.bottom - offsetTop) - gap - margin
        const placeAbove = above >= 240 || above >= below
        const maxHeight = Math.max(0, Math.min(640, placeAbove ? above : below))
        setCoords({
          left,
          width,
          maxHeight,
          ...(placeAbove
            ? { bottom: window.innerHeight - rect.top + gap }
            : { top: rect.bottom + gap }),
        })
      }, [])

      useEffect(() => {
        setOpen(false)
        setTab('status')
        setCoords(null)
        previousConfigured.current = null
      }, [sessionId])

      useEffect(() => {
        if (pendingInteraction != null) setOpen(false)
      }, [pendingInteraction])

      useEffect(() => {
        if (state === null) return
        if (!configured) {
          if (tab !== 'connection') setTab('connection')
        } else if (previousConfigured.current !== true && tab === 'connection') {
          setTab('status')
        }
        previousConfigured.current = configured
      }, [configured, state, tab])

      useEffect(() => {
        if (!open) return undefined
        updatePosition()
        const onResize = () => updatePosition()
        const viewport = window.visualViewport
        const onVisualViewportChange = () => updatePosition()
        const onKeyDown = (event) => {
          if (event.key !== 'Escape') return
          event.preventDefault()
          setOpen(false)
          if (typeof triggerRef.current?.focus === 'function') triggerRef.current.focus()
        }
        const onPointerDown = (event) => {
          if (popoverRef.current?.contains(event.target)) return
          if (triggerRef.current?.contains(event.target)) return
          setOpen(false)
        }
        window.addEventListener('resize', onResize)
        viewport?.addEventListener('resize', onVisualViewportChange)
        viewport?.addEventListener('scroll', onVisualViewportChange)
        document.addEventListener('keydown', onKeyDown)
        document.addEventListener('pointerdown', onPointerDown, true)
        return () => {
          window.removeEventListener('resize', onResize)
          viewport?.removeEventListener('resize', onVisualViewportChange)
          viewport?.removeEventListener('scroll', onVisualViewportChange)
          document.removeEventListener('keydown', onKeyDown)
          document.removeEventListener('pointerdown', onPointerDown, true)
        }
      }, [open, updatePosition])

      useEffect(() => {
        if (!open) return
        const target = tabButtons.current[activeTab] ?? popoverRef.current
        if (typeof target?.focus === 'function') target.focus()
      }, [open])

      const toggle = () => {
        if (open) {
          setOpen(false)
          return
        }
        updatePosition()
        void reload()
        setTab(configured ? 'status' : 'connection')
        setOpen(true)
      }

      const close = () => {
        setOpen(false)
        if (typeof triggerRef.current?.focus === 'function') triggerRef.current.focus()
      }

      const tabs = configured ? ['status', 'grants', 'connection'] : ['connection']
      const activeTab = tabs.includes(tab) ? tab : configured ? 'status' : 'connection'
      const onTabKeyDown = (event, value) => {
        if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return
        event.preventDefault()
        const current = tabs.indexOf(activeTab)
        let nextIndex = current
        if (event.key === 'ArrowLeft') nextIndex = (current - 1 + tabs.length) % tabs.length
        else if (event.key === 'ArrowRight') nextIndex = (current + 1) % tabs.length
        else if (event.key === 'Home') nextIndex = 0
        else if (event.key === 'End') nextIndex = tabs.length - 1
        const next = tabs[nextIndex]
        setTab(next)
        tabButtons.current[next]?.focus()
      }

      return h('span', { className: 'dsh-pve-access pve-trigger-wrap' },
        h('button', {
          ref: triggerRef,
          type: 'button',
          className: `pve-trigger${open ? ' is-open' : ''}`,
          'aria-haspopup': 'dialog',
          'aria-controls': open ? 'pve-access-popover' : undefined,
          'aria-expanded': open,
          'aria-label': accessibleLabel,
          title: accessibleLabel,
          onClick: toggle,
        },
        h('span', { className: `pve-dot ${dot}`, 'aria-hidden': 'true' }),
        h('span', null, 'PVE'),
        activeCount > 0 ? h('span', { className: 'pve-trigger-count' }, String(activeCount)) : null,
        ),
        open && Portal
          ? h(Portal, null,
            h('div', {
              id: 'pve-access-popover',
              ref: popoverRef,
              className: 'dsh-pve-access pve-popover',
              role: 'dialog',
              'aria-label': t('popover.title'),
              tabIndex: -1,
              style: coords === null
                ? { visibility: 'hidden' }
                : {
                  left: `${coords.left}px`,
                  width: `${coords.width}px`,
                  maxHeight: `${coords.maxHeight}px`,
                  ...(coords.top !== undefined
                    ? { top: `${coords.top}px` }
                    : { bottom: `${coords.bottom}px` }),
                },
            },
            h('div', { className: 'pve-popover-head' },
              h('div', { className: 'pve-row' },
                h('span', { className: `pve-dot ${dot}`, 'aria-hidden': 'true' }),
                h('span', { className: 'pve-popover-title' }, t('popover.title')),
                h('span', { className: 'pve-muted pve-small' },
                  state === null
                    ? t('dock.loading')
                    : configured
                      ? t('popover.configured', { host: connection.host })
                      : t('popover.notConfigured')),
              ),
              h('button', {
                type: 'button',
                className: 'pve-icon-button',
                'aria-label': t('popover.close'),
                title: t('popover.close'),
                onClick: close,
              }, '×'),
            ),
            state === null
              ? h('div', { className: 'pve-popover-body' },
                h('div', { className: 'pve-muted pve-small' },
                  error ? t('dock.loadError', { error }) : t('dock.loading')))
              : h(React.Fragment, null,
                h('div', { className: `pve-tabs${configured ? '' : ' pve-tabs-single'}`, role: 'tablist', 'aria-label': t('popover.title') },
                  tabs.map((value) => h('button', {
                    key: value,
                    ref: (node) => { tabButtons.current[value] = node },
                    type: 'button',
                    role: 'tab',
                    id: `pve-access-tab-${value}`,
                    'aria-controls': 'pve-access-tabpanel',
                    'aria-selected': activeTab === value,
                    tabIndex: activeTab === value ? 0 : -1,
                    className: `pve-tab${activeTab === value ? ' is-active' : ''}`,
                    onClick: () => setTab(value),
                    onKeyDown: (event) => onTabKeyDown(event, value),
                  }, t(`tab.${value}`))),
                ),
                h('div', {
                  id: 'pve-access-tabpanel',
                  className: 'pve-popover-body',
                  role: 'tabpanel',
                  'aria-labelledby': `pve-access-tab-${activeTab}`,
                },
                  error ? h('p', { className: 'pve-error pve-small', role: 'alert' },
                    t('dock.loadError', { error })) : null,
                  !configured
                    ? h(ConnectionForm, {
                      ctx,
                      t,
                      connection,
                      onChanged: (kind) => {
                        void reload()
                        setTab(kind === 'removed' ? 'connection' : 'status')
                      },
                    })
                    : activeTab === 'status'
                      ? h(PveStatusTab, { ctx, t })
                      : activeTab === 'grants'
                        ? h(PveGrantsTab, { ctx, t, sessionId, state, onChanged: reload })
                        : h(ConnectionForm, {
                          ctx,
                          t,
                          connection,
                          onChanged: (kind) => {
                            void reload()
                            setTab(kind === 'removed' ? 'connection' : 'status')
                          },
                        }),
                ),
              ),
            ),
          )
          : null,
      )
    }

    function formatAudit(entry, t, ctx) {
      const value = (input) => input === undefined || input === null ? '?' : String(input)
      const vars = {
        host: value(entry.host),
        user: value(entry.user),
        tokenUser: value(entry.tokenUser),
        userId: value(entry.userId),
        requestId: value(entry.requestId),
        vmids: Array.isArray(entry.vmids) ? entry.vmids.join(', ') : value(entry.vmids),
        level: entry.level ? levelLabel(t, entry.level) : '?',
        minutes: value(entry.minutes),
        reason: entry.reason === undefined || entry.reason === null ? '' : String(entry.reason),
        grantId: value(entry.grantId),
        expires: formatTime(entry.expiresAt, ctx),
        tokenId: value(entry.tokenId),
        accounts: Array.isArray(entry.accounts) ? entry.accounts.join(', ') : value(entry.accounts),
        grantRecords: value(entry.grantRecords),
        legacyGrants: value(entry.legacyGrants),
        legacyAccounts: value(entry.legacyAccounts),
        error: value(entry.error),
        violations: Array.isArray(entry.violations) ? entry.violations.join(', ') : value(entry.violations),
        roleid: value(entry.roleid),
        privileges: Array.isArray(entry.privileges) ? entry.privileges.join(', ') : value(entry.privileges),
        sessionId: shortId(entry.sessionId),
        count: value(entry.count),
        pending: value(entry.pending),
        checked: value(entry.checked),
        failed: value(entry.failed),
        message: value(entry.message),
      }
      const key = `audit.${entry.event}`
      const text = t(key, vars)
      if (text === key) {
        return entry.message !== undefined ? `${entry.event}: ${entry.message}` : String(entry.event)
      }
      return text
    }

    function AuditEntries({ t, ctx, entries }) {
      return h('div', { className: 'pve-audit' },
        entries.map((entry, index) => {
          const severity = entry.severity === 'critical' ? 'critical' : entry.severity === 'warn' ? 'warn' : 'info'
          const badge = severity === 'critical'
            ? 'pve-badge pve-badge-error'
            : severity === 'warn'
              ? 'pve-badge pve-badge-warn'
              : 'pve-badge'
          return h('div', { key: `${entry.time}-${index}`, className: 'pve-audit-entry' },
            h('span', { className: 'pve-audit-time' }, formatTime(entry.time, ctx)),
            h('div', { className: 'pve-audit-body' },
              h('div', { className: 'pve-row' },
                h('span', { className: badge }, t(`audit.severity.${severity}`)),
                entry.sessionId ? h('span', { className: 'pve-badge pve-mono' }, t('dock.session', { id: shortId(entry.sessionId) })) : null,
                h('span', { className: 'pve-audit-message' }, formatAudit(entry, t, ctx)),
              ),
            ),
          )
        }),
      )
    }

    function PveAccessSettings({ ctx, t }) {
      useLocaleSubscription(ctx)
      const { state, inventory, audit, errors, loading, refresh } = useSettingsData()
      const [busy, setBusy] = useState('')
      const [message, setMessage] = useState('')
      const [actionError, setActionError] = useState('')
      const [policy, setPolicy] = useState({
        maxGrantMinutes: '120',
        approvalTimeoutSeconds: '600',
        verifyIntervalSeconds: '60',
      })

      useEffect(() => {
        if (state?.settings) {
          setPolicy({
            maxGrantMinutes: String(state.settings.maxGrantMinutes),
            approvalTimeoutSeconds: String(state.settings.approvalTimeoutSeconds),
            verifyIntervalSeconds: String(state.settings.verifyIntervalSeconds),
          })
        }
      }, [
        state?.settings?.maxGrantMinutes,
        state?.settings?.approvalTimeoutSeconds,
        state?.settings?.verifyIntervalSeconds,
      ])

      const run = async (key, action, payload, onSuccess) => {
        if (busy !== '') return
        setBusy(key)
        setMessage('')
        setActionError('')
        try {
          const result = await postAction(action, payload)
          if (typeof onSuccess === 'function') onSuccess(result)
          await refresh()
        } catch (failure) {
          setActionError(t('dock.actionFailed', { error: messageOf(failure) }))
          await refresh()
        } finally {
          setBusy('')
        }
      }

      const savePolicy = async (event) => {
        event.preventDefault()
        const values = {
          maxGrantMinutes: Number(policy.maxGrantMinutes),
          verifyIntervalSeconds: Number(policy.verifyIntervalSeconds),
        }
        if (!Number.isInteger(values.maxGrantMinutes) || values.maxGrantMinutes < 1 || values.maxGrantMinutes > 1440
          || !Number.isInteger(values.verifyIntervalSeconds) || values.verifyIntervalSeconds < 10 || values.verifyIntervalSeconds > 600) {
          setMessage('')
          setActionError(t('settings.invalidPolicy'))
          return
        }
        await run('policy', 'update-settings', values, () => setMessage(t('settings.policySaved')))
      }

      const revokeAll = async () => {
        if (busy !== '') return
        if (!window.confirm(t('settings.revokeAllConfirm'))) return
        await run('revoke-all', 'revoke-all', undefined, (result) => {
          let text = t('settings.revokeAllDone', { count: String(result.count ?? 0) })
          if (Number(result.pending ?? 0) > 0) {
            text += ` ${t('settings.revokePending', { count: String(result.pending) })}`
          }
          setMessage(text)
        })
      }

      const revoke = async (grant) => {
        if (busy !== '') return
        if (!window.confirm(t('settings.revokeConfirm', { vmids: grant.vmids.join(', ') }))) return
        await run(`revoke:${grant.id}`, 'revoke', { grantId: grant.id }, (result) => {
          setMessage(result.grant?.status === 'revoking' ? t('dock.revokePending') : t('dock.revoked'))
        })
      }

      const verify = async () => {
        await run('verify', 'verify', undefined, (result) => {
          const results = Array.isArray(result.results) ? result.results : []
          const failed = results.filter((item) => item.ok !== true).length
          setMessage(t('settings.verifyDone', { checked: String(results.length), failed: String(failed) }))
        })
      }

      const refreshAll = async () => {
        if (busy !== '') return
        setBusy('refresh')
        setMessage('')
        setActionError('')
        try {
          await refresh()
        } finally {
          setBusy('')
        }
      }

      const configured = state?.connection?.configured === true
      const activeGrants = Array.isArray(state?.grants)
        ? state.grants.filter((grant) => grant.status === 'active' || grant.status === 'revoking')
        : []
      const entries = Array.isArray(audit?.entries) ? audit.entries : []

      if (state === null && loading) {
        return h('div', { className: 'dsh-pve-access' },
          h('section', { className: 'pve-settings' },
            h('div', null,
              h('h2', null, t('settings.title')),
              h('p', { className: 'pve-note' }, t('settings.subtitle')),
              h('p', { className: 'pve-note' }, t('settings.tokensNote')),
            ),
            h('div', { className: 'pve-muted' }, t('settings.loading')),
          ),
        )
      }

      return h('div', { className: 'dsh-pve-access' },
        h('section', { className: 'pve-settings' },
          h('div', null,
            h('h2', null, t('settings.title')),
            h('p', { className: 'pve-note' }, t('settings.subtitle')),
            h('p', { className: 'pve-note' }, t('settings.tokensNote')),
          ),
          errors.state
            ? h('div', { className: 'pve-error', role: 'alert' }, t('settings.loadError', { error: errors.state }))
            : null,
          message ? h('p', { className: 'pve-ok', role: 'status', 'aria-live': 'polite' }, message) : null,
          actionError ? h('p', { className: 'pve-error', role: 'alert' }, actionError) : null,
          state?.pendingCount > 0
            ? h('p', { className: 'pve-warn pve-small' },
              t('settings.pendingRequests', { count: String(state.pendingCount) }))
            : null,
          h(ConnectionForm, {
            ctx,
            t,
            connection: state?.connection ?? { configured: false },
            onChanged: refresh,
          }),
          h('div', { className: 'pve-card' },
            h('h3', null, t('settings.statusTitle')),
            !configured
              ? h('p', { className: 'pve-muted pve-small' }, t('settings.notConnected'))
              : h(PveStatusView, {
                ctx,
                t,
                inventory,
                error: errors.inventory,
                loading,
                onRefresh: refreshAll,
              }),
          ),
          h('div', { className: 'pve-card' },
            h('h3', null, t('settings.policyTitle')),
            h('form', { onSubmit: (event) => { void savePolicy(event) } },
              h('div', { className: 'pve-grid' },
                h('label', { className: 'pve-field' },
                  h('span', null, t('settings.maxGrantMinutes')),
                  h('input', {
                    type: 'number', min: 1, max: 1440, required: true, value: policy.maxGrantMinutes,
                    onChange: (event) => setPolicy((current) => ({ ...current, maxGrantMinutes: event.target.value })),
                  }),
                ),
                h('label', { className: 'pve-field' },
                  h('span', null, t('settings.verifyIntervalSeconds')),
                  h('input', {
                    type: 'number', min: 10, max: 600, required: true, value: policy.verifyIntervalSeconds,
                    onChange: (event) => setPolicy((current) => ({ ...current, verifyIntervalSeconds: event.target.value })),
                  }),
                ),
              ),
              h('p', { className: 'pve-note', style: { marginTop: '6px' } }, t('settings.policyHint')),
              h('button', { type: 'submit', className: 'pve-primary', disabled: busy !== '' },
                busy === 'policy' ? t('connection.saving') : t('settings.savePolicy')),
            ),
          ),
          h('div', { className: 'pve-card' },
            h('div', { className: 'pve-row pve-between' },
              h('h3', null, t('settings.grantsTitle')),
              h('div', { className: 'pve-actions' },
                h('button', {
                  type: 'button', disabled: busy !== '', onClick: () => { void verify() },
                }, busy === 'verify' ? t('settings.verifying') : t('settings.verify')),
                h('button', {
                  type: 'button', disabled: busy !== '' || activeGrants.length === 0, onClick: () => { void revokeAll() },
                }, busy === 'revoke-all' ? t('dock.revoking') : t('settings.revokeAll')),
              ),
            ),
            activeGrants.length === 0
              ? h('div', { className: 'pve-muted pve-small' }, t('settings.noGrants'))
              : h('div', { className: 'pve-list' }, activeGrants.map((grant) => h(GrantRow, {
                key: grant.id,
                ctx,
                t,
                grant,
                showSession: true,
                busy,
                onRevoke: (value) => { void revoke(value) },
              }))),
          ),
          h('div', { className: 'pve-card' },
            h('div', { className: 'pve-row pve-between' },
              h('h3', null, t('settings.auditTitle')),
              h('button', {
                type: 'button', disabled: busy !== '', onClick: () => { void refreshAll() },
              }, t('settings.auditRefresh')),
            ),
            errors.audit ? h('p', { className: 'pve-error pve-small', role: 'alert' }, errors.audit) : null,
            audit === null
              ? (errors.audit
                ? null
                : h('div', { className: 'pve-muted pve-small' }, t('settings.auditEmpty')))
              : entries.length === 0
                ? h('div', { className: 'pve-muted pve-small' }, t('settings.auditEmpty'))
                : h(AuditEntries, { t, ctx, entries }),
          ),
        ),
      )
    }

    function installStyles() {
      const style = document.createElement('style')
      style.setAttribute('data-dsh-pve-access', '')
      style.textContent = CSS
      document.head.appendChild(style)
      return () => { style.remove() }
    }

    function apply(ctx) {
      ctx.effect(() => installStyles(), 'dsh-pve-access: styles')
      ctx.effect(() => {
        const disposers = [
          ctx.locale.register(LOCALE_NS, 'zh', zh),
          ctx.locale.register(LOCALE_NS, 'en', en),
        ]
        return () => {
          for (const dispose of disposers) dispose()
        }
      }, 'dsh-pve-access: dictionaries')
      const translate = () => ctx.locale.bind(LOCALE_NS)

      ctx.effect(() => ctx.slots.inject('conversation.input.left', () => ctx.slots.register({
        name: 'conversation.input.left',
        id: 'pve-access',
        order: 50,
        label: () => 'PVE',
        inject: () => ({ ctx, t: translate() }),
      }, PveTrigger)), 'dsh-pve-access: conversation trigger')

      ctx.effect(() => ctx.slots.inject('settings.section', () => ctx.slots.register({
        name: 'settings.section',
        id: 'pve-access',
        order: 40,
        label: () => translate()('settings.title'),
        inject: () => ({ ctx, t: translate() }),
      }, PveAccessSettings)), 'dsh-pve-access: settings section')
    }

    return {
      inject: ['slots', 'locale'],
      apply,
    }
  },
})
