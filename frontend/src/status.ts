export type StatusKind = 'review' | 'certificate' | 'chain' | 'evidence' | 'network';

export function statusPresentation(value?: string | null, kind: StatusKind = 'review') {
  const status = value?.toLowerCase() || 'unknown';
  const labels: Record<string, string> = {
    approved: kind === 'certificate' ? '已签发' : '已审核',
    pending: kind === 'chain' ? '等待提交' : '待审核',
    prepared: kind === 'certificate' ? '已准备，未送审' : '已准备',
    draft: '草稿', finalized: '已定稿', superseded: '已替代', cancelled: '已取消',
    rejected: '已拒绝', revoked: '已撤销', expired: '已过期', issued: '已签发',
    compliant: '符合规则', non_compliant: '不符合规则', not_issued: '未申请',
    no_evidence: '无 Evidence', not_created: '未提交', unavailable: '暂无记录',
    verified: '已验证', reviewing: '审核中', confirmed: '已确认', submitted: '已提交',
    signed: '已签名', processed: '已处理', reverted: '已回滚', failed: '失败',
    invalid: '无效', review_approved: '已审核', permanently_failed: '永久失败',
    reconciliation_mismatch: '对账异常', manual_review: '需人工处理', conflict: '冲突',
    leased: '处理中', processing: '处理中', retry_wait: '等待重试',
    healthy: '在线', degraded: '部分节点异常', offline: '离线', misconfigured: '链配置不一致',
    disabled: '未配置读取', unknown: '尚未读取', loading: '读取中', error: '读取失败',
    recorded: '已留痕', 'n/a': 'N/A', 'a+': 'A+', a: 'A', b: 'B', c: 'C', d: 'D',
  };
  const success = ['approved', 'issued', 'verified', 'confirmed', 'healthy', 'compliant', 'review_approved', 'a+'];
  const warning = ['pending', 'reviewing', 'submitted', 'processing', 'leased', 'retry_wait', 'degraded', 'manual_review', 'b'];
  const danger = ['failed', 'rejected', 'revoked', 'expired', 'invalid', 'offline', 'misconfigured', 'conflict', 'reverted', 'permanently_failed', 'reconciliation_mismatch', 'non_compliant', 'c', 'd'];
  return {
    label: labels[status] || `未知状态：${value}`,
    tone: success.includes(status) ? 'success' : warning.includes(status) ? 'warning' : danger.includes(status) ? 'danger' : 'neutral',
  };
}
