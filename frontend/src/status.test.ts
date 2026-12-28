import { describe, expect, it } from 'vitest';
import { statusPresentation } from './status';

describe('business state boundaries', () => {
  it('maps a confirmed chain receipt independently of review status', () => {
    expect(statusPresentation('CONFIRMED', 'chain')).toEqual({ label: '已确认', tone: 'success' });
    expect(statusPresentation('pending', 'review').label).toBe('待审核');
    expect(statusPresentation('PENDING', 'chain').label).toBe('等待提交');
  });
  it('distinguishes certificate issuance from stage approval and prepared source', () => {
    expect(statusPresentation('approved', 'certificate').label).toBe('已签发');
    expect(statusPresentation('approved', 'review').label).toBe('已审核');
    expect(statusPresentation('prepared', 'certificate').label).toBe('已准备，未送审');
  });
  it('does not turn absent or failed readings into a real pending/offline state', () => {
    expect(statusPresentation(null, 'network')).toEqual({ label: '尚未读取', tone: 'neutral' });
    expect(statusPresentation('error', 'network').label).toBe('读取失败');
    expect(statusPresentation('offline', 'network').tone).toBe('danger');
    expect(statusPresentation('FINALIZED', 'evidence').label).toBe('已定稿');
  });
});
