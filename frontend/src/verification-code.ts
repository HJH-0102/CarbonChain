const MAX_CODE_LENGTH = 1024;
const BATTERY_PASSPORT_PATTERN = /^[A-Za-z0-9]{20}$/;

export class VerificationCodeError extends Error {}

function decode(value: string) {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

export function normalizeVerificationCode(raw: string, baseUrl = "http://localhost/") {
  let value = raw.trim();
  if (!value) throw new VerificationCodeError("请输入电池护照编号，或扫描标签二维码");

  try {
    const url = new URL(value, baseUrl);
    const hashMatch = url.hash.match(/(?:^#)?\/verify\/([^/?#]+)/i);
    const pathMatch = url.pathname.match(/\/verify\/([^/?#]+)/i);
    const candidate = hashMatch?.[1] ?? pathMatch?.[1] ?? url.searchParams.get("code");
    if (candidate) value = decode(candidate).trim();
  } catch {
    // Plain battery identifiers and certificate hashes are expected inputs.
  }

  if (!value || value.length > MAX_CODE_LENGTH || /[\u0000-\u001f]/.test(value)) {
    throw new VerificationCodeError("二维码内容无效，请重新扫描或手动输入电池护照编号");
  }
  if (!BATTERY_PASSPORT_PATTERN.test(value)) {
    throw new VerificationCodeError("请输入规范的电池护照编号，或扫描平台签发的标签二维码");
  }
  return value;
}
