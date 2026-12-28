import { describe, expect, it } from "vitest";
import { normalizeVerificationCode, VerificationCodeError } from "./verification-code";

const passport = "a7Kp9Tz2mQ8xL4nR5BvC";

describe("normalizeVerificationCode", () => {
  it.each([
    [`https://example.test/login.html#/verify/${passport}`, passport],
    [passport, passport],
  ])("normalizes %s", (input, expected) => {
    expect(normalizeVerificationCode(input)).toBe(expected);
  });

  it("rejects empty and oversized scanner payloads", () => {
    expect(() => normalizeVerificationCode(" ")).toThrow(VerificationCodeError);
    expect(() => normalizeVerificationCode("x".repeat(1025))).toThrow(VerificationCodeError);
    expect(() => normalizeVerificationCode("certificate-hash")).toThrow(VerificationCodeError);
  });
});
