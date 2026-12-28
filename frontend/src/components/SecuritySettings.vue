<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from "vue";
import { KeyRound, ShieldCheck, X } from "lucide-vue-next";
import { useRouter } from "vue-router";
import { api, ApiError } from "../api";
import { useSessionStore } from "../stores/session";
import {
  createSoftwareRegulatorKey,
  persistSoftwareRegulatorKey,
  publicKeyFingerprint,
} from "../security-key";

interface Enrollment {
  secret: string;
  provisioning_uri: string;
  qr_data_url: string;
}
interface SecurityKey {
  id: string;
  key_name: string;
  fingerprint: string;
  active: boolean;
  last_used_at?: string;
}
const emit = defineEmits<{ close: [] }>();
const session = useSessionStore();
const router = useRouter();
const enrollment = ref<Enrollment | null>(null);
const otp = ref("");
const recoveryCodes = ref<string[]>([]);
const error = ref("");
const busy = ref(false);
const keys = ref<SecurityKey[]>([]);
const keyBusy = ref(false);
const closeButton = ref<HTMLButtonElement | null>(null);
async function begin() {
  busy.value = true;
  error.value = "";
  try {
    enrollment.value = (
      await api<Enrollment>("/api/auth/mfa/setup", { method: "POST" })
    ).data;
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : "无法创建绑定信息";
  } finally {
    busy.value = false;
  }
}
async function confirm() {
  if (!enrollment.value) return;
  busy.value = true;
  error.value = "";
  try {
    recoveryCodes.value = (
      await api<{ recovery_codes: string[] }>("/api/auth/mfa/confirm", {
        method: "POST",
        body: JSON.stringify({
          secret: enrollment.value.secret,
          otp: otp.value,
        }),
      })
    ).data.recovery_codes;
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : "绑定失败";
  } finally {
    busy.value = false;
  }
}
async function disable() {
  busy.value = true;
  error.value = "";
  try {
    await api("/api/auth/mfa/disable", {
      method: "POST",
      body: JSON.stringify({ otp: otp.value }),
    });
    await relogin();
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : "停用失败";
  } finally {
    busy.value = false;
  }
}
async function relogin() {
  await session.logout();
  await router.replace("/login");
}
async function loadKeys() {
  if (session.user?.role !== "regulator") return;
  try {
    keys.value = (await api<SecurityKey[]>("/api/auth/security-keys")).data;
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : "无法读取监管数字密钥状态";
  }
}
async function bindSoftwareKey() {
  if (!session.user) return;
  keyBusy.value = true;
  error.value = "";
  try {
    const generated = await createSoftwareRegulatorKey(session.user.id);
    const fingerprint = await publicKeyFingerprint(generated.publicKey);
    await persistSoftwareRegulatorKey(session.user.id, fingerprint, generated.privateKey);
    const result = await api<{ fingerprint: string }>("/api/auth/security-keys", {
      method: "POST",
      body: JSON.stringify({ key_name: "软件监管密钥", public_key_jwk: generated.publicKey }),
    });
    if (result.data.fingerprint !== fingerprint) throw new Error("监管密钥指纹校验失败");
    await loadKeys();
  } catch (e) {
    error.value = e instanceof ApiError || e instanceof Error ? e.message : "绑定监管数字密钥失败";
  } finally {
    keyBusy.value = false;
  }
}
function keydown(event: KeyboardEvent) {
  if (event.key === "Escape") emit("close");
}
onMounted(() => {
  document.addEventListener("keydown", keydown);
  closeButton.value?.focus();
  void loadKeys();
});
onBeforeUnmount(() => document.removeEventListener("keydown", keydown));
</script>
<template>
  <div class="modal-backdrop" @click.self="emit('close')">
    <section
      class="modal security-modal"
      role="dialog"
      aria-modal="true"
      aria-labelledby="security-title"
    >
      <div class="modal-header">
        <div>
          <p class="eyebrow">账号保护</p>
          <h3 id="security-title">多因素认证</h3>
        </div>
        <button
          ref="closeButton"
          class="icon-button"
          aria-label="关闭安全设置"
          @click="emit('close')"
        >
          <X aria-hidden="true" />
        </button>
      </div>
      <div v-if="error" class="auth-message error" role="alert">
        {{ error }}
      </div>
      <template v-if="session.user?.regulator_scope !== 'super_admin' && recoveryCodes.length"
        ><div class="notice warning">
          <strong>恢复码只显示一次</strong>
          <p>每个恢复码只能使用一次。将其保存到离线密码管理器后重新登录。</p>
        </div>
        <div class="recovery-grid">
          <code v-for="code in recoveryCodes" :key="code">{{ code }}</code>
        </div>
        <button class="button primary" @click="relogin">
          我已保存，重新登录
        </button></template
      >
      <template v-else-if="session.user?.regulator_scope !== 'super_admin' && session.user?.mfa_enabled"
        ><div class="trust-status">
          <div>
            <ShieldCheck /><span
              ><strong>TOTP 已启用</strong
              ><small>登录需要密码和动态验证码</small></span
            >
          </div>
        </div>
        <div class="field">
          <label for="disable-otp">当前动态验证码</label
          ><input
            id="disable-otp"
            v-model="otp"
            inputmode="numeric"
            autocomplete="one-time-code"
            maxlength="8"
          />
        </div>
        <button
          class="button danger"
          :disabled="busy || otp.length < 6"
          @click="disable"
        >
          停用多因素认证
        </button></template
      >
      <template v-else-if="session.user?.regulator_scope !== 'super_admin' && enrollment"
        ><div class="mfa-enrollment">
          <img :src="enrollment.qr_data_url" alt="用于身份验证器绑定的二维码" />
          <div>
            <strong>使用身份验证器扫描</strong>
            <p>推荐使用 Microsoft Authenticator、Google Authenticator 或 2FAS 扫描下方二维码；也可手动输入密钥：</p>
            <code>{{ enrollment.secret }}</code>
          </div>
        </div>
        <div class="field">
          <label for="confirm-otp">6 位动态验证码</label
          ><input
            id="confirm-otp"
            v-model="otp"
            inputmode="numeric"
            autocomplete="one-time-code"
            maxlength="6"
          />
        </div>
        <button
          class="button primary"
          :disabled="busy || otp.length !== 6"
          @click="confirm"
        >
          验证并启用
        </button></template
      >
      <template v-else-if="session.user?.regulator_scope !== 'super_admin'"
        ><div class="security-intro">
          <KeyRound />
          <div>
            <strong>使用 TOTP 保护账号</strong>
            <p>使用独立身份验证器生成 6 位动态码，并提供一次性恢复码。</p>
          </div>
        </div>
        <button class="button primary" :disabled="busy" @click="begin">
          开始绑定
        </button></template
      >
      <section v-if="session.user?.role === 'regulator'" class="security-key-section">
        <div class="security-intro">
          <KeyRound />
          <div>
            <strong>监管数字密钥</strong>
            <p>高风险操作由浏览器本机数字密钥完成签名。私钥不上传，服务端只保存公钥指纹和验签审计。</p>
          </div>
        </div>
        <div v-if="session.user?.regulator_auth_demo_bypass" class="notice success">
          当前会话已通过监管数字密钥认证。
        </div>
        <div v-if="keys.length" class="key-status-list">
          <div v-for="key in keys" :key="key.id" class="trust-status">
            <div>
              <ShieldCheck /><span><strong>{{ key.key_name }}</strong><small>{{ key.fingerprint }}</small></span>
            </div>
          </div>
        </div>
        <button v-if="!keys.length && !session.user?.regulator_auth_demo_bypass" class="button primary" :disabled="keyBusy" @click="bindSoftwareKey">
          绑定软件监管密钥
        </button>
        <p v-else-if="keys.length" class="muted">已绑定监管数字密钥。更换浏览器或清除浏览器数据后，需要重新绑定。</p>
      </section>
    </section>
  </div>
</template>
