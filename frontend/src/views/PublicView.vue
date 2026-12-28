<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref } from "vue";
import { RouterLink, useRoute, useRouter } from "vue-router";
import {
  ArrowLeft,
  CalendarDays,
  Camera,
  CheckCircle2,
  Factory,
  Fingerprint,
  Gauge,
  LayoutDashboard,
  Image,
  Search,
  ShieldCheck,
  X,
} from "lucide-vue-next";
import { api, ApiError } from "../api";
import StatusBadge from "../components/StatusBadge.vue";
import {
  normalizeVerificationCode,
  VerificationCodeError,
} from "../verification-code";
import { verifyTypedData } from "viem";

interface Passport {
  verification_status: string;
  compliance: string;
  battery_id: string;
  manufacturer: string;
  battery_model: string;
  rated_capacity_kwh: number;
  production_date?: string;
  declaration_date?: string;
  issue_date?: string;
  expiry_date?: string;
  certificate_id?: string;
  certificate_hash?: string;
  certificate_serial?: string;
  authenticity: {
    protocol: string;
    signature_valid: boolean;
    certificate_match: boolean;
    file_integrity: string;
    onchain_certificate_match: boolean;
    trust_level: string;
  };
  verification_material: {
    typed_data: {
      domain: Record<string, unknown>;
      types: Record<string, Array<{ name: string; type: string }>>;
      primaryType: string;
      message: Record<string, unknown>;
    };
    signature: `0x${string}`;
    expected_signer: `0x${string}`;
    key_status: string;
  };
  green_grade: string;
  carbon_footprint: {
    total_carbon_kgco2e: string;
    carbon_intensity_kgco2e_per_kwh: string;
    source: string;
  };
  trace: {
    record_count: number;
    stages: string[];
    integrity: string;
    onchain: boolean;
    integrity_window?: {
      scope: string;
      required_stages: string[];
      recorded_stages: string[];
      missing_stages: string[];
      complete: boolean;
    };
    participants?: Array<{
      stage: string;
      organization_name: string;
      grade: string;
      compliance: string;
      status: string;
    }>;
  };
  manufacturing?: {
    factory?: string;
    factory_location?: string;
    production_line?: string;
    batch_id?: string;
    supplier?: string;
  };
  methodology: {
    version: string;
    name: string;
    standard: string;
    boundary: string;
    factor_version: string;
  };
  verified_at: string;
}

const route = useRoute();
const router = useRouter();
const code = ref(
  typeof route.params.code === "string" ? route.params.code : "",
);
const data = ref<Passport | null>(null);
const busy = ref(false);
const error = ref("");
const browserSignatureValid = ref(false);
const scannerOpen = ref(false);
const scannerStatus = ref("");
const video = ref<HTMLVideoElement | null>(null);
const scannerClose = ref<HTMLButtonElement | null>(null);
let scanControls: { stop: () => void } | null = null;
const stages = [
  "材料供应",
  "电池制造",
  "物流运输",
  "运营维护",
];
const trustedStages = ["梯次利用", "回收再生"];
const recorded = computed(
  () => new Set(
    data.value?.trace.integrity_window?.recorded_stages
      || (data.value?.trace.stages || []).filter((stage) => stages.includes(stage)),
  ),
);
const trustedRecorded = computed(
  () => new Set((data.value?.trace.stages || []).filter((stage) => trustedStages.includes(stage))),
);
const integrityStageCount = computed(() => recorded.value.size);
const integrityStageTotal = computed(
  () => data.value?.trace.integrity_window?.required_stages?.length || stages.length,
);
const trustLabel = computed(() => {
  if (!browserSignatureValid.value) return "浏览器独立验签失败";
  const level = data.value?.authenticity.trust_level;
  if (level === "signed_and_onchain") return "监管签名、证书文件与联盟链记录一致";
  if (level === "signed_offchain") return "监管签名与证书文件一致，联盟链确认处理中";
  return "完整性核验失败";
});

function date(value?: string) {
  return value
    ? new Intl.DateTimeFormat("zh-CN", { dateStyle: "medium" }).format(
        new Date(value),
      )
    : "暂无数据";
}

async function verify() {
  let value: string;
  try {
    value = normalizeVerificationCode(code.value, location.href);
  } catch (cause) {
    error.value =
      cause instanceof VerificationCodeError ? cause.message : "验真码格式无效";
    return;
  }
  code.value = value;
  busy.value = true;
  error.value = "";
  data.value = null;
  browserSignatureValid.value = false;
  try {
    const result = (
      await api<Passport>(`/api/public/verify/${encodeURIComponent(value)}`)
    ).data;
    const typed = result.verification_material.typed_data;
    const { EIP712Domain: _domainType, ...types } = typed.types;
    browserSignatureValid.value = await verifyTypedData({
      address: result.verification_material.expected_signer,
      domain: typed.domain as never,
      types,
      primaryType: typed.primaryType,
      message: typed.message,
      signature: result.verification_material.signature,
    });
    if (!browserSignatureValid.value || result.verification_material.key_status !== "active") {
      result.authenticity.signature_valid = false;
      result.authenticity.trust_level = "failed";
    }
    data.value = result;
    await router.replace(`/verify/${encodeURIComponent(value)}`);
  } catch (cause) {
    error.value =
      cause instanceof ApiError ? cause.message : "验真失败，请检查编号后重试";
  } finally {
    busy.value = false;
  }
}

function scannedValue(raw: string) {
  try {
    code.value = normalizeVerificationCode(raw, location.href);
  } catch (cause) {
    scannerStatus.value =
      cause instanceof VerificationCodeError ? cause.message : "二维码内容无效";
    return;
  }
  stopScanner();
  void verify();
}

async function startScanner() {
  error.value = "";
  scannerStatus.value = "";
  scannerOpen.value = true;
  await nextTick();
  scannerClose.value?.focus();
  if (
    location.protocol !== "https:" &&
    !["localhost", "127.0.0.1"].includes(location.hostname)
  ) {
    scannerStatus.value = "摄像头扫码需要 HTTPS，请使用图片识别或手动输入";
    return;
  }
  try {
    const { BrowserQRCodeReader } = await import("@zxing/browser");
    const reader = new BrowserQRCodeReader();
    scanControls = await reader.decodeFromConstraints(
      { video: { facingMode: { ideal: "environment" } } },
      video.value!,
      (result) => {
        if (result) scannedValue(result.getText());
      },
    );
    scannerStatus.value = "将证书二维码置于取景框内";
  } catch {
    scannerStatus.value = "无法启动摄像头，请检查权限或使用图片识别";
  }
}

function stopScanner() {
  scanControls?.stop();
  scanControls = null;
  scannerOpen.value = false;
}

async function scanImage(event: Event) {
  const input = event.target as HTMLInputElement;
  const file = input.files?.[0];
  if (!file) return;
  try {
    const { BrowserQRCodeReader } = await import("@zxing/browser");
    const reader = new BrowserQRCodeReader();
    const url = URL.createObjectURL(file);
    try {
      scannedValue((await reader.decodeFromImageUrl(url)).getText());
    } finally {
      URL.revokeObjectURL(url);
    }
  } catch {
    scannerStatus.value = "未识别到有效二维码，请重新选择或手动输入";
    scannerOpen.value = true;
  } finally {
    input.value = "";
  }
}

function onKeydown(event: KeyboardEvent) {
  if (event.key === "Escape" && scannerOpen.value) stopScanner();
}
function visibility() {
  if (document.hidden) stopScanner();
}
onMounted(() => {
  document.addEventListener("visibilitychange", visibility);
  document.addEventListener("keydown", onKeydown);
  if (code.value) void verify();
});
onBeforeUnmount(() => {
  document.removeEventListener("visibilitychange", visibility);
  document.removeEventListener("keydown", onKeydown);
  stopScanner();
});
</script>

<template>
  <main class="public-page">
    <header class="public-header">
      <RouterLink class="brand-button" to="/public"
        >Carbon<span>Chain</span><small>公开验真</small></RouterLink
      >
      <RouterLink class="button" to="/login"
        ><ArrowLeft aria-hidden="true" />进入管理端</RouterLink
      >
      <RouterLink class="button public-dashboard-link" to="/dashboard"
        ><LayoutDashboard aria-hidden="true" />数据大屏</RouterLink
      >
    </header>
    <section class="verify-hero">
      <p class="auth-kicker">BATTERY CARBON PASSPORT</p>
      <h1>动力电池碳护照验真</h1>
      <p>
        扫描电池碳护照标签二维码，或输入电池护照编号，核验证书状态与可信登记信息。
      </p>
      <form class="verify-search" @submit.prevent="verify">
        <label class="sr-only" for="verify-code">电池护照编号</label>
        <input
          id="verify-code"
          v-model="code"
          name="verification_code"
          placeholder="例如 a7Kp9Tz2mQ8xL4nR5BvC"
          autocomplete="off"
          spellcheck="false"
        />
        <button
          type="button"
          class="icon-button scan-trigger"
          aria-label="扫描证书二维码"
          @click="startScanner"
        >
          <Camera aria-hidden="true" />
        </button>
        <button class="button primary" :disabled="busy">
          <Search aria-hidden="true" />{{ busy ? "核验中…" : "立即核验" }}
        </button>
      </form>
      <div class="scan-alternatives">
        <button class="button" type="button" @click="startScanner">
          <Camera aria-hidden="true" />摄像头扫码
        </button>
        <label class="button file-scan"
          ><Image aria-hidden="true" />识别二维码图片<input
            type="file"
            name="qr_image"
            accept="image/*"
            @change="scanImage"
        /></label>
      </div>
      <div v-if="error" class="auth-message error verify-error" role="alert">
        {{ error }}
      </div>
    </section>
    <section v-if="data" class="passport" aria-live="polite">
      <div class="passport-heading">
        <div>
          <p class="eyebrow">核验结果</p>
          <h2>{{ data.battery_id }}</h2>
          <p>{{ data.manufacturer }} · {{ data.battery_model }}</p>
        </div>
        <div class="verification-seal">
          <CheckCircle2 aria-hidden="true" /><span>证书状态</span
          ><StatusBadge :value="data.verification_status" />
        </div>
      </div>
      <div class="passport-metrics">
        <div>
          <Factory aria-hidden="true" /><span>生产厂家</span
          ><strong>{{ data.manufacturer }}</strong>
        </div>
        <div>
          <Gauge aria-hidden="true" /><span>碳足迹等级</span
          ><StatusBadge :value="data.green_grade" />
        </div>
        <div>
          <ShieldCheck aria-hidden="true" /><span>合规判定</span
          ><StatusBadge :value="data.compliance" />
        </div>
        <div>
          <CalendarDays aria-hidden="true" /><span>申报日期</span
          ><strong>{{ date(data.declaration_date) }}</strong>
        </div>
      </div>
      <div
        class="notice"
        :class="data.authenticity.trust_level === 'failed' ? 'warning' : ''"
        role="status"
      >
        <ShieldCheck aria-hidden="true" />
        <strong>防伪核验：</strong>{{ trustLabel }}
      </div>
      <div class="panel passport-panel">
        <div class="panel-header">
          <h3>防伪完整性核验</h3>
          <span class="trace-mode"
            ><Fingerprint aria-hidden="true" />{{
              data.trace.onchain ? "联盟链已确认" : "数据库哈希留痕"
            }}</span
          >
        </div>
        <div class="panel-body">
          <div class="passport-rail">
            <div
              v-for="stage in stages"
              :key="stage"
              class="rail-stage"
              :class="recorded.has(stage) ? 'complete' : ''"
            >
              <strong>{{ stage }}</strong
              ><span>{{
                recorded.has(stage) ? "已有可信记录" : "等待供应链补充"
              }}</span>
            </div>
          </div>
          <div
            v-if="data.trace.participants?.length"
            class="trace-participants"
          >
            <div
              v-for="item in data.trace.participants"
              :key="`${item.stage}-${item.organization_name}`"
            >
              <span>{{ item.stage }}</span
              ><strong>{{ item.organization_name }}</strong
              ><StatusBadge :value="item.grade" /><StatusBadge
                :value="item.compliance"
              />
            </div>
          </div>
          <p class="trace-note">
            完整性范围为材料供应至投入使用；梯次利用与回收再生仅作为下方可信轨迹展示。
          </p>
        </div>
      </div>
      <div class="panel passport-panel" v-if="data.trace.stages.some((stage) => trustedStages.includes(stage))">
        <div class="panel-header">
          <h3>后续可信轨迹</h3>
          <span class="trace-mode"><Fingerprint aria-hidden="true" />不纳入完整性核验</span>
        </div>
        <div class="panel-body">
          <div class="passport-rail">
            <div v-for="stage in trustedStages" :key="stage" class="rail-stage" :class="trustedRecorded.has(stage) ? 'complete' : ''">
              <strong>{{ stage }}</strong><span>{{ trustedRecorded.has(stage) ? "已有可信记录" : "暂无记录" }}</span>
            </div>
          </div>
          <p class="trace-note">回收与再生阶段保留为可追溯业务记录，不改变材料至投入使用的防伪完整性结论。</p>
        </div>
      </div>
      <div class="passport-detail">
        <div class="panel">
          <div class="panel-header"><h3>碳护照信息</h3></div>
          <div class="panel-body">
            <dl class="definition-list">
              <dt>电池型号</dt>
              <dd>{{ data.battery_model }}</dd>
              <dt>额定容量</dt>
              <dd>{{ data.rated_capacity_kwh }} kWh</dd>
              <dt>出厂日期</dt>
              <dd>{{ date(data.production_date) }}</dd>
              <dt>生产批次</dt>
              <dd>{{ data.manufacturing?.batch_id || "暂无数据" }}</dd>
              <dt>生产工厂</dt>
              <dd>{{ data.manufacturing?.factory || "暂无数据" }}</dd>
              <dt>生产产线</dt>
              <dd>{{ data.manufacturing?.production_line || "暂无数据" }}</dd>
              <dt>签发日期</dt>
              <dd>{{ date(data.issue_date) }}</dd>
              <dt>有效期至</dt>
              <dd>{{ date(data.expiry_date) }}</dd>
              <dt>碳强度比较等级</dt>
              <dd><StatusBadge :value="data.green_grade" /></dd>
            </dl>
          </div>
        </div>
        <div class="panel">
          <div class="panel-header"><h3>核算与完整性</h3></div>
          <div class="panel-body">
            <dl class="definition-list">
              <dt>完整性阶段覆盖</dt>
              <dd>{{ integrityStageCount }} / {{ integrityStageTotal }} 阶段</dd>
              <dt>核算边界</dt>
              <dd>{{ data.methodology.boundary }}</dd>
              <dt>方法版本</dt>
              <dd>{{ data.methodology.version }}</dd>
              <dt>因子版本</dt>
              <dd>{{ data.methodology.factor_version }}</dd>
              <dt>核算范围碳足迹</dt>
              <dd>{{ Number(data.carbon_footprint.total_carbon_kgco2e).toFixed(2) }} kgCO₂e</dd>
              <dt>单位碳强度</dt>
              <dd>{{ Number(data.carbon_footprint.carbon_intensity_kgco2e_per_kwh).toFixed(4) }} kgCO₂e/kWh</dd>
              <dt>供应商</dt>
              <dd>{{ data.manufacturing?.supplier || "暂无数据" }}</dd>
              <dt>留痕完整性</dt>
              <dd>
                {{
                  data.trace.integrity === "complete" || data.trace.integrity === "recorded"
                    ? "材料至投入使用完整"
                    : "材料至投入使用存在缺口"
                }}
              </dd>
              <dt>证书哈希</dt>
              <dd class="mono">{{ data.certificate_hash || "尚未生成" }}</dd>
              <dt>证书序列号</dt>
              <dd class="mono">{{ data.certificate_serial || "历史证书" }}</dd>
              <dt>监管数字签名</dt>
              <dd>{{ browserSignatureValid && data.authenticity.signature_valid ? "浏览器独立验签通过" : "验签失败" }}</dd>
              <dt>证书文件完整性</dt>
              <dd>{{ data.authenticity.file_integrity === "verified" ? "哈希一致" : data.authenticity.file_integrity === "mismatch" ? "校验失败" : "不可用" }}</dd>
            </dl>
          </div>
        </div>
      </div>
    </section>
    <div v-if="scannerOpen" class="scanner-backdrop" @click.self="stopScanner">
      <div
        class="scanner-sheet"
        role="dialog"
        aria-modal="true"
        aria-labelledby="scanner-title"
      >
        <div class="scanner-header">
          <strong id="scanner-title">扫描证书二维码</strong
          ><button
            ref="scannerClose"
            class="icon-button"
            aria-label="关闭扫码"
            @click="stopScanner"
          >
            <X aria-hidden="true" />
          </button>
        </div>
        <div class="scanner-viewport">
          <video ref="video" playsinline muted></video
          ><span class="scanner-frame"></span>
        </div>
        <p aria-live="polite">{{ scannerStatus || "正在启动摄像头…" }}</p>
        <label class="button file-scan"
          ><Image aria-hidden="true" />改用二维码图片<input
            type="file"
            name="scanner_qr_image"
            accept="image/*"
            @change="scanImage"
        /></label>
      </div>
    </div>
  </main>
</template>
