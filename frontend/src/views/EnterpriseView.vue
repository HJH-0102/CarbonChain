<script setup lang="ts">
import { computed, onMounted, reactive, ref, watch } from "vue";
import { useRoute, useRouter } from "vue-router";
import {
  BatteryCharging,
  BrainCircuit,
  Download,
  Eye,
  Factory as FactoryIcon,
  FileCheck2,
  Leaf,
  Plus,
  RefreshCw,
  Search,
  Trash2,
  UploadCloud,
} from "lucide-vue-next";
import AppShell from "../components/AppShell.vue";
import PaginationBar from "../components/PaginationBar.vue";
import StatusBadge from "../components/StatusBadge.vue";
import BatteryTrustPanel from '../components/BatteryTrustPanel.vue';
import ChainNetworkPanel from '../components/ChainNetworkPanel.vue';
import { api, ApiError, query } from "../api";
import { useSessionStore } from "../stores/session";

interface Battery {
  battery_id: string;
  type: string;
  capacity_kwh: number;
  total_carbon_kg: number;
  carbon_per_kwh: number;
  grade: string;
  certificate_id?: string;
  certificate_status?: string;
  valid_years: number;
  created_at?: string;
}
interface Certificate {
  id: number;
  battery_id: string;
  battery_type: string;
  status: string;
  issue_date?: string;
  expiry_date?: string;
  label_activated_at?: string;
  review_comment?: string;
}
interface Page<T> {
  items: T[];
  page: number;
  page_size: number;
  total: number;
}
interface ManufacturingContext {
  simulation: boolean;
  factories: Array<{
    factory_id: string;
    name: string;
    location: string;
    grid_region: string;
  }>;
  lines: Array<{
    line_id: string;
    name: string;
    process_type: string;
    energy_intensity_kwh: number;
  }>;
  suppliers: Array<{
    supplier_id: string;
    name: string;
    material_category: string;
    risk_level: string;
  }>;
  batches: Array<{
    batch_id: string;
    battery_id: string;
    production_date: string;
    quantity: number;
    quality_score: number;
  }>;
}
interface Analysis {
  battery_id: string;
  model_version: string;
  quality_score: number;
  predicted_carbon_per_kwh: number;
  potential_reduction_pct: number;
  anomaly_flags: string[];
  explanation: {
    method: string;
    actual: number;
    peer_median: number;
    peer_count: number;
  };
  recommended_scenario: {
    optimized_carbon_per_kwh: number;
    actions: Array<{
      lever: string;
      change: string;
      estimated_reduction_pct: number;
    }>;
  };
}
interface EnterpriseDashboard {
  total_batteries: number;
  avg_carbon_per_kwh: number;
  approved_certificates: number;
  pending_certificates: number;
  available_passports: number;
  approved_stage_records: number;
  pending_stage_records: number;
  rejected_stage_records: number;
  stage_compliance_rate: number;
  supply_chain_role: string;
  supply_chain_role_label: string;
}
interface StageRecord {
  id: string;
  stage: string;
  stage_label: string;
  organization_name: string;
  grade: string;
  compliance: string;
  status: string;
  created_at?: string;
  reviewed_at?: string;
  private_data?: {
    declared_carbon_kg: number;
    normalized_intensity: number;
    activity_data: Record<string, unknown>;
    evidence_reference?: string;
  };
}
interface Passport {
  battery_id: string;
  enterprise_id: string;
  type: string;
  capacity_kwh: number;
  grade: string;
  compliance: string;
  is_owner: boolean;
  certificate_status: string;
  label_activated_at?: string;
  collaboration_ready: boolean;
  collaboration_block_reason: string;
  stages: StageRecord[];
  assignments: Record<string, StageAssignment>;
}
interface StageAssignment {
  enterprise_id: string;
  enterprise_name: string;
  role_label: string;
  stage_label: string;
}
interface SupplyChainPartner {
  enterprise_id: string;
  enterprise_name: string;
  supply_chain_role: string;
  supply_chain_role_label: string;
}
const route = useRoute();
const router = useRouter();
const session = useSessionStore();
const views = [
  "overview",
  "upload",
  "intelligence",
  "collaboration",
  "batteries",
  "certificates",
  "blockchain",
] as const;
type View = (typeof views)[number];
const isManufacturer = computed(
  () =>
    session.user?.supply_chain_role === "battery_manufacturer" ||
    !session.user?.supply_chain_role,
);
const initialDefault = isManufacturer.value ? "overview" : "collaboration";
const initialView =
  typeof route.query.view === "string" &&
  views.includes(route.query.view as View)
    ? (route.query.view as View)
    : initialDefault;
const tab = ref<View>(initialView);
const pendingRequests = ref(0);
const busy = computed(() => pendingRequests.value > 0);
const error = ref("");
const toast = ref("");
const readStates = reactive<Record<string, string>>({});
const detailBattery = ref('');
const currentReadState = computed(() => readStates[tab.value] || 'idle');
const batteryPage = reactive<Page<Battery>>({
  items: [],
  page: 1,
  page_size: 15,
  total: 0,
});
const certPage = reactive<Page<Certificate>>({
  items: [],
  page: 1,
  page_size: 15,
  total: 0,
});
const dashboard = reactive<EnterpriseDashboard>({
  total_batteries: 0,
  avg_carbon_per_kwh: 0,
  approved_certificates: 0,
  pending_certificates: 0,
  available_passports: 0,
  approved_stage_records: 0,
  pending_stage_records: 0,
  rejected_stage_records: 0,
  stage_compliance_rate: 0,
  supply_chain_role: "battery_manufacturer",
  supply_chain_role_label: "动力电池制造商",
});
const passportPage = reactive<Page<Passport>>({
  items: [],
  page: 1,
  page_size: 15,
  total: 0,
});
const batterySearch = ref("");
const certSearch = ref("");
const certStatus = ref("");
const context = ref<ManufacturingContext | null>(null);
const selectedBattery = ref("");
const analysis = ref<Analysis | null>(null);
const deleteTarget = ref("");
const passportSearch = ref("");
const passportScope = ref("active");
const selectedPassport = ref("");
const partners = ref<SupplyChainPartner[]>([]);
const assignmentRoles = [
  { key: "material_supplier", label: "材料供应企业" },
  { key: "logistics_provider", label: "物流运输企业" },
  { key: "operating_enterprise", label: "运营维护企业" },
  { key: "second_life_enterprise", label: "梯次利用企业" },
  { key: "recycler", label: "回收再生企业" },
] as const;
const assignmentDraft = reactive<Record<string, string>>({});
const selectedPassportData = computed(() =>
  passportPage.items.find(
    (passport) => passport.battery_id === selectedPassport.value,
  ),
);
const stageForm = reactive({
  declared_carbon_kg: 120,
  evidence_reference: "",
  activity_note: "",
});
watch(
  selectedPassportData,
  (passport) => {
    const ownRecord = passport?.stages.find((stage) => stage.private_data);
    stageForm.declared_carbon_kg = ownRecord?.private_data?.declared_carbon_kg ?? 120;
    stageForm.evidence_reference = ownRecord?.private_data?.evidence_reference ?? "";
    stageForm.activity_note = String(ownRecord?.private_data?.activity_data?.note ?? "");
    for (const role of assignmentRoles)
      assignmentDraft[role.key] = passport?.assignments?.[role.key]?.enterprise_id ?? "";
  },
  { immediate: true },
);
function partnersFor(role: string) {
  return partners.value.filter((partner) => partner.supply_chain_role === role);
}
const form = reactive({
  battery_type: "NCM811",
  capacity_kwh: 70,
  valid_years: 6,
  lithium_carbonate: 35,
  cobalt_sulfate: 12,
  nickel_sulfate: 60,
  graphite_anode: 55,
  electrolyte: 20,
  aluminum_case: 25,
  electricity_kwh: 2600,
  raw_distance_km: 500,
  evidence_reference: "",
});
function show(message: string) {
  toast.value = message;
  window.setTimeout(() => (toast.value = ""), 3500);
}
function date(value?: string) {
  return value ? new Date(value).toLocaleDateString("zh-CN") : "—";
}
async function run(task: () => Promise<void>, fallback = "操作失败，请重试") {
  pendingRequests.value++;
  try {
    await task();
    return true;
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : fallback;
    return false;
  } finally {
    pendingRequests.value--;
  }
}
async function load(view: View, task: () => Promise<void>, fallback: string) {
  readStates[view] = 'loading';
  const success = await run(task, fallback);
  readStates[view] = success ? 'success' : 'error';
}
async function loadDashboard() {
  await load('overview', async () => {
    Object.assign(
      dashboard,
      (await api<EnterpriseDashboard>("/api/enterprise/dashboard")).data,
    );
  }, "总览加载失败");
}
async function loadBatteries(page = 1) {
  await load('batteries', async () => {
    Object.assign(
      batteryPage,
      (
        await api<Page<Battery>>(
          `/api/enterprise/batteries/paged?${query({ page, page_size: batteryPage.page_size, search: batterySearch.value })}`,
        )
      ).data,
    );
  }, "电池档案加载失败");
}
async function loadCertificates(page = 1) {
  await load('certificates', async () => {
    Object.assign(
      certPage,
      (
        await api<Page<Certificate>>(
          `/api/enterprise/certificates/paged?${query({ page, page_size: certPage.page_size, search: certSearch.value, status: certStatus.value })}`,
        )
      ).data,
    );
  }, "证书列表加载失败");
}
async function loadContext() {
  if (!isManufacturer.value) return;
  await load('intelligence', async () => {
    context.value = (
      await api<ManufacturingContext>("/api/enterprise/manufacturing/context")
    ).data;
  }, "制造上下文加载失败");
}
async function loadPassports(page = 1) {
  await load('collaboration', async () => {
    Object.assign(
      passportPage,
      (
        await api<Page<Passport>>(
          `/api/enterprise/passports?${query({ page, page_size: passportPage.page_size, search: passportSearch.value, scope: passportScope.value })}`,
        )
      ).data,
    );
    if (!passportPage.items.some((item) => item.battery_id === selectedPassport.value))
      selectedPassport.value = passportPage.items[0]?.battery_id || "";
  }, "协作护照加载失败");
}
async function loadPartners() {
  if (!isManufacturer.value) return;
  await run(async () => {
    partners.value = (
      await api<SupplyChainPartner[]>("/api/enterprise/supply-chain/partners")
    ).data;
  }, "合作企业目录加载失败");
}
async function saveAssignments() {
  if (!selectedPassport.value) return;
  const assignments = Object.fromEntries(
    assignmentRoles
      .map((role) => [role.key, assignmentDraft[role.key]])
      .filter(([, enterpriseId]) => Boolean(enterpriseId)),
  );
  if (Object.keys(assignments).length !== assignmentRoles.length) {
    error.value = "请为五个供应链阶段完整指定责任企业";
    return;
  }
  error.value = "";
  await run(async () => {
    await api(`/api/enterprise/passports/${encodeURIComponent(selectedPassport.value)}/assignments`, {
      method: "PUT",
      body: JSON.stringify({ assignments }),
    });
    show("护照责任企业配置已保存");
    await loadPassports(passportPage.page);
  }, "责任企业配置保存失败");
}
async function submitStage() {
  if (!selectedPassport.value) return;
  error.value = "";
  await run(async () => {
    await api("/api/enterprise/supply-chain/records", {
      method: "POST",
      body: JSON.stringify({
        battery_id: selectedPassport.value,
        declared_carbon_kg: stageForm.declared_carbon_kg,
        evidence_reference: stageForm.evidence_reference,
        activity_data: { note: stageForm.activity_note },
      }),
    });
    show("阶段声明已提交监管审核");
    await loadPassports(passportPage.page);
  }, "阶段声明提交失败");
}
async function activateLabel(batteryId: string) {
  error.value = "";
  await run(async () => {
    await api(
      `/api/enterprise/passports/${encodeURIComponent(batteryId)}/activate-label`,
      { method: "POST" },
    );
    show("二维码标识已激活，下游协作已开放");
    await loadCertificates(certPage.page);
  }, "标识激活失败");
}
async function analyze() {
  if (!selectedBattery.value) return;
  error.value = "";
  await run(async () => {
    analysis.value = (
      await api<Analysis>(
        `/api/enterprise/ai/analyze/${encodeURIComponent(selectedBattery.value)}`,
        { method: "POST" },
      )
    ).data;
  }, "分析失败");
}
async function upload() {
  error.value = "";
  await run(async () => {
    const result = await api<{ battery_id: string }>(
      "/api/enterprise/battery/upload",
      {
        method: "POST",
        body: JSON.stringify({
          battery_type: form.battery_type,
          capacity_kwh: String(form.capacity_kwh),
          valid_years: form.valid_years,
          materials: {
            lithium_carbonate: String(form.lithium_carbonate),
            cobalt_sulfate: String(form.cobalt_sulfate),
            nickel_sulfate: String(form.nickel_sulfate),
            graphite_anode: String(form.graphite_anode),
            electrolyte: String(form.electrolyte),
            aluminum_case: String(form.aluminum_case),
          },
          manufacturing: {
            electricity_kwh: String(form.electricity_kwh),
            direct_kg: "0",
          },
          transport: {
            raw_distance_km: String(form.raw_distance_km),
            raw_weight_t: "0.5",
          },
          evidence_reference: form.evidence_reference,
        }),
      },
    );
    show(`申报已提交：${result.data.battery_id}`);
    await Promise.all([loadBatteries(), loadCertificates(), loadDashboard()]);
    tab.value = "batteries";
  }, "提交失败");
}
async function removeBattery() {
  const id = deleteTarget.value;
  if (!id) return;
  error.value = "";
  await run(async () => {
    await api(`/api/enterprise/battery/${encodeURIComponent(id)}`, {
      method: "DELETE",
    });
    deleteTarget.value = "";
    show("电池记录已删除");
    await Promise.all([loadBatteries(batteryPage.page), loadDashboard()]);
  }, "删除失败");
}
async function downloadCertificate(id: number, batteryId: string) {
  const response = await fetch(`/api/certificate/download/${id}`, {
    credentials: "same-origin",
  });
  if (!response.ok) {
    show("证书下载失败");
    return;
  }
  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `${batteryId}.pdf`;
  link.click();
  URL.revokeObjectURL(url);
}
function viewCertificate(id: number) {
  window.open(`/api/certificate/view/${id}`, "_blank", "noopener,noreferrer");
}
async function downloadCertificateLabel(id: number, batteryId: string) {
  const response = await fetch(`/api/certificate/label/${id}`, { credentials: "same-origin" });
  if (!response.ok) { show("物理标签下载失败"); return; }
  const url = URL.createObjectURL(await response.blob());
  const link = document.createElement("a");
  link.href = url;
  link.download = `${batteryId}-label-9x5-reference.pdf`;
  link.click();
  URL.revokeObjectURL(url);
}
async function refresh() {
  error.value = "";
  if (tab.value === 'overview') await loadDashboard();
  if (tab.value === 'batteries') await loadBatteries(batteryPage.page);
  if (tab.value === 'certificates') await loadCertificates(certPage.page);
  if (tab.value === 'intelligence') { await loadBatteries(); await loadContext(); selectedBattery.value ||= batteryPage.items[0]?.battery_id || ''; }
  if (tab.value === 'collaboration') await Promise.all([loadPassports(passportPage.page), loadPartners()]);
}
watch(tab, (value) => {
  void router.replace({ query: { ...route.query, view: value } });
  detailBattery.value = '';
  void refresh();
});
watch(
  () => route.query.view,
  (value) => {
    if (
      typeof value === "string" &&
      views.includes(value as View) &&
      value !== tab.value
    )
      tab.value = value as View;
  },
);
onMounted(async () => {
  error.value = "";
  await refresh();
});
</script>
<template>
  <AppShell
    title="供应链碳数据工作台"
    :section="dashboard.supply_chain_role_label || '企业工作台'"
  >
    <div class="page-header">
      <div>
        <h2>
          {{
            isManufacturer
              ? "动力电池产品护照管理"
              : dashboard.supply_chain_role_label
          }}
        </h2>
        <p>
          {{
            isManufacturer
              ? "创建产品护照、完成制造核算并协同全生命周期企业。"
              : "处理流转到本企业阶段的电池护照任务。"
          }}
        </p>
      </div>
      <div class="page-actions">
        <button class="button" :disabled="busy" @click="refresh">
          <RefreshCw
            :class="{ spinning: busy }"
            aria-hidden="true"
          />刷新</button
        ><button
          v-if="isManufacturer"
          class="button primary"
          @click="tab = 'upload'"
        >
          <Plus aria-hidden="true" />新建护照
        </button>
      </div>
    </div>
    <div class="view-tabs" role="tablist" aria-label="企业工作视图">
      <button
        role="tab"
        :aria-selected="tab === 'overview'"
        :class="{ active: tab === 'overview' }"
        @click="tab = 'overview'"
      >
        业务总览</button
      ><button
        v-if="isManufacturer"
        role="tab"
        :aria-selected="tab === 'upload'"
        :class="{ active: tab === 'upload' }"
        @click="tab = 'upload'"
      >
        制造申报</button
      ><button
        v-if="isManufacturer"
        role="tab"
        :aria-selected="tab === 'intelligence'"
        :class="{ active: tab === 'intelligence' }"
        @click="tab = 'intelligence'"
      >
        智能控碳</button
      ><button
        role="tab"
        :aria-selected="tab === 'collaboration'"
        :class="{ active: tab === 'collaboration' }"
        @click="tab = 'collaboration'"
      >
        供应链协作</button
      ><button
        v-if="isManufacturer"
        role="tab"
        :aria-selected="tab === 'batteries'"
        :class="{ active: tab === 'batteries' }"
        @click="tab = 'batteries'"
      >
        电池护照</button
      ><button
        v-if="isManufacturer"
        role="tab"
        :aria-selected="tab === 'certificates'"
        :class="{ active: tab === 'certificates' }"
        @click="tab = 'certificates'"
      >
        证书管理
      </button>
      <button role="tab" :aria-selected="tab === 'blockchain'" :class="{ active: tab === 'blockchain' }" @click="tab = 'blockchain'">联盟链运行</button>
    </div>
    <div v-if="busy" class="loading-line"></div>
    <div v-if="error" class="auth-message error" role="alert">{{ error }}</div>
    <p v-if="!['upload', 'blockchain'].includes(tab) && ['idle', 'loading'].includes(currentReadState)" class="read-state" role="status">正在加载数据…</p>
    <ChainNetworkPanel v-if="tab === 'blockchain'" />
    <template v-if="currentReadState === 'success' || tab === 'upload'">
    <template v-if="tab === 'overview' && isManufacturer">
      <div class="stats-grid">
        <div class="stat-card">
          <span class="stat-label">电池档案</span>
          <div class="stat-value">{{ dashboard.total_batteries }}</div>
          <div class="stat-note">当前企业累计记录</div>
        </div>
        <div class="stat-card">
          <span class="stat-label">平均碳强度</span>
          <div class="stat-value">{{ dashboard.avg_carbon_per_kwh }}</div>
          <div class="stat-note">kgCO₂e/kWh · 全部档案</div>
        </div>
        <div class="stat-card">
          <span class="stat-label">已签发证书</span>
          <div class="stat-value">{{ dashboard.approved_certificates }}</div>
          <div class="stat-note">全部有效签发记录</div>
        </div>
        <div class="stat-card">
          <span class="stat-label">待审核申请</span>
          <div class="stat-value">{{ dashboard.pending_certificates }}</div>
          <div class="stat-note">全部待处理申请</div>
        </div>
      </div>
      <section class="panel">
        <div class="panel-header">
          <h3>六阶段碳护照</h3>
          <span class="muted">供应链协同数据框架</span>
        </div>
        <div class="panel-body">
          <div class="passport-rail">
            <div
              v-for="(s, i) in [
                '材料供应',
                '电池制造',
                '物流运输',
                '运营维护',
                '梯次利用',
                '回收再生',
              ]"
              :key="s"
              class="rail-stage"
              :class="i === 1 ? 'complete' : ''"
            >
              <strong>{{ s }}</strong
              ><span>{{ i === 1 ? "当前企业申报" : "等待供应链协同" }}</span>
            </div>
          </div>
          <p class="trace-note">
            当前版本支持制造企业创建产品主档和创世摘要；后续阶段由对应供应链主体按权限追加记录。
          </p>
        </div>
      </section>
    </template>
    <template v-if="tab === 'overview' && !isManufacturer"
      ><div class="stats-grid">
        <div class="stat-card">
          <span class="stat-label">供应链身份</span>
          <div class="stat-value compact-value">
            {{ dashboard.supply_chain_role_label }}
          </div>
          <div class="stat-note">由监管审核确认</div>
        </div>
        <div class="stat-card">
          <span class="stat-label">可协作护照</span>
          <div class="stat-value">{{ dashboard.available_passports }}</div>
          <div class="stat-note">已流转到当前阶段</div>
        </div>
        <div class="stat-card">
          <span class="stat-label">本企业声明</span>
          <div class="stat-value">
            {{ dashboard.approved_stage_records + dashboard.pending_stage_records + dashboard.rejected_stage_records }}
          </div>
          <div class="stat-note">当前列表范围</div>
        </div>
        <div class="stat-card">
          <span class="stat-label">待监管审核</span>
          <div class="stat-value">
            {{ dashboard.pending_stage_records }}
          </div>
          <div class="stat-note">阶段声明</div>
        </div>
      </div>
      <section class="panel">
        <div class="panel-header">
          <h3>当前阶段任务</h3>
          <span class="muted">只显示自身和上游非敏感信息</span>
        </div>
        <div class="panel-body">
          <p class="trace-note">
            进入“供应链协作”检索已流转到本企业阶段的电池护照，补充本阶段活动数据并提交监管审核。
          </p>
        </div>
      </section></template
    >
    <template v-if="tab === 'intelligence'">
      <section class="panel">
        <div class="panel-header">
          <h3><BrainCircuit />可解释控碳分析</h3>
          <span class="muted">模型 CC-EXPLAIN-2026.1</span>
        </div>
        <div class="panel-body">
          <div class="analysis-controls">
            <select v-model="selectedBattery">
              <option value="">选择电池档案</option>
              <option
                v-for="battery in batteryPage.items"
                :key="battery.battery_id"
                :value="battery.battery_id"
              >
                {{ battery.battery_id }} · {{ battery.type }}
              </option></select
            ><button
              class="button primary"
              :disabled="busy || !selectedBattery"
              @click="analyze"
            >
              <BrainCircuit />运行分析
            </button>
          </div>
          <div v-if="analysis" class="analysis-results">
            <div class="stats-grid">
              <div class="stat-card">
                <span class="stat-label">数据质量</span>
                <div class="stat-value">{{ analysis.quality_score }}</div>
                <div class="stat-note">满分 100</div>
              </div>
              <div class="stat-card">
                <span class="stat-label">预测碳强度</span>
                <div class="stat-value">
                  {{ analysis.predicted_carbon_per_kwh }}
                </div>
                <div class="stat-note">kgCO₂e/kWh</div>
              </div>
              <div class="stat-card">
                <span class="stat-label">减排潜力</span>
                <div class="stat-value">
                  {{ analysis.potential_reduction_pct }}%
                </div>
                <div class="stat-note">约束情景估计</div>
              </div>
              <div class="stat-card">
                <span class="stat-label">优化后强度</span>
                <div class="stat-value">
                  {{ analysis.recommended_scenario.optimized_carbon_per_kwh }}
                </div>
                <div class="stat-note">kgCO₂e/kWh</div>
              </div>
            </div>
            <div class="dashboard-grid">
              <div class="trust-status">
                <div
                  v-for="action in analysis.recommended_scenario.actions"
                  :key="action.lever"
                >
                  <Leaf /><span
                    ><strong>{{ action.lever }}</strong
                    ><small>调整 {{ action.change }}</small></span
                  ><b>-{{ action.estimated_reduction_pct }}%</b>
                </div>
              </div>
              <div>
                <h4>模型解释</h4>
                <p class="trace-note">
                  {{ analysis.explanation.method }}。当前值
                  {{ analysis.explanation.actual }}，同型号中位数
                  {{ analysis.explanation.peer_median }}，样本
                  {{ analysis.explanation.peer_count }} 个。
                </p>
                <div
                  v-if="analysis.anomaly_flags.length"
                  class="notice warning"
                >
                  <strong>数据提示</strong>
                  <p v-for="flag in analysis.anomaly_flags" :key="flag">
                    {{ flag }}
                  </p>
                </div>
                <div v-else class="notice success">未发现高优先级数据异常</div>
              </div>
            </div>
          </div>
        </div>
      </section>
      <section class="panel">
        <div class="panel-header">
          <h3><FactoryIcon />制造上下文</h3>
          <span class="muted">{{ context?.batches.length || 0 }} 个批次</span>
        </div>
        <div class="panel-body manufacturing-grid">
          <div>
            <span>工厂</span
            ><strong>{{ context?.factories[0]?.name || "—" }}</strong
            ><small
              >{{ context?.factories[0]?.location }} ·
              {{ context?.factories[0]?.grid_region }}</small
            >
          </div>
          <div>
            <span>产线</span
            ><strong>{{ context?.lines[0]?.name || "—" }}</strong
            ><small
              >{{ context?.lines[0]?.process_type }} ·
              {{ context?.lines[0]?.energy_intensity_kwh }} kWh 基线</small
            >
          </div>
          <div>
            <span>供应商</span
            ><strong>{{ context?.suppliers[0]?.name || "暂无供应商记录" }}</strong
            ><small v-if="context?.suppliers[0]"
              >{{ context.suppliers[0].material_category }} · 风险
              {{ context.suppliers[0].risk_level }}</small
            >
          </div>
        </div>
      </section>
    </template>
    <section v-if="tab === 'upload'" class="panel">
      <div class="panel-header">
        <h3>新建动力电池碳足迹申报</h3>
        <span class="muted">核算边界：摇篮到工厂大门</span>
      </div>
      <form class="panel-body" @submit.prevent="upload">
        <div class="stepper">
          <div class="step done"><span class="step-index">1</span>产品参数</div>
          <div class="step active">
            <span class="step-index">2</span>活动数据
          </div>
          <div class="step"><span class="step-index">3</span>核算与提交</div>
        </div>
        <h4 class="form-section-title">产品参数</h4>
        <div class="form-grid">
          <div class="field">
            <label>电池型号</label
            ><select v-model="form.battery_type">
              <option>NCM523</option>
              <option>NCM622</option>
              <option>NCM811</option>
              <option>LFP</option>
            </select>
          </div>
          <div class="field">
            <label>额定容量</label>
            <div class="unit-input">
              <input
                v-model.number="form.capacity_kwh"
                type="number"
                min="1"
                step="0.1"
                required
              /><span>kWh</span>
            </div>
          </div>
          <div class="field">
            <label>证书有效期</label>
            <div class="unit-input">
              <input
                v-model.number="form.valid_years"
                type="number"
                min="1"
                max="10"
                required
              /><span>年</span>
            </div>
          </div>
          <div class="field">
            <label for="manufacturing-evidence">核算证据编号</label>
            <input
              id="manufacturing-evidence"
              v-model.trim="form.evidence_reference"
              name="manufacturing_evidence_reference"
              placeholder="例如 MES-LOT-2026-001"
              autocomplete="off"
              required
            />
          </div>
        </div>
        <h4 class="form-section-title">关键材料投入</h4>
        <div class="form-grid">
          <div
            v-for="item in [
              { k: 'lithium_carbonate', n: '碳酸锂' },
              { k: 'cobalt_sulfate', n: '硫酸钴' },
              { k: 'nickel_sulfate', n: '硫酸镍' },
              { k: 'graphite_anode', n: '石墨负极' },
              { k: 'electrolyte', n: '电解液' },
              { k: 'aluminum_case', n: '铝壳体' },
            ]"
            :key="item.k"
            class="field"
          >
            <label>{{ item.n }}</label>
            <div class="unit-input">
              <input
                v-model.number="(form as any)[item.k]"
                type="number"
                min="0"
                step="0.1"
              /><span>kg</span>
            </div>
          </div>
        </div>
        <h4 class="form-section-title">制造与原材料入厂运输</h4>
        <div class="form-grid">
          <div class="field">
            <label>制造耗电</label>
            <div class="unit-input">
              <input
                v-model.number="form.electricity_kwh"
                type="number"
                min="0"
              /><span>kWh</span>
            </div>
          </div>
          <div class="field">
            <label>原材料运输距离</label>
            <div class="unit-input">
              <input
                v-model.number="form.raw_distance_km"
                type="number"
                min="0"
              /><span>km</span>
            </div>
          </div>
        </div>
        <div class="notice warning">
          签发资格独立于碳表现分档。平台依据 GB/T 24067-2024 核查边界、排放因子来源、活动数据和证据链；缺项记录仍进入监管队列，但默认拒绝签发。
        </div>
        <div class="form-actions">
          <button type="button" class="button" @click="tab = 'overview'">
            取消</button
          ><button class="button primary" :disabled="busy">
            <UploadCloud />创建护照并完成制造核算
          </button>
        </div>
      </form>
    </section>
    <section v-if="tab === 'batteries'" class="panel">
      <div class="toolbar">
        <div class="search-box">
          <Search aria-hidden="true" /><label
            class="sr-only"
            for="battery-search"
            >搜索电池编号</label
          ><input
            id="battery-search"
            v-model="batterySearch"
            name="battery_search"
            placeholder="搜索电池编号…"
            autocomplete="off"
            spellcheck="false"
            @keyup.enter="loadBatteries(1)"
          />
        </div>
        <button class="button" @click="loadBatteries(1)">查询</button
        ><span class="toolbar-count">共 {{ batteryPage.total }} 条</span>
      </div>
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>电池编号</th>
              <th>型号</th>
              <th>容量</th>
              <th>单位碳强度</th>
              <th>总碳排放</th>
              <th>等级</th>
              <th>证书</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="b in batteryPage.items" :key="b.battery_id">
              <td class="mono">{{ b.battery_id }}</td>
              <td>{{ b.type }}</td>
              <td>{{ b.capacity_kwh }} kWh</td>
              <td>{{ b.carbon_per_kwh }} kgCO₂e/kWh</td>
              <td>{{ b.total_carbon_kg }} kgCO₂e</td>
              <td><StatusBadge :value="b.grade" /></td>
              <td><StatusBadge :value="b.certificate_status ?? 'not_issued'" kind="certificate" /></td>
              <td>
                <button class="icon-button" title="查看电池详情与可信状态" :aria-label="`查看电池详情 ${b.battery_id}`" @click="detailBattery = b.battery_id"><Eye aria-hidden="true" /></button>
                <button
                  v-if="
                    !['approved', 'revoked', 'expired'].includes(
                      b.certificate_status || '',
                    )
                  "
                  class="icon-button danger"
                  aria-label="删除电池"
                  @click="deleteTarget = b.battery_id"
                >
                  <Trash2 aria-hidden="true" /></button
                ><span v-else class="muted">受保护</span>
              </td>
            </tr>
          </tbody>
        </table>
        <div v-if="!batteryPage.items.length" class="empty-state">
          <div>
            <BatteryCharging /><strong>暂无电池档案</strong
            ><span>创建首个碳足迹申报后将在此显示。</span>
          </div>
        </div>
      </div>
      <PaginationBar
        :page="batteryPage.page"
        :page-size="batteryPage.page_size"
        :total="batteryPage.total"
        @change="loadBatteries"
      />
    </section>
    <section v-if="tab === 'certificates'" class="panel">
      <div class="toolbar">
        <div class="search-box">
          <Search aria-hidden="true" /><label class="sr-only" for="certificate-search">搜索电池编号</label><input
            id="certificate-search"
            v-model="certSearch"
            name="certificate_search"
            placeholder="搜索电池编号…"
            autocomplete="off"
            @keyup.enter="loadCertificates(1)"
          />
        </div>
        <select v-model="certStatus" @change="loadCertificates(1)">
          <option value="">全部状态</option>
          <option value="pending">待审核</option>
          <option value="prepared">已准备，未送审</option>
          <option value="approved">已签发</option>
          <option value="rejected">已拒绝</option>
          <option value="revoked">已撤销</option></select
        ><span class="toolbar-count">共 {{ certPage.total }} 条</span>
      </div>
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>电池编号</th>
              <th>型号</th>
              <th>状态</th>
              <th>提交日期</th>
              <th>签发日期</th>
              <th>有效期至</th>
              <th>实物标识</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="c in certPage.items" :key="c.id">
              <td class="mono">{{ c.battery_id }}</td>
              <td>{{ c.battery_type }}</td>
              <td><StatusBadge :value="c.status" kind="certificate" /></td>
              <td>{{ date((c as any).created_at) }}</td>
              <td>{{ c.status === 'approved' ? date(c.issue_date) : '—' }}</td>
              <td>{{ c.status === 'approved' ? date(c.expiry_date) : '—' }}</td>
              <td>{{ c.status === 'approved' ? (c.label_activated_at ? '已激活流转' : '待安装二维码') : '未签发' }}</td>
              <td>
                <button
                  v-if="c.status === 'approved'"
                  class="button small"
                  @click="viewCertificate(c.id)"
                >
                  <Eye />在线查看</button
                ><button
                  v-if="c.status === 'approved'"
                  class="button small"
                  @click="downloadCertificate(c.id, c.battery_id)"
                >
                  <Download />下载证书</button
                ><button v-if="c.status === 'approved'" class="button small" @click="downloadCertificateLabel(c.id, c.battery_id)"><Download />标签 PDF</button><button v-if="c.status === 'approved' && !c.label_activated_at" class="button small primary" @click="activateLabel(c.battery_id)">激活流转</button><span v-if="c.status !== 'approved'" class="muted">—</span>
              </td>
            </tr>
          </tbody>
        </table>
        <div v-if="!certPage.items.length" class="empty-state">
          <div><FileCheck2 /><strong>暂无证书申请</strong></div>
        </div>
      </div>
      <PaginationBar
        :page="certPage.page"
        :page-size="certPage.page_size"
        :total="certPage.total"
        @change="loadCertificates"
      />
    </section>
    <div
      v-if="deleteTarget"
      class="dialog-backdrop"
      @click.self="deleteTarget = ''"
      @keydown.esc="deleteTarget = ''"
      tabindex="-1"
    >
      <section
        class="dialog"
        role="alertdialog"
        aria-modal="true"
        aria-labelledby="delete-title"
      >
        <div class="dialog-header">
          <h3 id="delete-title">删除未签发电池档案</h3>
        </div>
        <div class="dialog-body">
          <p>
            将删除
            <span class="mono">{{ deleteTarget }}</span>
            及其待审核申请和未确认留痕。此操作不可撤销。
          </p>
        </div>
        <div class="dialog-actions">
          <button class="button" @click="deleteTarget = ''">取消</button
          ><button
            class="button danger"
            :disabled="busy"
            @click="removeBattery"
          >
            确认删除
          </button>
        </div>
      </section>
    </div>
    <section v-if="tab === 'collaboration'" class="panel">
      <div class="panel-header">
        <h3>产品护照协作流</h3>
        <span class="muted"
          >{{ dashboard.supply_chain_role_label }} · 只向上追溯</span
        >
      </div>
      <div class="panel-body">
        <div class="toolbar">
          <div class="search-box">
            <Search aria-hidden="true" /><label
              class="sr-only"
              for="passport-search"
              >搜索电池护照</label
            ><input
              id="passport-search"
              v-model="passportSearch"
              name="passport_search"
              placeholder="输入电池编号…"
              autocomplete="off"
              spellcheck="false"
              @keyup.enter="loadPassports(1)"
            />
          </div>
          <button class="button" @click="loadPassports(1)">检索护照</button
          ><select
            v-if="!isManufacturer"
            v-model="passportScope"
            aria-label="协作任务范围"
            @change="loadPassports(1)"
          >
            <option value="active">待处理</option>
            <option value="history">已完成</option>
            <option value="all">全部护照</option>
          </select
          ><span class="toolbar-count">共 {{ passportPage.total }} 项</span>
        </div>
        <div class="passport-collaboration-list">
          <article
            v-for="passport in passportPage.items"
            :key="passport.battery_id"
            class="collaboration-row"
            :class="{ selected: selectedPassport === passport.battery_id }"
            role="button"
            tabindex="0"
            @click="selectedPassport = passport.battery_id"
            @keydown.enter="selectedPassport = passport.battery_id"
            @keydown.space.prevent="selectedPassport = passport.battery_id"
          >
            <div>
              <strong class="mono">{{ passport.battery_id }}</strong
              ><span
                >{{ passport.type }} · {{ passport.capacity_kwh }} kWh</span
              >
            </div>
            <div>
              <StatusBadge :value="passport.grade" /><StatusBadge
                :value="passport.compliance"
              />
            </div>
            <div class="stage-chips">
              <span v-for="stage in passport.stages" :key="stage.id"
                ><b>{{ stage.stage_label }}</b
                ><StatusBadge :value="stage.status === 'approved' ? 'review_approved' : stage.status"
              /></span>
            </div>
            <small v-if="!passport.collaboration_ready" class="warning-text">{{
              passport.collaboration_block_reason
            }}</small>
          </article>
        </div>
        <PaginationBar
          :page="passportPage.page"
          :page-size="passportPage.page_size"
          :total="passportPage.total"
          @change="loadPassports"
        />
        <form
          v-if="!isManufacturer && selectedPassport"
          class="stage-declaration"
          @submit.prevent="submitStage"
        >
          <div class="panel-header">
            <h3>{{ selectedPassportData?.collaboration_ready ? "提交本阶段声明" : "本阶段处理状态" }}</h3>
            <span class="mono">{{ selectedPassport }}</span>
          </div>
          <div class="form-grid">
            <div class="field">
              <label for="stage-carbon">本阶段核算量</label>
              <div class="unit-input">
                <input
                  id="stage-carbon"
                  v-model.number="stageForm.declared_carbon_kg"
                  name="declared_carbon_kg"
                  type="number"
                  min="0.01"
                  step="0.01"
                  required
                  :disabled="!selectedPassportData?.collaboration_ready"
                /><span>kgCO₂e</span>
              </div>
            </div>
            <div class="field">
              <label for="evidence-reference">证据编号</label
              ><input
                id="evidence-reference"
                v-model="stageForm.evidence_reference"
                name="evidence_reference"
                placeholder="例如 ERP-LOT-2026-001…"
                autocomplete="off"
                :disabled="!selectedPassportData?.collaboration_ready"
              />
            </div>
            <div class="field">
              <label for="activity-note">活动数据说明</label
              ><input
                id="activity-note"
                v-model="stageForm.activity_note"
                name="activity_note"
                placeholder="填写本阶段数据来源…"
                autocomplete="off"
                :disabled="!selectedPassportData?.collaboration_ready"
              />
            </div>
          </div>
          <div class="notice">
            具体核算量和活动数据仅本企业可见；上游非敏感信息按流转顺序开放，监管和公众不接收具体数值。
          </div>
          <div
            v-if="selectedPassportData && !selectedPassportData.collaboration_ready"
            class="notice warning-text"
            role="status"
          >
            {{ selectedPassportData.collaboration_block_reason }}
          </div>
          <div class="form-actions">
            <button
              class="button primary"
              :disabled="busy || !selectedPassportData?.collaboration_ready"
            >
              提交监管审核
            </button>
          </div>
        </form>
      </div>
    </section>
    <section
      v-if="tab === 'collaboration' && isManufacturer && selectedPassport"
      class="panel"
    >
      <div class="panel-header">
        <div>
          <h3>责任企业指派</h3>
          <span class="muted mono">{{ selectedPassport }}</span>
        </div>
        <span class="muted">企业通过监管审核后进入可选目录</span>
      </div>
      <div class="panel-body">
        <div class="form-grid assignment-grid">
          <div v-for="role in assignmentRoles" :key="role.key" class="field">
            <label :for="`assignment-${role.key}`">{{ role.label }}</label>
            <select
              :id="`assignment-${role.key}`"
              v-model="assignmentDraft[role.key]"
              :name="`assignment_${role.key}`"
            >
              <option value="">请选择责任企业</option>
              <option
                v-for="partner in partnersFor(role.key)"
                :key="partner.enterprise_id"
                :value="partner.enterprise_id"
              >
                {{ partner.enterprise_name }} · {{ partner.enterprise_id }}
              </option>
            </select>
          </div>
        </div>
        <div class="notice">
          指派决定每个阶段唯一可提交主体。阶段声明一旦产生，该阶段责任企业即被冻结，避免中途换绑和冒名补录。
        </div>
        <div class="form-actions">
          <button class="button primary" :disabled="busy" @click="saveAssignments">
            保存责任企业配置
          </button>
        </div>
      </div>
    </section>
    <div
      v-if="tab === 'collaboration' && isManufacturer && selectedPassport"
      class="notice label-activation"
    >
      <div>
        <strong>{{
          selectedPassportData?.certificate_status === 'approved' && selectedPassportData?.label_activated_at
            ? "实物二维码标识已激活"
            : "实物二维码流转门禁"
        }}</strong>
        <p>
          {{
            selectedPassportData?.certificate_status === 'approved' && selectedPassportData?.label_activated_at
              ? `激活日期：${date(selectedPassportData.label_activated_at)}，下游协作已开放。`
              : "监管签发后，下载证书并将二维码标识安装到电池，再确认激活下游协作。"
          }}
        </p>
      </div>
      <button
        class="button primary"
        :disabled="
          busy ||
          !!selectedPassportData?.label_activated_at ||
          selectedPassportData?.certificate_status !== 'approved'
        "
        @click="activateLabel(selectedPassport)"
      >
        {{
          selectedPassportData?.certificate_status === 'approved' && selectedPassportData?.label_activated_at
            ? "标识已激活"
            : "确认标识已安装并激活"
        }}
      </button>
    </div>
    </template>
    <BatteryTrustPanel v-if="detailBattery" :battery-id="detailBattery" @close="detailBattery = ''" />
    <div v-if="toast" class="toast success" role="status" aria-live="polite">
      {{ toast }}
    </div>
  </AppShell>
</template>
