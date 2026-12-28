<script setup lang="ts">
import { computed, defineAsyncComponent, onMounted, reactive, ref, watch } from "vue";
import { useRoute, useRouter } from "vue-router";
import {
  Activity,
  Blocks,
  Building2,
  Check,
  ClipboardCheck,
  Database,
  ExternalLink,
  Map,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  X,
} from "lucide-vue-next";
import AppShell from "../components/AppShell.vue";
const EarthChinaMap = defineAsyncComponent(() => import("../components/map/EarthChinaMap.vue"));
import PaginationBar from "../components/PaginationBar.vue";
import StatusBadge from "../components/StatusBadge.vue";
import BatteryTrustPanel from '../components/BatteryTrustPanel.vue';
import { api, ApiError, query } from "../api";
import { signRegulatorChallenge } from "../security-key";
import { useSessionStore } from "../stores/session";
interface Dashboard {
  total_batteries: number;
  total_enterprises: number;
  total_hash_records: number;
  approved_certificates: number;
  compliance_rate: number;
  green_grade_distribution: Record<string, number>;
  battery_type_distribution: Record<string, number>;
  supply_chain_role_distribution: Record<string, number>;
  regional_distribution: Record<string, number>;
}
interface PendingEnterprise {
  id: number;
  username: string;
  enterprise_name: string;
  contact_email: string;
  supply_chain_role: string;
  supply_chain_role_label: string;
  created_at: string;
}
interface Certificate {
  id: number;
  enterprise_id: string;
  enterprise_name?: string;
  battery_id: string;
  battery_type: string;
  status: string;
  compliance?: string;
  green_grade?: string;
  created_at?: string;
  issue_date?: string;
  expiry_date?: string;
  label_activated_at?: string;
  upstream_ready?: boolean;
  review_comment?: string;
  rule_conformity?: {
    is_conforming: boolean;
    reasons: string[];
    standards_basis: string[];
  };
}
interface Battery {
  battery_id: string;
  enterprise_id: string;
  type: string;
  capacity_kwh: number;
  grade: string;
  compliance: string;
  certificate_id?: string;
  created_at?: string;
}
interface StageRecord {
  id: string;
  battery_id: string;
  stage_label: string;
  organization_name: string;
  grade: string;
  compliance: string;
  status: string;
  created_at?: string;
  reviewed_at?: string;
}
interface PassportWorkflow {
  battery_id: string;
  passport_created_at?: string;
  certificate_submitted_at?: string;
  certificate_status: string;
  certificate_reviewed_at?: string;
  certificate_issued_at?: string;
  label_activated_at?: string;
  stages: StageRecord[];
}
interface Page<T> {
  items: T[];
  page: number;
  page_size: number;
  total: number;
}
interface ChainNetwork {
  health: string;
  rpc_node_count: number;
  healthy_node_count: number;
  code_node_count: number;
  quorum_required: number;
  connected: boolean;
  chain_id: number | null;
  expected_chain_id: number;
  latest_block: number | null;
  peer_count: number;
  validator_count: number;
  contract_address: string | null;
  contract_deployed: boolean;
  mode: string;
}
interface ChainTransaction {
  package_id: string;
  subject_id: string;
  receipt_status: number | null;
  submitted_at: string | null;
  tx_hash: string;
  event_type: string;
  aggregate_id: string;
  status: string;
  block_number: number | null;
  gas_used: number | null;
  confirmed_at: string | null;
}
interface FailedChainEvent {
  id: string;
  event_type: string;
  aggregate_id: string;
  status: string;
  attempts: number;
  last_error: string | null;
  created_at: string | null;
}
interface ChainOperations {
  network: ChainNetwork;
  summary: {
    outbox: Record<string, number>;
    confirmed_transactions: number;
    matched_reconciliations: number;
    mismatched_reconciliations: number;
  };
  transactions: ChainTransaction[];
  failed_events: FailedChainEvent[];
}
interface RegulatorAccount {
  id: number;
  username: string;
  display_name: string;
  operator_name: string;
  operator_id: string;
  institution: string;
  regulator_scope: string;
  active: boolean;
  mfa_enabled: boolean;
  created_at?: string;
}
interface ManagedEnterprise {
  username: string;
  enterprise_id: string;
  enterprise_name: string;
  supply_chain_role: string;
  supply_chain_role_label: string;
  stage: string;
  battery_count: number;
  approved: boolean;
  active: boolean;
  demo_password?: string | null;
}
interface SecurityKeyChallenge {
  challenge_id: string;
  challenge: string;
  key_fingerprint: string;
  expires_in: number;
}
interface PublicFactor {
  id: number;
  material: string;
  factor: number;
  unit: string;
  category: string;
  version: string;
  source_title?: string;
  source_url?: string;
  geography?: string;
  reference_year?: string;
  boundary?: string;
  quality_level?: string;
  license_note?: string;
  citation?: string;
}
const emptyNetwork: ChainNetwork = {
  health: 'unknown', rpc_node_count: 0, healthy_node_count: 0, code_node_count: 0, quorum_required: 0,
  connected: false,
  chain_id: null,
  expected_chain_id: 20261012,
  latest_block: null,
  peer_count: 0,
  validator_count: 0,
  contract_address: null,
  contract_deployed: false,
  mode: "not-connected",
};
const route = useRoute();
const router = useRouter();
const session = useSessionStore();
const views = [
  "dashboard",
  "map",
  "blockchain",
  "enterprises",
  "enterprise-management",
  "reviews",
  "workflow",
  "batteries",
  "certificates",
  "accounts",
  "factors",
] as const;
type View = (typeof views)[number];
const hasPermission = (permission: string) =>
  Boolean(session.user?.permissions?.includes(permission));
const canAuditEnterprise = computed(() => hasPermission("enterprise:audit"));
const canAuditCertificate = computed(() => hasPermission("certificate:audit"));
const canAuditLifecycle = computed(() => hasPermission("lifecycle:audit"));
const canOperateBlockchain = computed(() => hasPermission("blockchain:operate"));
const canManageRegulators = computed(() => hasPermission("regulator:manage"));
const canManageFactors = computed(() => hasPermission("system:admin"));
const canManageEnterprises = computed(() => hasPermission("system:admin"));
function canAccessView(view: View) {
  if (view === "enterprises") return canAuditEnterprise.value;
  if (view === "enterprise-management") return canManageEnterprises.value;
  if (view === "reviews" || view === "certificates") return canAuditCertificate.value;
  if (view === "workflow") return canAuditLifecycle.value;
  if (view === "accounts") return canManageRegulators.value;
  if (view === "factors") return canManageFactors.value;
  return true;
}
const initialView =
  typeof route.query.view === "string" &&
  views.includes(route.query.view as View) &&
  canAccessView(route.query.view as View)
    ? (route.query.view as View)
    : "dashboard";
const tab = ref<View>(initialView);
const pendingRequests = ref(0);
const busy = computed(() => pendingRequests.value > 0);
const dashboardLoaded = ref(false);
const error = ref("");
const toast = ref("");
const readStates = reactive<Record<string, string>>({});
const detailBattery = ref('');
const currentReadState = computed(() => readStates[tab.value] || 'idle');
const chainDisplayState = computed(() => readStates.blockchain === 'success' ? chain.network.health : readStates.blockchain === 'error' ? 'error' : 'loading');
const dashboard = reactive<Dashboard>({
  total_batteries: 0,
  total_enterprises: 0,
  total_hash_records: 0,
  approved_certificates: 0,
  compliance_rate: 0,
  green_grade_distribution: {},
  battery_type_distribution: {},
  supply_chain_role_distribution: {},
  regional_distribution: {},
});
const mapRegionCounts = computed(() => {
  return dashboard.regional_distribution;
});
const enterprises = ref<PendingEnterprise[]>([]);
const managedEnterprises = ref<ManagedEnterprise[]>([]);
const pending = ref<Certificate[]>([]);
const rejectedCertificates = ref<Certificate[]>([]);
const reviewQueue = ref<"pending" | "rejected">("pending");
const batteries = reactive<Page<Battery>>({
  items: [],
  page: 1,
  page_size: 15,
  total: 0,
});
const certificates = reactive<Page<Certificate>>({
  items: [],
  page: 1,
  page_size: 15,
  total: 0,
});
const chain = reactive<ChainOperations>({
  network: { ...emptyNetwork },
  summary: {
    outbox: {},
    confirmed_transactions: 0,
    matched_reconciliations: 0,
    mismatched_reconciliations: 0,
  },
  transactions: [],
  failed_events: [],
});
const blockchainLoaded = ref(false);
const stageRecords = ref<StageRecord[]>([]);
const regulatorAccounts = ref<RegulatorAccount[]>([]);
const publicFactors = ref<PublicFactor[]>([]);
const workflowDetail = ref<PassportWorkflow | null>(null);
const search = ref("");
const certificateStatus = ref("");
const review = reactive({
  open: false,
  id: 0,
  battery_id: "",
  action: "approve" as "approve" | "reject",
  comment: "",
});
const accountForm = reactive({
  operator_id: "",
  operator_name: "",
  institution: "",
  password: "",
  regulator_scope: "certificate_auditor",
});
const enterpriseEdit = reactive({
  open: false,
  enterprise_id: "",
  name: "",
  supply_chain_role: "",
});
function date(v?: string) {
  return v ? new Date(v).toLocaleDateString("zh-CN") : "—";
}
const conformityReasonLabels: Record<string, string> = {
  methodology_version_not_applicable: "核算方法版本不适用",
  methodology_basis_missing: "核算依据缺失",
  accounting_boundary_not_applicable: "核算边界不适用",
  emission_factor_provenance_missing: "排放因子来源或快照缺失",
  evidence_reference_missing: "可追溯凭证缺失",
  required_activity_data_missing: "必填活动数据缺失",
  rated_capacity_invalid: "额定容量无效",
  carbon_footprint_invalid: "碳足迹结果无效",
  carbon_intensity_invalid: "碳强度结果无效",
};
function conformityReasonSummary(certificate: Certificate) {
  const reasons = certificate.rule_conformity?.reasons || [];
  return reasons.length
    ? reasons.map(reason => conformityReasonLabels[reason] || reason).join("；")
    : "—";
}
function show(v: string) {
  toast.value = v;
  setTimeout(() => (toast.value = ""), 3500);
}
function shortHash(v?: string | null) {
  return v && v.length > 20 ? `${v.slice(0, 10)}…${v.slice(-8)}` : v || "—";
}
async function run(task: () => Promise<void>) {
  pendingRequests.value++;
  try {
    await task();
    return true;
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : "操作失败，请重试";
    return false;
  } finally {
    pendingRequests.value--;
  }
}
async function load(view: View, task: () => Promise<void>) {
  readStates[view] = 'loading';
  const success = await run(task);
  readStates[view] = success ? 'success' : 'error';
}
async function loadDashboard(view: View = 'dashboard') {
  await load(view, async () => {
    const response = await api<Dashboard>("/api/dashboard");
    Object.assign(dashboard, response.data);
    dashboardLoaded.value = true;
  });
}
async function loadEnterprises() {
  if (!canAuditEnterprise.value) return;
  await load('enterprises', async () => {
    enterprises.value = (
      await api<PendingEnterprise[]>("/api/regulator/pending-enterprises")
    ).data;
  });
}
async function loadManagedEnterprises() {
  if (!canManageEnterprises.value) return;
  await load('enterprise-management', async () => {
    managedEnterprises.value = (await api<ManagedEnterprise[]>("/api/regulator/enterprises")).data;
  });
}
async function loadPending() {
  if (!canAuditCertificate.value) return;
  await load('reviews', async () => {
    const [pendingResponse, rejectedResponse] = await Promise.all([
      api<Certificate[]>("/api/regulator/pending-certificates"),
      api<Certificate[]>("/api/regulator/rejected-certificates"),
    ]);
    pending.value = pendingResponse.data;
    rejectedCertificates.value = rejectedResponse.data;
  });
}
async function loadBatteries(page = 1) {
  await load('batteries', async () => {
    Object.assign(
      batteries,
      (
        await api<Page<Battery>>(
          `/api/regulator/batteries?${query({ page, page_size: batteries.page_size, search: search.value })}`,
        )
      ).data,
    );
  });
}
async function loadCertificates(page = 1) {
  if (!canAuditCertificate.value) return;
  await load('certificates', async () => {
    Object.assign(
      certificates,
      (
        await api<Page<Certificate>>(
          `/api/regulator/certificates?${query({ page, page_size: certificates.page_size, search: search.value, status: certificateStatus.value })}`,
        )
      ).data,
    );
  });
}
async function loadBlockchain() {
  blockchainLoaded.value = false;
  await load('blockchain', async () => {
    Object.assign(
      chain,
      (await api<ChainOperations>("/api/regulator/blockchain/operations")).data,
    );
    blockchainLoaded.value = true;
  });
}
async function loadStageRecords() {
  if (!canAuditLifecycle.value) return;
  await load('workflow', async () => {
    stageRecords.value = (
      await api<StageRecord[]>("/api/regulator/supply-chain/records")
    ).data;
  });
}
async function loadRegulatorAccounts() {
  if (!canManageRegulators.value) return;
  await load('accounts', async () => {
    regulatorAccounts.value = (
      await api<RegulatorAccount[]>("/api/regulator/accounts")
    ).data;
  });
}
async function loadPublicFactors() {
  if (!canManageFactors.value) return;
  await load('factors', async () => {
    publicFactors.value = (
      await api<PublicFactor[]>("/api/regulator/public-factor-catalog")
    ).data;
  });
}
async function openWorkflow(batteryId: string) {
  await run(async () => {
    workflowDetail.value = (
      await api<PassportWorkflow>(
        `/api/regulator/passports/${encodeURIComponent(batteryId)}/workflow`,
      )
    ).data;
  });
}
async function auditStage(record: StageRecord, action: "approve" | "reject") {
  await run(async () => {
    await api(`/api/regulator/supply-chain/records/${record.id}/audit`, {
      method: "POST",
      body: JSON.stringify({ action, comment: "监管流程核验" }),
    });
    show(action === "approve" ? "阶段声明已通过" : "阶段声明已拒绝");
    await loadStageRecords();
  });
}
async function retryChainEvent(id: string) {
  await run(async () => {
    await api(
      `/api/regulator/blockchain/outbox/${encodeURIComponent(id)}/retry`,
      { method: "POST" },
    );
    show("链上事件已重新入队");
    await loadBlockchain();
  });
}
async function decideEnterprise(id: number, action: "approve" | "reject") {
  if (
    action === "reject" &&
    !confirm("确认拒绝该企业接入申请？申请账号将被删除。")
  )
    return;
  await run(async () => {
    await api(`/api/regulator/approve-enterprise/${id}?action=${action}`, {
      method: "POST",
    });
    show(action === "approve" ? "企业接入已批准" : "企业申请已拒绝");
    await loadEnterprises();
  });
}
function openEnterpriseEdit(enterprise: ManagedEnterprise) {
  Object.assign(enterpriseEdit, {
    open: true,
    enterprise_id: enterprise.enterprise_id,
    name: enterprise.enterprise_name,
    supply_chain_role: enterprise.supply_chain_role,
  });
}
async function saveEnterprise() {
  await run(async () => {
    await api(`/api/regulator/enterprise/${encodeURIComponent(enterpriseEdit.enterprise_id)}`, {
      method: "PUT",
      body: JSON.stringify({ name: enterpriseEdit.name, supply_chain_role: enterpriseEdit.supply_chain_role }),
    });
    enterpriseEdit.open = false;
    show("企业资料已更新");
    await loadManagedEnterprises();
  });
}
async function setEnterpriseStatus(enterprise: ManagedEnterprise, active: boolean) {
  await run(async () => {
    await api(`/api/regulator/enterprise/${encodeURIComponent(enterprise.enterprise_id)}/status`, {
      method: "PUT", body: JSON.stringify({ active }),
    });
    show(active ? "企业账号已启用" : "企业账号已停用");
    await loadManagedEnterprises();
  });
}
function openReview(c: Certificate, action: "approve" | "reject") {
  Object.assign(review, {
    open: true,
    id: c.id,
    battery_id: c.battery_id,
    action,
    comment: "",
  });
}
async function submitReview() {
  await run(async () => {
    await api("/api/regulator/audit-certificate", {
      method: "POST",
      body: JSON.stringify({
        request_id: review.id,
        action: review.action,
        comment: review.comment,
      }),
    });
    review.open = false;
    show(review.action === "approve" ? "证书已签发" : "申请已拒绝");
    await Promise.all([loadPending(), loadDashboard()]);
  });
}
async function revoke(c: Certificate) {
  if (!confirm(`确认撤销 ${c.battery_id} 的证书？公开验真将立即显示撤销状态。`))
    return;
  await run(async () => {
    await api(`/api/regulator/revoke-certificate/${c.id}`, { method: "POST" });
    show("证书已撤销");
    await loadCertificates(certificates.page);
  });
}
async function withRegulatorKey(
  operation: "regulator_account_create" | "regulator_account_status",
  request: (headers: HeadersInit) => Promise<unknown>,
) {
  if (!session.user) throw new Error("登录状态已失效");
  if (session.user.regulator_auth_demo_bypass) {
    await request({});
    return;
  }
  const challenge = (await api<SecurityKeyChallenge>(
    "/api/auth/security-keys/operation-challenge",
    { method: "POST", body: JSON.stringify({ operation }) },
  )).data;
  const signature = await signRegulatorChallenge(
    session.user.id, challenge.key_fingerprint, challenge.challenge,
  );
  await request({
    "X-CarbonChain-Key-Challenge": challenge.challenge_id,
    "X-CarbonChain-Key-Signature": signature,
  });
}
async function createRegulatorAccount() {
  await run(async () => {
    await withRegulatorKey("regulator_account_create", headers => api("/api/regulator/accounts", {
      method: "POST", headers,
      body: JSON.stringify(accountForm),
    }));
    Object.assign(accountForm, {
      operator_id: "",
      operator_name: "",
      institution: "",
      password: "",
      regulator_scope: "certificate_auditor",
    });
    show("监管账号已创建");
    await loadRegulatorAccounts();
  });
}
async function setRegulatorAccountStatus(account: RegulatorAccount, active: boolean) {
  await run(async () => {
    await withRegulatorKey("regulator_account_status", headers =>
      api(`/api/regulator/accounts/${account.id}/status`, {
        method: "PUT", headers, body: JSON.stringify({ active }),
      }),
    );
    show(active ? "监管账号已启用" : "监管账号已停用");
    await loadRegulatorAccounts();
  });
}
async function refresh() {
  error.value = "";
  if (tab.value === "dashboard") { void loadBlockchain(); await loadDashboard(); }
  if (tab.value === "map") await loadDashboard('map');
  if (tab.value === "blockchain") await loadBlockchain();
  if (tab.value === "enterprises") await loadEnterprises();
  if (tab.value === "enterprise-management") await loadManagedEnterprises();
  if (tab.value === "reviews") await loadPending();
  if (tab.value === "workflow") await loadStageRecords();
  if (tab.value === "batteries") await loadBatteries(batteries.page);
  if (tab.value === "certificates") await loadCertificates(certificates.page);
  if (tab.value === "accounts") await loadRegulatorAccounts();
  if (tab.value === "factors") await loadPublicFactors();
}
watch(tab, (value) => {
  if (!canAccessView(value)) {
    tab.value = "dashboard";
    return;
  }
  search.value = "";
  detailBattery.value = '';
  void router.replace({ query: { view: value } });
  void refresh();
});
watch(
  () => route.query.view,
  (value) => {
    if (
      typeof value === "string" &&
      views.includes(value as View) &&
      canAccessView(value as View) &&
      value !== tab.value
    )
      tab.value = value as View;
  },
);
onMounted(() => {
  error.value = "";
  // First paint needs only the selected dashboard. Other regulated datasets
  // are requested when their tab is opened, so a slow non-visible module
  // cannot hold the whole workbench in its loading state.
  return refresh();
});
</script>
<template>
  <AppShell title="监管治理工作台" section="监管工作台">
    <div class="page-header">
      <div>
        <h2>供应链碳数据监管</h2>
        <p>集中处理企业准入、证书签发与合规核查事项。</p>
      </div>
      <div class="page-actions">
        <button class="button primary" @click="router.push('/regulator-map')">
          <Map aria-hidden="true" />打开全屏地图
        </button>
        <button class="button" :disabled="busy" @click="refresh">
          <RefreshCw :class="{ spinning: busy }" aria-hidden="true" />刷新数据
        </button>
      </div>
    </div>
    <div class="view-tabs" role="tablist" aria-label="监管工作视图">
      <button
        role="tab"
        :aria-selected="tab === 'dashboard'"
        :class="{ active: tab === 'dashboard' }"
        @click="tab = 'dashboard'"
      >
        监管总览</button
      ><button
        role="tab"
        :aria-selected="tab === 'map'"
        :class="{ active: tab === 'map' }"
        @click="router.push('/regulator-map')"
      >
        产业链地图
      </button
      ><button
        role="tab"
        :aria-selected="tab === 'blockchain'"
        :class="{ active: tab === 'blockchain' }"
        @click="tab = 'blockchain'"
      >
        联盟链运行</button
      ><button
        v-if="canAuditEnterprise"
        role="tab"
        :aria-selected="tab === 'enterprises'"
        :class="{ active: tab === 'enterprises' }"
        @click="tab = 'enterprises'"
      >
        企业准入
        <span v-if="enterprises.length" class="count-badge">{{
          enterprises.length
        }}</span></button
      ><button
        v-if="canAuditCertificate"
        role="tab"
        :aria-selected="tab === 'reviews'"
        :class="{ active: tab === 'reviews' }"
        @click="tab = 'reviews'"
      >
        证书审核
        <span v-if="pending.length" class="count-badge">{{
          pending.length
        }}</span></button
      ><button
        v-if="canManageEnterprises"
        role="tab"
        :aria-selected="tab === 'enterprise-management'"
        :class="{ active: tab === 'enterprise-management' }"
        @click="tab = 'enterprise-management'"
      >
        企业管理
      </button
      ><button
        v-if="canAuditLifecycle"
        role="tab"
        :aria-selected="tab === 'workflow'"
        :class="{ active: tab === 'workflow' }"
        @click="tab = 'workflow'"
      >
        流程监管
        <span
          v-if="stageRecords.filter((item) => item.status === 'pending').length"
          class="count-badge"
          >{{
            stageRecords.filter((item) => item.status === "pending").length
          }}</span
        ></button
      ><button
        role="tab"
        :aria-selected="tab === 'batteries'"
        :class="{ active: tab === 'batteries' }"
        @click="tab = 'batteries'"
      >
        电池档案</button
      ><button
        v-if="canAuditCertificate"
        role="tab"
        :aria-selected="tab === 'certificates'"
        :class="{ active: tab === 'certificates' }"
        @click="tab = 'certificates'"
      >
        证书台账
      </button><button
        v-if="canManageRegulators"
        role="tab"
        :aria-selected="tab === 'accounts'"
        :class="{ active: tab === 'accounts' }"
        @click="tab = 'accounts'"
      >
        监管账号
      </button><button
        v-if="canManageFactors"
        role="tab"
        :aria-selected="tab === 'factors'"
        :class="{ active: tab === 'factors' }"
        @click="tab = 'factors'"
      >
        Public factors
      </button>
    </div>
    <div v-if="busy" class="loading-line"></div>
    <p v-if="['idle', 'loading'].includes(currentReadState)" class="read-state" role="status">正在加载数据…</p>
    <div v-if="error" class="auth-message error" role="alert">{{ error }}</div>
    <template v-if="currentReadState === 'success'">
    <template v-if="tab === 'dashboard'"
      ><div class="stats-grid">
        <div class="stat-card">
          <span class="stat-label">电池产品档案</span>
          <div class="stat-value">{{ dashboard.total_batteries }}</div>
          <div class="stat-note">全平台累计</div>
        </div>
        <div class="stat-card">
          <span class="stat-label">已准入企业</span>
          <div class="stat-value">{{ dashboard.total_enterprises }}</div>
          <div class="stat-note">供应链参与主体</div>
        </div>
        <div class="stat-card">
          <span class="stat-label">证书规则符合率</span>
          <div class="stat-value">{{ dashboard.compliance_rate }}%</div>
          <div class="stat-note">基于证书规则校验，不等同碳强度等级</div>
        </div>
        <div class="stat-card">
          <span class="stat-label">已签发证书</span>
          <div class="stat-value">{{ dashboard.approved_certificates }}</div>
          <div class="stat-note">当前有效签发量</div>
        </div>
      </div>
      <div class="dashboard-grid">
        <section class="panel">
          <div class="panel-header">
            <h3>碳强度比较等级</h3>
            <span class="muted">A+ 至 D 为平台比较指标，不作为证书签发条件</span>
          </div>
          <div class="panel-body">
            <div class="grade-bars">
              <div v-for="grade in ['A+', 'A', 'B', 'C', 'D']" :key="grade">
                <StatusBadge :value="grade" />
                <div class="bar-track">
                  <span
                    :style="{
                      width: `${dashboard.total_batteries ? ((dashboard.green_grade_distribution[grade] || 0) / dashboard.total_batteries) * 100 : 0}%`,
                    }"
                  ></span>
                </div>
                <strong>{{
                  dashboard.green_grade_distribution[grade] || 0
                }}</strong>
              </div>
            </div>
          </div>
        </section>
        <section class="panel">
          <div class="panel-header"><h3>数据可信状态</h3></div>
          <div class="panel-body">
            <div class="trust-status">
              <div>
                <Database /><span
                  ><strong>业务数据库</strong
                  ><small>产品主档、等级与证书状态</small></span
                ><StatusBadge value="verified" />
              </div>
              <div>
                <ClipboardCheck /><span
                  ><strong>哈希摘要留痕</strong
                  ><small
                    >{{ dashboard.total_hash_records }} 条可校验记录</small
                  ></span
                ><StatusBadge value="verified" />
              </div>
              <div>
                <ShieldAlert /><span
                  ><strong>联盟链交易</strong
                  ><small>{{
                    !blockchainLoaded
                      ? (readStates.blockchain === 'error' ? '链状态获取失败' : '正在读取链状态')
                      : `${chain.summary.confirmed_transactions} 笔已确认 · 健康 RPC ${chain.network.healthy_node_count}/${chain.network.rpc_node_count}`
                  }}</small></span
                ><StatusBadge :value="blockchainLoaded && chain.summary.confirmed_transactions > 0 ? 'confirmed' : chainDisplayState" kind="chain" />
              </div>
            </div>
          </div>
        </section></div
    ></template>
    <section v-if="tab === 'map'" class="regulator-map-layout">
      <section class="panel regulator-map-panel">
        <div class="panel-header">
          <div>
            <h3>全国供应链主体地图</h3>
            <span class="muted">真实中国 GeoJSON · 地区归属来自已审核企业注册信息</span>
          </div>
          <StatusBadge value="verified" />
        </div>
        <div class="regulator-map-host">
          <EarthChinaMap :active-regions="mapRegionCounts" />
        </div>
      </section>
      <section class="panel regulator-region-panel">
        <div class="panel-header">
          <h3>地区主体分布</h3>
          <span class="muted">{{ Object.keys(dashboard.regional_distribution).length }} 个地区</span>
        </div>
        <div class="region-list">
          <div v-for="(count, region) in dashboard.regional_distribution" :key="region" class="region-list-item">
            <span>{{ region }}</span><strong>{{ count }}</strong>
          </div>
          <div v-if="!Object.keys(dashboard.regional_distribution).length" class="empty-state">
            <div><Database /><strong>暂无地区数据</strong><span>企业审核通过后将显示在地图中。</span></div>
          </div>
        </div>
      </section>
    </section>
    <template v-if="tab === 'blockchain'"
      ><div class="stats-grid">
        <div class="stat-card">
          <span class="stat-label">QBFT 网络</span>
          <div class="stat-value">
            <StatusBadge :value="chain.network.health" kind="network" />
          </div>
          <div class="stat-note">
            Chain ID {{ chain.network.chain_id || "—" }}
          </div>
        </div>
        <div class="stat-card">
          <span class="stat-label">最新区块</span>
          <div class="stat-value">{{ chain.network.latest_block ?? "—" }}</div>
          <div class="stat-note">
            健康 RPC {{ chain.network.healthy_node_count }}/{{ chain.network.rpc_node_count }} ·
            读取法定人数 {{ chain.network.quorum_required }}
          </div>
        </div>
        <div class="stat-card">
          <span class="stat-label">已确认交易</span>
          <div class="stat-value">
            {{ chain.summary.confirmed_transactions }}
          </div>
          <div class="stat-note">以交易回执为准</div>
        </div>
        <div class="stat-card">
          <span class="stat-label">对账匹配</span>
          <div class="stat-value">
            {{ chain.summary.matched_reconciliations }}
          </div>
          <div class="stat-note">
            异常 {{ chain.summary.mismatched_reconciliations }} 条
          </div>
        </div>
      </div>
      <section class="panel">
        <div class="panel-header">
          <h3><Blocks /> 网络与合约</h3>
          <StatusBadge
            :value="chain.network.health" kind="network"
          />
        </div>
        <div class="panel-body">
          <div class="trust-status">
            <div>
              <Activity /><span
                ><strong>Besu QBFT 联盟链</strong
                ><small>{{ chain.network.rpc_node_count }} 个逻辑 RPC 节点 · V4 代码一致 {{ chain.network.code_node_count }}/{{ chain.network.rpc_node_count }}</small></span
              ><span class="mono">{{ chain.network.mode }}</span>
            </div>
            <div>
              <ClipboardCheck /><span
                ><strong>碳护照注册合约</strong
                ><small class="mono">{{
                  chain.network.contract_address || "尚未部署"
                }}</small></span
              ><StatusBadge
                :value="
                  chain.network.contract_deployed ? 'verified' : 'unavailable'
                "
              />
            </div>
            <div>
              <Database /><span
                ><strong>Outbox 队列</strong
                ><small
                  >待处理 {{ chain.summary.outbox.pending || 0 }} · 处理中
                  {{ chain.summary.outbox.processing || 0 }} · 永久失败
                  {{ chain.summary.outbox.permanently_failed || 0 }}</small
                ></span
              ><StatusBadge
                :value="
                  (chain.summary.outbox.permanently_failed || 0) > 0
                    ? 'rejected'
                    : 'verified'
                "
              />
            </div>
          </div>
        </div>
      </section>
      <section class="panel">
        <div class="panel-header">
          <h3>最近链上交易</h3>
          <span class="muted">仅展示已签名交易元数据，不展示原始交易</span>
        </div>
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>交易哈希</th>
                <th>业务事件</th>
              <th>业务对象</th>
                <th>状态</th>
                <th>区块</th>
                <th>Gas</th>
                <th>确认日期</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="tx in chain.transactions" :key="tx.tx_hash">
                <td class="mono" :title="tx.tx_hash">
                  {{ shortHash(tx.tx_hash) }}
                </td>
                <td>{{ tx.event_type }}</td>
                <td class="mono">{{ tx.subject_id }}<small class="block">{{ tx.package_id }}</small></td>
                <td><StatusBadge :value="tx.status" kind="chain" /><small class="block">回执 {{ tx.receipt_status ?? '未收到' }}</small></td>
                <td>{{ tx.block_number ?? "—" }}</td>
                <td>{{ tx.gas_used ?? "—" }}</td>
                <td>{{ date(tx.confirmed_at || undefined) }}</td>
              </tr>
            </tbody>
          </table>
          <div v-if="!chain.transactions.length" class="empty-state">
            <div>
              <Blocks /><strong>暂无业务交易</strong
              ><span>新的碳护照或证书状态会通过 Outbox 提交。</span>
            </div>
          </div>
        </div>
      </section>
      <section v-if="chain.failed_events.length" class="panel">
        <div class="panel-header">
          <h3>需要人工处理</h3>
          <span class="muted">{{ chain.failed_events.length }} 条</span>
        </div>
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>业务对象</th>
                <th>事件</th>
                <th>状态</th>
                <th>尝试</th>
                <th>错误</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="event in chain.failed_events" :key="event.id">
                <td class="mono">{{ event.aggregate_id }}</td>
                <td>{{ event.event_type }}</td>
                <td><StatusBadge :value="event.status" /></td>
                <td>{{ event.attempts }}</td>
                <td>{{ event.last_error || "—" }}</td>
                <td>
                  <button
                    v-if="event.status === 'permanently_failed' && canOperateBlockchain"
                    class="button small"
                    @click="retryChainEvent(event.id)"
                  >
                    <RotateCcw />重新入队</button
                  ><span v-else>需人工对账</span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section></template
    >
    <section v-if="tab === 'enterprises'" class="panel">
      <div class="panel-header">
        <h3>待审核企业准入</h3>
        <span class="muted">{{ enterprises.length }} 项待处理</span>
      </div>
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>企业名称</th>
              <th>供应链身份</th>
              <th>用户名</th>
              <th>联系邮箱</th>
              <th>申请日期</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="e in enterprises" :key="e.id">
              <td>
                <strong>{{ e.enterprise_name }}</strong>
              </td>
              <td>{{ e.supply_chain_role_label }}</td>
              <td>{{ e.username }}</td>
              <td>{{ e.contact_email || "—" }}</td>
              <td>{{ date(e.created_at) }}</td>
              <td class="row-actions">
                <button
                  v-if="canAuditEnterprise"
                  class="button small primary"
                  @click="decideEnterprise(e.id, 'approve')"
                >
                  <Check />批准</button
                ><button
                  v-if="canAuditEnterprise"
                  class="button small danger"
                  @click="decideEnterprise(e.id, 'reject')"
                >
                  <X />拒绝
                </button>
              </td>
            </tr>
          </tbody>
        </table>
        <div v-if="!enterprises.length" class="empty-state">
          <div>
            <Building2 /><strong>没有待审核企业</strong
            ><span>新的接入申请会显示在这里。</span>
          </div>
        </div>
      </div>
    </section>
    <section v-if="tab === 'enterprise-management' && canManageEnterprises" class="panel">
      <div class="panel-header">
        <div>
          <h3>企业管理</h3>
          <span class="muted">维护已接入企业资料、供应链身份与账号启停；不提供生产环境物理删除。</span>
        </div>
        <span class="muted">{{ managedEnterprises.length }} 家企业</span>
      </div>
      <div class="notice">“测试密码”仅对系统内置演示企业显示。新注册企业和非演示账号不提供密码查询。</div>
      <div class="table-wrap">
        <table class="data-table">
          <thead><tr><th>企业名称</th><th>企业编号</th><th>账号</th><th>供应链身份</th><th>电池档案</th><th>准入</th><th>账号状态</th><th>测试密码</th><th>操作</th></tr></thead>
          <tbody>
            <tr v-for="enterprise in managedEnterprises" :key="enterprise.enterprise_id">
              <td><strong>{{ enterprise.enterprise_name }}</strong><small>{{ enterprise.stage }}</small></td>
              <td class="mono">{{ enterprise.enterprise_id }}</td>
              <td>{{ enterprise.username }}</td>
              <td>{{ enterprise.supply_chain_role_label }}</td>
              <td>{{ enterprise.battery_count }}</td>
              <td><StatusBadge :value="enterprise.approved ? 'approved' : 'pending'" /></td>
              <td><StatusBadge :value="enterprise.active ? 'approved' : 'rejected'" /></td>
              <td class="mono">{{ enterprise.demo_password || '不可查看' }}</td>
              <td class="row-actions"><button class="button small" :disabled="busy" @click="openEnterpriseEdit(enterprise)">维护</button><button class="button small" :class="enterprise.active ? 'danger' : 'primary'" :disabled="busy" @click="setEnterpriseStatus(enterprise, !enterprise.active)">{{ enterprise.active ? '停用' : '启用' }}</button></td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>
    <section v-if="tab === 'reviews'" class="panel">
      <div class="panel-header">
        <div>
          <h3>证书审核</h3>
          <span class="muted">处理待审核申请，并查阅不符合签发条件的历史记录</span>
        </div>
      </div>
      <div class="view-tabs review-queue-tabs" role="tablist" aria-label="证书审核队列">
        <button role="tab" :aria-selected="reviewQueue === 'pending'" :class="{ active: reviewQueue === 'pending' }" @click="reviewQueue = 'pending'">
          待审核 <span class="count-badge">{{ pending.length }}</span>
        </button>
        <button role="tab" :aria-selected="reviewQueue === 'rejected'" :class="{ active: reviewQueue === 'rejected' }" @click="reviewQueue = 'rejected'">
          审核不通过 <span class="count-badge warning">{{ rejectedCertificates.length }}</span>
        </button>
      </div>
      <div class="notice">
        规则依据：GB/T 24067-2024、ISO 14067:2018。证书签发须同时满足核算方法、核算边界、排放因子溯源、活动数据、可追溯凭证和有效碳足迹数值校验；A+ 至 D 仅反映平台碳强度比较，不单独决定合规结论。
      </div>
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>电池编号</th>
              <th>企业</th>
              <th>型号</th>
              <th>绿色等级</th>
              <th>规则符合性</th>
              <th v-if="reviewQueue === 'rejected'">不通过原因</th>
              <th>上游材料</th>
              <th>提交日期</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="c in (reviewQueue === 'pending' ? pending : rejectedCertificates)" :key="c.id">
              <td class="mono">{{ c.battery_id }}</td>
              <td>{{ c.enterprise_name || c.enterprise_id }}（{{ c.enterprise_id }}）</td>
              <td>{{ c.battery_type }}</td>
              <td><StatusBadge :value="c.green_grade" /></td>
              <td><StatusBadge :value="c.compliance" /></td>
              <td v-if="reviewQueue === 'rejected'" class="table-detail">{{ conformityReasonSummary(c) }}</td>
              <td><StatusBadge :value="c.upstream_ready ? 'verified' : 'pending'" /></td>
              <td>{{ date(c.created_at) }}</td>
              <td class="row-actions">
                <template v-if="reviewQueue === 'pending' && canAuditCertificate">
                  <button
                  class="button small primary"
                  :disabled="c.status !== 'pending' || c.compliance !== 'compliant' || !c.upstream_ready"
                  @click="openReview(c, 'approve')"
                >
                  <Check />通过</button
                  ><button
                  class="button small danger"
                  :disabled="c.status !== 'pending'"
                  @click="openReview(c, 'reject')"
                >
                  <X />拒绝
                  </button>
                </template>
                <span v-else class="muted">监管留痕</span>
              </td>
            </tr>
          </tbody>
        </table>
        <div v-if="reviewQueue === 'pending' && !pending.length" class="empty-state">
          <div><ClipboardCheck /><strong>当前没有待审核申请</strong><span>没有可进入签发审核的证书申请。</span></div>
        </div>
        <div v-if="reviewQueue === 'rejected' && !rejectedCertificates.length" class="empty-state">
          <div><ClipboardCheck /><strong>没有审核不通过记录</strong></div>
        </div>
      </div>
    </section>
    <section v-if="tab === 'workflow'" class="panel">
      <div class="panel-header">
        <h3>全生命周期阶段监管</h3>
        <span class="muted"
          >{{ stageRecords.length }} 条阶段声明 · 阶段规则按活动数据、凭证和有效申报值校验；A+ 至 D 仅为碳强度比较带</span
        >
      </div>
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>电池编号</th>
              <th>生命周期阶段</th>
              <th>责任企业</th>
              <th>碳强度比较</th>
              <th>阶段声明规则</th>
              <th>状态</th>
              <th>提交时间</th>
              <th>审核时间</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="record in stageRecords" :key="record.id">
              <td>
                <button
                  class="button small"
                  :aria-label="`查看 ${record.battery_id} 完整进度`"
                  @click="openWorkflow(record.battery_id)"
                >
                  <Search />{{ record.battery_id }}
                </button>
              </td>
              <td>{{ record.stage_label }}</td>
              <td>{{ record.organization_name }}</td>
              <td><StatusBadge :value="record.grade" /></td>
              <td><StatusBadge :value="record.compliance" /></td>
              <td>
                <StatusBadge
                  :value="
                    record.status === 'approved'
                      ? 'review_approved'
                      : record.status
                  "
                />
              </td>
              <td>{{ date(record.created_at) }}</td>
              <td>{{ date(record.reviewed_at) }}</td>
              <td class="row-actions">
                <template v-if="record.status === 'pending' && canAuditLifecycle"
                  ><button
                    class="button small primary"
                    @click="auditStage(record, 'approve')"
                  >
                    <Check />通过</button
                  ><button
                    class="button small danger"
                    @click="auditStage(record, 'reject')"
                  >
                    <X />拒绝
                  </button></template
                ><span v-else>—</span>
              </td>
            </tr>
          </tbody>
        </table>
        <div v-if="!stageRecords.length" class="empty-state">
          <div><ClipboardCheck /><strong>暂无阶段声明</strong></div>
        </div>
      </div>
    </section>
    <section v-if="tab === 'batteries'" class="panel">
      <div class="toolbar">
        <div class="search-box">
          <Search /><input
            v-model="search"
            placeholder="搜索电池编号…"
            @keyup.enter="loadBatteries(1)"
          />
        </div>
        <button class="button" @click="loadBatteries(1)">查询</button
        ><span class="toolbar-count">共 {{ batteries.total }} 条</span>
      </div>
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>电池编号</th>
              <th>护照所有者</th>
              <th>型号</th>
              <th>容量</th>
              <th>等级</th>
              <th>合规结论</th>
              <th>创建日期</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="b in batteries.items" :key="b.battery_id">
              <td class="mono"><button class="text-button" :aria-label="`查看电池详情 ${b.battery_id}`" @click="detailBattery = b.battery_id">{{ b.battery_id }}</button></td>
              <td>{{ b.enterprise_id }}</td>
              <td>{{ b.type }}</td>
              <td>{{ b.capacity_kwh }} kWh</td>
              <td><StatusBadge :value="b.grade" /></td>
              <td><StatusBadge :value="b.compliance" /></td>
              <td>{{ date(b.created_at) }}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <PaginationBar
        :page="batteries.page"
        :page-size="batteries.page_size"
        :total="batteries.total"
        @change="loadBatteries"
      />
    </section>
    <section v-if="tab === 'certificates'" class="panel">
      <div class="toolbar">
        <div class="search-box">
          <Search /><input
            v-model="search"
            placeholder="搜索电池编号…"
            @keyup.enter="loadCertificates(1)"
          />
        </div>
        <select v-model="certificateStatus" @change="loadCertificates(1)">
          <option value="">全部状态</option>
          <option value="pending">待审核</option>
          <option value="prepared">已准备，未送审</option>
          <option value="approved">已签发</option>
          <option value="rejected">已拒绝</option>
          <option value="revoked">已撤销</option></select
        ><span class="toolbar-count">共 {{ certificates.total }} 条</span>
      </div>
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>电池编号</th>
              <th>企业</th>
              <th>型号</th>
              <th>状态</th>
              <th>等级</th>
              <th>合规</th>
              <th>签发日期</th>
              <th>标识激活</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="c in certificates.items" :key="c.id">
              <td class="mono">{{ c.battery_id }}</td>
              <td>{{ c.enterprise_name || c.enterprise_id }}（{{ c.enterprise_id }}）</td>
              <td>{{ c.battery_type }}</td>
              <td><StatusBadge :value="c.status" kind="certificate" /></td>
              <td><StatusBadge :value="c.green_grade" /></td>
              <td><StatusBadge :value="c.compliance" /></td>
              <td>{{ c.status === 'approved' ? date(c.issue_date) : '—' }}</td>
              <td>{{ c.status === 'approved' ? date(c.label_activated_at) : '—' }}</td>
              <td>
                <button
                  v-if="c.status === 'approved' && canAuditCertificate"
                  class="button small danger"
                  @click="revoke(c)"
                >
                  撤销证书</button
                ><span v-else>—</span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <PaginationBar
        :page="certificates.page"
        :page-size="certificates.page_size"
        :total="certificates.total"
        @change="loadCertificates"
      />
    </section>
    <section v-if="tab === 'factors' && canManageFactors" class="panel">
      <div class="panel-header">
        <h3>Public emission factor catalog</h3>
        <span class="muted">{{ publicFactors.length }} published-source factors</span>
      </div>
      <div class="factor-catalog-note">
        New passports retain the factor version and source snapshot used for calculation. Historical passports are not recalculated.
      </div>
      <div class="table-wrap">
        <table class="data-table factor-table">
          <thead>
            <tr>
              <th>Factor</th>
              <th>Value / unit</th>
              <th>Scope</th>
              <th>Version</th>
              <th>Quality</th>
              <th>Public source</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="factor in publicFactors" :key="factor.id">
              <td><strong>{{ factor.material }}</strong><small>{{ factor.category }}</small></td>
              <td class="mono">{{ factor.factor }} {{ factor.unit }}</td>
              <td><div>{{ factor.geography || "-" }} / {{ factor.reference_year || "-" }}</div><small>{{ factor.boundary || "-" }}</small></td>
              <td class="mono">{{ factor.version }}</td>
              <td><StatusBadge :value="factor.quality_level === 'official-public' ? 'verified' : 'pending'" /><small>{{ factor.quality_level || "-" }}</small></td>
              <td>
                <a v-if="factor.source_url" class="source-link" :href="factor.source_url" target="_blank" rel="noopener noreferrer">
                  {{ factor.source_title || factor.source_url }} <ExternalLink aria-hidden="true" />
                </a>
                <span v-else>{{ factor.source_title || "-" }}</span>
                <small v-if="factor.citation">{{ factor.citation }}</small>
              </td>
            </tr>
          </tbody>
        </table>
        <div v-if="!publicFactors.length" class="empty-state">
          <div><Database /><strong>No public factors</strong><span>Refresh to reload the published catalog.</span></div>
        </div>
      </div>
    </section>
    <section v-if="tab === 'accounts' && canManageRegulators" class="panel">
      <div class="panel-header">
        <h3>监管账号管理</h3>
        <span class="muted">仅平台超级管理员可创建和停用普通监管账号</span>
      </div>
      <form class="panel-body" @submit.prevent="createRegulatorAccount">
          <div class="form-grid">
            <div class="field">
              <label for="regulator-operator-id">操作员编号（登录账号）</label>
              <input id="regulator-operator-id" v-model="accountForm.operator_id" required minlength="8" pattern="[A-Za-z0-9]+" autocomplete="off" />
            </div>
            <div class="field">
              <label for="regulator-operator-name">操作员名称</label>
              <input id="regulator-operator-name" v-model="accountForm.operator_name" required autocomplete="off" />
            </div>
            <div class="field">
              <label for="regulator-password">初始密码</label>
              <input id="regulator-password" v-model="accountForm.password" type="password" required minlength="8" pattern="(?=.*[A-Za-z])(?=.*\d).{8,}" autocomplete="new-password" />
            </div>
            <div class="field">
              <label for="regulator-institution">所属机构</label>
              <input id="regulator-institution" v-model="accountForm.institution" required autocomplete="organization" />
            </div>
            <div class="field">
              <label for="regulator-scope">岗位权限</label>
              <select id="regulator-scope" v-model="accountForm.regulator_scope">
                <option value="certificate_auditor">企业与证书审核员</option>
                <option value="lifecycle_auditor">生命周期审核员</option>
              </select>
            </div>
          </div>
          <div class="form-actions">
            <button class="button primary" :disabled="busy">创建监管账号</button>
          </div>
      </form>
      <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>操作员编号</th>
                <th>操作员名称</th>
                <th>所属机构</th>
                <th>岗位</th>
                <th>MFA</th>
                <th>状态</th>
                <th>创建时间</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="account in regulatorAccounts" :key="account.id">
                <td class="mono">{{ account.operator_id }}</td>
                <td>{{ account.operator_name }}</td>
                <td>{{ account.institution }}</td>
                <td>{{ account.regulator_scope }}</td>
                <td><StatusBadge :value="account.mfa_enabled ? 'verified' : 'pending'" /></td>
                <td><StatusBadge :value="account.active ? 'approved' : 'rejected'" /></td>
                <td>{{ date(account.created_at) }}</td>
                <td>
                  <button
                    v-if="account.username !== session.user?.username"
                    class="button small"
                    :class="account.active ? 'danger' : 'primary'"
                    :disabled="busy || account.regulator_scope === 'super_admin'"
                    @click="setRegulatorAccountStatus(account, !account.active)"
                  >
                    {{ account.active ? "停用" : "启用" }}
                  </button>
                </td>
              </tr>
            </tbody>
          </table>
      </div>
    </section>
    <div
      v-if="enterpriseEdit.open"
      class="dialog-backdrop"
      @click.self="enterpriseEdit.open = false"
    >
      <form class="dialog" @submit.prevent="saveEnterprise">
        <div class="dialog-header"><h3>维护企业资料</h3></div>
        <div class="dialog-body">
          <p>企业编号：<span class="mono">{{ enterpriseEdit.enterprise_id }}</span></p>
          <div class="field"><label for="managed-enterprise-name">企业名称</label><input id="managed-enterprise-name" v-model="enterpriseEdit.name" required /></div>
          <div class="field"><label for="managed-enterprise-role">供应链身份</label><select id="managed-enterprise-role" v-model="enterpriseEdit.supply_chain_role" required><option value="material_supplier">材料供应</option><option value="battery_manufacturer">电池制造</option><option value="logistics_provider">物流运输</option><option value="operating_enterprise">运营维护</option><option value="second_life_enterprise">梯次利用</option><option value="recycler">回收再生</option></select></div>
        </div>
        <div class="dialog-actions"><button type="button" class="button" @click="enterpriseEdit.open = false">取消</button><button class="button primary" :disabled="busy">保存</button></div>
      </form>
    </div>
    <div
      v-if="review.open"
      class="dialog-backdrop"
      @click.self="review.open = false"
    >
      <form class="dialog" @submit.prevent="submitReview">
        <div class="dialog-header">
          <h3>
            {{
              review.action === "approve" ? "签发碳足迹证书" : "拒绝证书申请"
            }}
          </h3>
        </div>
        <div class="dialog-body">
          <p>
            电池编号：<span class="mono">{{ review.battery_id }}</span>
          </p>
          <div class="field">
            <label for="comment">审核意见</label
            ><textarea
              id="comment"
              v-model="review.comment"
              :required="review.action === 'reject'"
              :placeholder="
                review.action === 'approve'
                  ? '可填写核验依据或备注'
                  : '请填写拒绝原因'
              "
            />
          </div>
          <div
            class="notice"
            :class="review.action === 'reject' ? 'warning' : ''"
          >
            {{
              review.action === "approve"
                ? "通过后将生成 PDF 证书并更新公开验真状态。"
                : "拒绝原因将反馈给申报企业。"
            }}
          </div>
        </div>
        <div class="dialog-actions">
          <button type="button" class="button" @click="review.open = false">
            取消</button
          ><button
            class="button"
            :class="review.action === 'approve' ? 'primary' : 'danger'"
          >
            确认{{ review.action === "approve" ? "签发" : "拒绝" }}
          </button>
        </div>
      </form>
    </div>
    <div
      v-if="workflowDetail"
      class="dialog-backdrop"
      role="presentation"
      @click.self="workflowDetail = null"
    >
      <section
        class="dialog workflow-dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby="workflow-title"
      >
        <div class="dialog-header workflow-dialog-header">
          <div>
            <h3 id="workflow-title">护照完整进度</h3>
            <span class="mono">{{ workflowDetail.battery_id }}</span>
          </div>
          <button
            class="icon-button"
            aria-label="关闭完整进度"
            title="关闭"
            @click="workflowDetail = null"
          >
            <X />
          </button>
        </div>
        <div class="dialog-body">
          <dl class="workflow-milestones">
            <div>
              <dt>护照创建</dt>
              <dd>{{ date(workflowDetail.passport_created_at) }}</dd>
            </div>
            <div>
              <dt>证书提交</dt>
              <dd>{{ date(workflowDetail.certificate_submitted_at) }}</dd>
            </div>
            <div>
              <dt>监管审核</dt>
              <dd>{{ date(workflowDetail.certificate_reviewed_at) }}</dd>
            </div>
            <div>
              <dt>证书签发</dt>
              <dd>{{ workflowDetail.certificate_status === 'approved' ? date(workflowDetail.certificate_issued_at) : '—' }}</dd>
            </div>
            <div>
              <dt>标识激活</dt>
              <dd>{{ workflowDetail.certificate_status === 'approved' ? date(workflowDetail.label_activated_at) : '—' }}</dd>
            </div>
          </dl>
          <div class="workflow-stage-list">
            <div v-for="stage in workflowDetail.stages" :key="stage.id">
              <div>
                <strong>{{ stage.stage_label }}</strong>
                <span>{{ stage.organization_name }}</span>
              </div>
              <div>
                <span>补充 {{ date(stage.created_at) }}</span>
                <span>审核 {{ date(stage.reviewed_at) }}</span>
              </div>
              <StatusBadge
                :value="stage.status === 'approved' ? 'review_approved' : stage.status"
              />
            </div>
          </div>
          <p class="muted workflow-privacy-note">
            此视图仅展示状态、责任主体和时间，不读取企业具体碳排或原始工艺数据。
          </p>
        </div>
      </section>
    </div>
    </template>
    <BatteryTrustPanel v-if="detailBattery" :battery-id="detailBattery" @close="detailBattery = ''" />
    <div v-if="toast" class="toast success" role="status" aria-live="polite">
      {{ toast }}
    </div>
  </AppShell>
</template>
