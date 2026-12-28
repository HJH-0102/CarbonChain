<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref } from "vue";
import { Activity, ArrowLeft, Building2, Database, MapPin, RefreshCw, ShieldCheck, X } from "lucide-vue-next";
import * as echarts from "echarts";
import EarthChinaMap from "../components/map/EarthChinaMap.vue";
import { api, ApiError } from "../api";
import { useRouter } from "vue-router";

type MapScope = "world" | "country" | "province" | "city" | "district";
interface EnterpriseLocation {
  enterprise_id: string;
  name: string;
  supply_chain_role: string;
  province: string;
  city: string;
  district: string;
  street: string;
  geo_precision: "reviewed_coordinate" | "district_label" | "unknown";
  verification_level?: string;
}
interface MapPayload {
  locations: EnterpriseLocation[];
  regional_distribution: Record<string, number>;
  routes?: Array<{ from: [number, number]; to: [number, number]; stage_order: number; count: number }>;
}
interface DashboardData {
  total_batteries: number;
  total_enterprises: number;
  total_hash_records: number;
  approved_certificates: number;
  compliance_rate: number;
  green_grade_distribution: Record<string, number>;
  supply_chain_role_distribution: Record<string, number>;
  stage_record_distribution: Record<string, number>;
}

const router = useRouter();
const locations = ref<EnterpriseLocation[]>([]);
const regionalDistribution = ref<Record<string, number>>({});
const flowRoutes = ref<MapPayload["routes"]>([]);
const selected = ref<EnterpriseLocation | null>(null);
const loading = ref(false);
const error = ref("");
const mapState = reactive<{ scope: MapScope; regionName: string; code: string }>({
  scope: "country", regionName: "中国", code: "100000",
});
const dashboard = reactive<DashboardData>({
  total_batteries: 0,
  total_enterprises: 0,
  total_hash_records: 0,
  approved_certificates: 0,
  compliance_rate: 0,
  green_grade_distribution: {},
  supply_chain_role_distribution: {},
  stage_record_distribution: {},
});
const gradeChart = ref<HTMLElement | null>(null);
const roleChart = ref<HTMLElement | null>(null);
const regionChart = ref<HTMLElement | null>(null);
const stageChart = ref<HTMLElement | null>(null);
let charts: echarts.ECharts[] = [];

const visibleLocations = computed(() => {
  if (mapState.scope === "province") return locations.value.filter(item => item.province === mapState.regionName);
  if (mapState.scope === "city") return locations.value.filter(item => item.city === mapState.regionName);
  if (mapState.scope === "district") return locations.value.filter(item => item.district === mapState.regionName);
  return locations.value;
});
const mapRegionCounts = computed(() => regionalDistribution.value);
const scopeLabel = computed(() => ({ country: "全国", province: "省级", city: "市级", district: "区县", world: "全球" })[mapState.scope]);

function roleLabel(role: string) {
  return {
    battery_manufacturer: "动力电池制造",
    material_supplier: "材料供应",
    logistics_provider: "物流运输",
    operating_enterprise: "运营维护",
    second_life_enterprise: "梯次利用",
    recycler: "回收再生",
  }[role] || role;
}
function stageLabel(stage: string) {
  return {
    MATERIAL_SUPPLY: "材料供应",
    MANUFACTURING: "电池制造",
    LOGISTICS: "物流运输",
    OPERATION: "运营维护",
    SECOND_LIFE: "梯次利用",
    RECYCLING: "回收再生",
  }[stage] || stage;
}
function onScopeChange(state: { scope: string; regionName: string; code: string }) {
  mapState.scope = state.scope as MapScope;
  mapState.regionName = state.regionName;
  mapState.code = state.code;
  selected.value = null;
}

function renderCharts() {
  charts.forEach(chart => chart.dispose());
  charts = [];
  if (!gradeChart.value || !roleChart.value || !regionChart.value || !stageChart.value) return;
  const canRender = (element: HTMLElement) => element.clientWidth > 0 && element.clientHeight > 0;
  const nextCharts: echarts.ECharts[] = [];
  const text = "#d5e8ff";
  const muted = "#9db7d2";
  const line = "rgba(77, 143, 202, .22)";
  if (canRender(gradeChart.value)) {
    const grades = echarts.init(gradeChart.value);
    grades.setOption({
    grid: { left: 26, right: 12, top: 18, bottom: 24 },
    xAxis: { type: "category", data: ["A+", "A", "B", "C", "D"], axisTick: { show: false }, axisLine: { lineStyle: { color: line } }, axisLabel: { color: muted } },
    yAxis: { type: "value", splitNumber: 3, axisLabel: { show: false }, axisLine: { show: false }, axisTick: { show: false }, splitLine: { lineStyle: { color: line } } },
    series: [{ type: "bar", data: ["A+", "A", "B", "C", "D"].map((key, index) => ({ value: dashboard.green_grade_distribution[key] || 0, itemStyle: { color: ["#1677ff", "#38bdf8", "#7dd3fc", "#f6b94a", "#ef7f6d"][index] } })), barMaxWidth: 24, itemStyle: { borderRadius: [3, 3, 0, 0] } }],
    });
    nextCharts.push(grades);
  }
  const roleEntries = Object.entries(dashboard.supply_chain_role_distribution);
  if (canRender(roleChart.value)) {
    const roles = echarts.init(roleChart.value);
    roles.setOption({
    grid: { left: 82, right: 14, top: 8, bottom: 8 },
    xAxis: { type: "value", axisLabel: { show: false }, axisLine: { show: false }, axisTick: { show: false }, splitLine: { lineStyle: { color: line } } },
    yAxis: { type: "category", data: roleEntries.map(([key]) => roleLabel(key)), axisTick: { show: false }, axisLine: { show: false }, axisLabel: { color: text, fontSize: 10 } },
    series: [{ type: "bar", data: roleEntries.map(([, value]) => value), barMaxWidth: 12, itemStyle: { color: "#1677ff", borderRadius: [0, 3, 3, 0] } }],
    });
    nextCharts.push(roles);
  }
  const regionEntries = Object.entries(regionalDistribution.value).sort(([, a], [, b]) => b - a).slice(0, 8);
  if (canRender(regionChart.value)) {
    const regions = echarts.init(regionChart.value);
    regions.setOption({
    tooltip: { trigger: "axis", axisPointer: { type: "shadow" } },
    grid: { left: 54, right: 16, top: 12, bottom: 16 },
    xAxis: { type: "value", axisLabel: { color: muted }, axisLine: { lineStyle: { color: line } }, axisTick: { show: false }, splitLine: { lineStyle: { color: line } } },
    yAxis: { type: "category", data: regionEntries.map(([name]) => name), axisTick: { show: false }, axisLine: { show: false }, axisLabel: { color: text, fontSize: 10 } },
    series: [{ type: "bar", data: regionEntries.map(([, value]) => value), barMaxWidth: 12, itemStyle: { color: "#38bdf8", borderRadius: [0, 3, 3, 0] } }],
    });
    nextCharts.push(regions);
  }
  const stageEntries = Object.entries(dashboard.stage_record_distribution);
  if (canRender(stageChart.value)) {
    const stages = echarts.init(stageChart.value);
    stages.setOption({
    tooltip: { trigger: "item", formatter: "{b}: {c}" },
    legend: { bottom: 0, icon: "circle", itemWidth: 6, itemHeight: 6, textStyle: { color: muted, fontSize: 10 } },
    series: [{ type: "pie", radius: ["44%", "68%"], center: ["50%", "42%"], label: { show: false }, itemStyle: { borderColor: "#071a2f", borderWidth: 2 }, data: stageEntries.map(([key, value], index) => ({ name: stageLabel(key), value, itemStyle: { color: ["#1677ff", "#38bdf8", "#7dd3fc", "#f6b94a", "#8299d8", "#ef7f6d"][index % 6] } })) }],
    });
    nextCharts.push(stages);
  }
  charts = nextCharts;
}
function resizeCharts() { charts.forEach(chart => chart.resize()); }
async function queueChartRender() {
  await nextTick();
  requestAnimationFrame(() => requestAnimationFrame(renderCharts));
}
async function load() {
  loading.value = true;
  error.value = "";
  try {
    const [mapResult, dashboardResult] = await Promise.all([api<MapPayload>("/api/regulator/map"), api<DashboardData>("/api/dashboard")]);
    locations.value = mapResult.data.locations;
    regionalDistribution.value = mapResult.data.regional_distribution;
    flowRoutes.value = mapResult.data.routes || [];
    Object.assign(dashboard, dashboardResult.data);
    await queueChartRender();
  } catch (reason) {
    error.value = reason instanceof ApiError ? reason.message : "地图数据加载失败，请刷新后重试。";
  } finally {
    loading.value = false;
  }
}
onMounted(() => { window.addEventListener("resize", resizeCharts); void load(); });
onBeforeUnmount(() => { window.removeEventListener("resize", resizeCharts); charts.forEach(chart => chart.dispose()); });
</script>

<template>
  <main class="insight-screen insight-screen--regulator">
    <!-- THESIS: A regulator reads the national carbon supply chain through one spatial command surface, refusing the old stack of disconnected floating charts. OWN-WORLD: graphite field, mineral green for verified state, teal for flows, and restrained amber for attention; dense data uses tabular figures while labels stay quiet. STORY: assess network condition, drill to a place, then inspect the accountable enterprise. FIRST VIEWPORT: a fixed three-column analysis grid places the live map at center, evidence left, reviewed enterprises right, and comparison below. FORM: survey-atlas command board, fifth grounded direction, seed c4430155. FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, and DESIGN.md. -->
    <header class="insight-topbar">
      <button class="icon-button insight-back" title="返回监管工作台" aria-label="返回监管工作台" @click="router.push('/regulator')"><ArrowLeft /></button>
      <div class="insight-heading"><h1>供应链空间监管</h1><p>按行政区下钻，审阅责任主体与可信记录</p></div>
      <div class="insight-actions">
        <span class="insight-scope"><Activity aria-hidden="true" />{{ scopeLabel }} · {{ mapState.regionName }}</span>
        <button class="icon-button" title="刷新监管数据" aria-label="刷新监管数据" :disabled="loading" @click="load"><RefreshCw :class="{ spinning: loading }" /></button>
      </div>
    </header>

    <section class="insight-grid" aria-label="供应链空间监管大屏">
      <aside class="insight-rail insight-rail--left" aria-label="监管概要">
        <section class="insight-block insight-metric-block">
          <div class="insight-block-heading"><h2>监管概览</h2><ShieldCheck aria-hidden="true" /></div>
          <div class="insight-metrics">
            <div><span>电池档案</span><strong>{{ dashboard.total_batteries }}</strong></div>
            <div><span>已签发证书</span><strong>{{ dashboard.approved_certificates }}</strong></div>
            <div><span>可校验记录</span><strong>{{ dashboard.total_hash_records }}</strong></div>
            <div><span>核算规则符合率</span><strong>{{ dashboard.compliance_rate }}%</strong></div>
          </div>
        </section>
        <section class="insight-block insight-chart-block"><div class="insight-block-heading"><h2>碳强度比较等级</h2><span>A+-D 平台比较，不作为签发结论</span></div><div ref="gradeChart" class="insight-chart" /></section>
        <section class="insight-block insight-chart-block"><div class="insight-block-heading"><h2>链路角色</h2><span>已准入主体</span></div><div ref="roleChart" class="insight-chart insight-chart--role" /></section>
      </aside>

      <section class="insight-map-panel" aria-label="可下钻监管地图">
        <EarthChinaMap :active-regions="mapRegionCounts" :flow-routes="flowRoutes" :direct-entry="true" @scope-change="onScopeChange" />
        <div class="insight-map-caption"><MapPin aria-hidden="true" /><span>地图显示已审核企业的行政区位置，点击区域继续下钻。</span></div>
      </section>

      <aside class="insight-rail insight-rail--right" :class="{ 'is-detail': selected }" aria-label="企业位置审阅">
        <template v-if="!selected">
          <div class="insight-list-heading"><div><h2>{{ mapState.regionName }}</h2><p>{{ visibleLocations.length }} 个已审核主体</p></div><Database aria-hidden="true" /></div>
          <p v-if="error" class="insight-error">{{ error }}</p>
          <div class="insight-enterprise-list">
            <button v-for="item in visibleLocations" :key="item.enterprise_id" class="insight-enterprise" @click="selected = item">
              <Building2 aria-hidden="true" /><span><strong>{{ item.name }}</strong><small>{{ item.province }} · {{ item.city }} · {{ item.district }}</small></span><em>{{ roleLabel(item.supply_chain_role) }}</em>
            </button>
            <div v-if="!loading && !visibleLocations.length" class="insight-empty">当前层级没有已审核企业。</div>
          </div>
        </template>
        <article v-else class="insight-detail">
          <div class="insight-list-heading"><div><h2>企业位置审阅</h2><p>监管可见信息</p></div><button class="icon-button" title="关闭企业详情" aria-label="关闭企业详情" @click="selected = null"><X /></button></div>
          <h3>{{ selected.name }}</h3><p class="insight-detail-role">{{ roleLabel(selected.supply_chain_role) }}</p>
          <dl><div><dt>省份</dt><dd>{{ selected.province }}</dd></div><div><dt>城市</dt><dd>{{ selected.city }}</dd></div><div><dt>区县</dt><dd>{{ selected.district }}</dd></div><div><dt>街道地址</dt><dd>{{ selected.street || "企业未填写" }}</dd></div><div><dt>定位精度</dt><dd>{{ selected.geo_precision === "reviewed_coordinate" ? "已审核坐标" : selected.geo_precision === "district_label" ? "区县标签" : "未定位" }}</dd></div><div><dt>数据级别</dt><dd>{{ selected.verification_level || "未标注" }}</dd></div></dl>
          <span class="insight-detail-id">{{ selected.enterprise_id }}</span>
        </article>
      </aside>
    </section>

    <section class="insight-bottom" aria-label="监管分析对比">
      <section class="insight-block insight-bottom-block"><div class="insight-block-heading"><h2>企业地区分布</h2><span>当前准入主体</span></div><div ref="regionChart" class="insight-chart insight-chart--bottom" /></section>
      <section class="insight-block insight-bottom-block"><div class="insight-block-heading"><h2>生命周期记录</h2><span>可信数据覆盖</span></div><div ref="stageChart" class="insight-chart insight-chart--bottom" /></section>
      <p class="insight-footnote">企业位置、具体链路和运行数据仅向具备监管权限的会话展示。</p>
    </section>
  </main>
</template>
