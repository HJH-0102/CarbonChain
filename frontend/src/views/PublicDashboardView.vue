<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref } from "vue";
import { ArrowLeft, EyeOff, MapPinned, RefreshCw, ShieldCheck } from "lucide-vue-next";
import { RouterLink } from "vue-router";
import * as echarts from "echarts";
import { api, ApiError } from "../api";
import chinaMap from "../assets/maps/china.json";

interface DashboardData {
  province_coverage_rate: number;
  top_province_share: number;
  lifecycle_record_density: number;
  regional_distribution: Record<string, number>;
  generated_at: string;
}

const dashboard = reactive<DashboardData>({ province_coverage_rate: 0, top_province_share: 0, lifecycle_record_density: 0, regional_distribution: {}, generated_at: "" });
const provinceChart = ref<HTMLElement | null>(null);
const mapChart = ref<HTMLElement | null>(null);
const error = ref("");
const loading = ref(false);
let charts: echarts.ECharts[] = [];
const provinceEntries = computed(() => Object.entries(dashboard.regional_distribution).sort(([, a], [, b]) => b - a));

function renderCharts() {
  charts.forEach(chart => chart.dispose());
  charts = [];
  if (!provinceChart.value || !mapChart.value) return;
  const text = "#d5e8ff";
  const muted = "#9db7d2";
  const line = "rgba(77, 143, 202, .22)";
  const entries = provinceEntries.value.slice(0, 10);
  const province = echarts.init(provinceChart.value);
  province.setOption({
    tooltip: { trigger: "axis", axisPointer: { type: "shadow" }, formatter: (items: Array<{ name: string; value: number }>) => `${items[0].name}<br/>公开区域占比：${items[0].value}%` },
    grid: { left: 62, right: 20, top: 16, bottom: 18 },
    xAxis: { type: "value", axisLabel: { color: muted, formatter: "{value}%" }, axisLine: { lineStyle: { color: line } }, axisTick: { show: false }, splitLine: { lineStyle: { color: line } } },
    yAxis: { type: "category", data: entries.map(([name]) => name), axisLine: { show: false }, axisTick: { show: false }, axisLabel: { color: text } },
    series: [{ type: "bar", data: entries.map(([, value]) => value), barMaxWidth: 16, itemStyle: { color: "#1677ff", borderRadius: [0, 3, 3, 0] } }],
  });
  echarts.registerMap("carbonchain-public-china", chinaMap as never);
  const map = echarts.init(mapChart.value);
  map.setOption({
    tooltip: { trigger: "item", formatter: ({ name, value }: { name: string; value?: number }) => `${name}<br/>公开区域占比：${value || 0}%` },
    visualMap: { min: 0, max: Math.max(1, ...Object.values(dashboard.regional_distribution)), left: 20, bottom: 18, text: ["占比较高", "占比较低"], textStyle: { color: muted }, calculable: false, inRange: { color: ["#12375e", "#1677ff"] } },
    series: [{ type: "map", map: "carbonchain-public-china", roam: false, label: { show: false }, itemStyle: { areaColor: "#0b2744", borderColor: "#4e83b4", borderWidth: 0.7 }, emphasis: { label: { show: true, color: "#f3f8ff" }, itemStyle: { areaColor: "#38bdf8" } }, data: Object.entries(dashboard.regional_distribution).map(([name, value]) => ({ name, value })) }],
  });
  charts = [province, map];
}
function resizeCharts() { charts.forEach(chart => chart.resize()); }
async function loadDashboard() {
  loading.value = true;
  error.value = "";
  try {
    Object.assign(dashboard, (await api<DashboardData>("/api/public/dashboard")).data);
    requestAnimationFrame(renderCharts);
  } catch (cause) {
    error.value = cause instanceof ApiError ? cause.message : "公开数据暂时不可用，请稍后刷新。";
  } finally {
    loading.value = false;
  }
}
onMounted(() => { window.addEventListener("resize", resizeCharts); void loadDashboard(); });
onBeforeUnmount(() => { window.removeEventListener("resize", resizeCharts); charts.forEach(chart => chart.dispose()); });
</script>

<template>
  <main class="insight-screen insight-screen--public">
    <!-- THESIS: The public reads where verified carbon-passport information is available without being given enterprise or operational detail, refusing a second unrelated dashboard layout. OWN-WORLD: the same graphite, mineral-green, teal and amber command-surface system as regulatory view, with sensitive-space panels replaced by disclosure boundaries. STORY: understand the scope of public information, compare province-level shares and return to passport verification. FIRST VIEWPORT: the shared three-column grid keeps a province map at center, public ratios left, disclosure detail right and province comparison below. FORM: survey-atlas command board, fifth grounded direction, seed c4430155. FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, and DESIGN.md. -->
    <header class="insight-topbar">
      <RouterLink class="icon-button insight-back" title="返回公开验真" aria-label="返回公开验真" to="/public"><ArrowLeft /></RouterLink>
      <div class="insight-heading"><h1>碳护照公开洞察</h1><p>省级汇总比例与公开信息范围</p></div>
      <div class="insight-actions">
        <span class="insight-scope"><ShieldCheck aria-hidden="true" />公开数据 · 省级汇总</span>
        <button class="icon-button" title="刷新公开数据" aria-label="刷新公开数据" :disabled="loading" @click="loadDashboard"><RefreshCw :class="{ spinning: loading }" /></button>
      </div>
    </header>

    <section class="insight-grid" aria-label="碳护照公开数据大屏">
      <aside class="insight-rail insight-rail--left" aria-label="公开数据概要">
        <section class="insight-block insight-metric-block">
          <div class="insight-block-heading"><h2>公开概览</h2><MapPinned aria-hidden="true" /></div>
          <div class="insight-metrics insight-metrics--public">
            <div><span>省级公开覆盖率</span><strong>{{ dashboard.province_coverage_rate }}%</strong></div>
            <div><span>区域最高占比</span><strong>{{ dashboard.top_province_share }}%</strong></div>
            <div><span>生命周期记录密度</span><strong>{{ dashboard.lifecycle_record_density.toFixed(1) }}x</strong></div>
            <div><span>已覆盖省份</span><strong>{{ provinceEntries.length }}</strong></div>
          </div>
        </section>
        <section class="insight-block insight-policy-block"><div class="insight-block-heading"><h2>披露边界</h2><EyeOff aria-hidden="true" /></div><ul><li>仅展示省级汇总比例</li><li>不展示企业身份与位置</li><li>不展示电池、评级与链路明细</li></ul></section>
      </aside>

      <section class="insight-map-panel insight-map-panel--public" aria-label="省级公开分布地图"><div ref="mapChart" class="insight-public-map" /><div class="insight-map-caption"><MapPinned aria-hidden="true" /><span>颜色表示公开区域占比，不包含企业或市区定位。</span></div></section>

      <aside class="insight-rail insight-rail--right" aria-label="省级公开范围">
        <div class="insight-list-heading"><div><h2>省级公开范围</h2><p>按占比排序</p></div><ShieldCheck aria-hidden="true" /></div>
        <p v-if="error" class="insight-error">{{ error }}</p>
        <div class="insight-province-list"><div v-for="([name, value], index) in provinceEntries" :key="name" class="insight-province"><span>{{ String(index + 1).padStart(2, '0') }}</span><strong>{{ name }}</strong><em>{{ value }}%</em></div><div v-if="!loading && !provinceEntries.length" class="insight-empty">暂未形成可公开的省级汇总。</div></div>
        <section class="insight-block insight-disclosure-note"><h3>公开使用说明</h3><p>本页用于了解平台公开信息的区域覆盖，不作为企业评价、业务规模或供应链关系的依据。</p></section>
      </aside>
    </section>

    <section class="insight-bottom" aria-label="公开区域对比"><section class="insight-block insight-bottom-block"><div class="insight-block-heading"><h2>省级公开区域占比</h2><span>仅含已公开汇总</span></div><div ref="provinceChart" class="insight-chart insight-chart--bottom" /></section><section class="insight-block insight-bottom-block insight-method-block"><h2>数据说明</h2><p>数据来自已完成公开流程的碳护照记录。展示指标经过聚合与脱敏，不能反推出单个企业、产品或具体位置。</p><RouterLink to="/public">进入碳护照验真</RouterLink></section><p class="insight-footnote">公开更新时间以服务端生成时间为准。</p></section>
  </main>
</template>
