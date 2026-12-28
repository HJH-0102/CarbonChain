<script setup lang="ts">
import { ref, watch } from 'vue';
import { RefreshCw, X } from 'lucide-vue-next';
import { api } from '../api';
import StatusBadge from './StatusBadge.vue';
const props = defineProps<{ batteryId: string }>();
defineEmits<{ close: [] }>();
interface Detail {
  battery: { type: string; capacity_kwh: number; carbon_per_kwh?: number; total_carbon_kg?: number };
  workflow: { certificate_status: string; stages: Array<{ id: string; stage_label: string; status: string }> };
  trust: { integrity: string; evidence: Array<{ package_id: string; status: string; chain: { status: string; transactionHash: string | null; blockNumber: number | null; confirmedAt: string | null } }> };
}
const detail = ref<Detail | null>(null);
const loading = ref(false);
const error = ref('');
let generation = 0;
async function load() {
  const current = ++generation;
  loading.value = true; error.value = ''; detail.value = null;
  try {
    const data = (await api<Detail>(`/api/trust/${encodeURIComponent(props.batteryId)}`)).data;
    if (current === generation) detail.value = data;
  } catch { if (current === generation) error.value = '电池详情与可信状态读取失败，请重试'; }
  finally { if (current === generation) loading.value = false; }
}
watch(() => props.batteryId, load, { immediate: true });
</script>
<template>
  <section class="panel battery-detail" aria-label="电池详情与可信状态">
    <div class="panel-header"><h3>电池详情与可信状态</h3><div class="row-actions"><button class="icon-button" title="刷新详情" aria-label="刷新详情" :disabled="loading" @click="load"><RefreshCw /></button><button class="icon-button" title="关闭详情" aria-label="关闭详情" @click="$emit('close')"><X /></button></div></div>
    <div class="panel-body">
      <p class="mono">{{ batteryId }}</p>
      <p v-if="loading" role="status">正在读取电池详情…</p>
      <p v-else-if="error" class="auth-message error" role="alert">{{ error }}</p>
      <template v-else-if="detail">
        <dl class="detail-grid">
          <div><dt>型号 / 容量</dt><dd>{{ detail.battery.type }} · {{ detail.battery.capacity_kwh }} kWh</dd></div>
          <div><dt>证书状态</dt><dd><StatusBadge :value="detail.workflow.certificate_status" kind="certificate" /></dd></div>
          <div v-if="detail.battery.carbon_per_kwh != null"><dt>碳强度</dt><dd>{{ detail.battery.carbon_per_kwh }} kgCO₂e/kWh</dd></div>
          <div v-if="detail.battery.total_carbon_kg != null"><dt>总碳排放</dt><dd>{{ detail.battery.total_carbon_kg }} kgCO₂e</dd></div>
        </dl>
        <h4>生命周期审核</h4>
        <p v-if="!detail.workflow.stages.length" class="muted">暂无阶段声明</p>
        <div v-for="stage in detail.workflow.stages" :key="stage.id" class="stage-status"><span>{{ stage.stage_label }}</span><StatusBadge :value="stage.status" kind="review" /></div>
        <h4>Evidence 与链锚定</h4>
        <p v-if="!detail.trust.evidence.length" class="muted">无 Evidence，尚未提交链锚定</p>
        <div class="table-wrap" v-else><table class="data-table"><thead><tr><th>EvidencePackage</th><th>Evidence 状态</th><th>链锚定</th><th>交易哈希</th><th>回执区块</th><th>确认时间</th></tr></thead><tbody>
          <tr v-for="item in detail.trust.evidence" :key="item.package_id"><td class="mono">{{ item.package_id }}</td><td><StatusBadge :value="item.status" kind="evidence" /></td><td><StatusBadge :value="item.chain.status" kind="chain" /></td><td class="mono">{{ item.chain.transactionHash ?? '未提交' }}</td><td>{{ item.chain.blockNumber ?? '—' }}</td><td>{{ item.chain.confirmedAt ?? '—' }}</td></tr>
        </tbody></table></div>
        <p class="muted">Evidence 定稿和链确认分别展示；此视图不替代独立密码学验证。</p>
      </template>
    </div>
  </section>
</template>
