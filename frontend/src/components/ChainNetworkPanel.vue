<script setup lang="ts">
import { onMounted, ref } from 'vue';
import { RefreshCw } from 'lucide-vue-next';
import { api } from '../api';
import StatusBadge from './StatusBadge.vue';
interface Network {
  health: string; chain_id: number | null; latest_block: number | null;
  rpc_node_count: number; healthy_node_count: number; code_node_count: number;
  quorum_required: number; contract_address: string | null;
}
const network = ref<Network | null>(null);
const loading = ref(false);
const error = ref('');
async function load() {
  loading.value = true; error.value = ''; network.value = null;
  try { network.value = (await api<Network>('/api/chain/network')).data; }
  catch { error.value = '链状态获取失败，请重试'; }
  finally { loading.value = false; }
}
onMounted(load);
</script>
<template>
  <section class="panel" aria-label="联盟链健康">
    <div class="panel-header"><h3>联盟链运行</h3><button class="button small" :disabled="loading" @click="load"><RefreshCw aria-hidden="true" />刷新链状态</button></div>
    <div class="panel-body">
      <p v-if="loading" role="status">正在读取链状态…</p>
      <p v-else-if="error" class="auth-message error" role="alert">{{ error }}</p>
      <dl v-else-if="network" class="detail-grid">
        <div><dt>网络状态</dt><dd><StatusBadge :value="network.health" kind="network" /></dd></div>
        <div><dt>Chain ID</dt><dd>{{ network.chain_id ?? '—' }}</dd></div>
        <div><dt>最新区块</dt><dd>{{ network.latest_block ?? '—' }}</dd></div>
        <div><dt>健康 RPC</dt><dd>{{ network.healthy_node_count }}/{{ network.rpc_node_count }} · 读取法定人数 {{ network.quorum_required }}</dd></div>
        <div><dt>V4 代码一致</dt><dd>{{ network.code_node_count }}/{{ network.rpc_node_count }}</dd></div>
        <div><dt>V4 合约</dt><dd class="mono">{{ network.contract_address ?? '未配置' }}</dd></div>
      </dl>
      <p class="muted">节点计数表示逻辑 RPC 节点。</p>
    </div>
  </section>
</template>
