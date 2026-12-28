<script setup lang="ts">
import { onMounted, ref } from "vue";
import { api } from '../api';
import {
  LogOut,
  ShieldCheck,
  Building2,
  ExternalLink,
  KeyRound,
} from "lucide-vue-next";
import { useRouter } from "vue-router";
import { RouterLink } from "vue-router";
import { useSessionStore } from "../stores/session";
import SecuritySettings from "./SecuritySettings.vue";
import { APP_VERSION_LABEL } from "../version";
defineProps<{ title: string; section: string }>();
const session = useSessionStore();
const router = useRouter();
const securityOpen = ref(false);
const serviceState = ref('正在连接服务');
const serviceConnected = ref(false);
onMounted(async () => {
  try { await api('/api/health'); serviceConnected.value = true; serviceState.value = '服务已连接'; }
  catch { serviceState.value = '服务状态读取失败'; }
});
async function logout() {
  await session.logout();
  router.replace("/login");
}
</script>
<template>
  <a class="skip-link" href="#main">跳到主要内容</a>
  <div class="app-shell">
    <aside class="sidebar">
      <div class="brand">
        <p class="brand-name">Carbon<span>Chain</span></p>
        <p class="brand-subtitle">动力电池全生命周期碳数据可信共享平台</p>
        <span class="version">{{ APP_VERSION_LABEL }}</span>
      </div>
      <nav class="nav" aria-label="主导航">
        <div class="nav-button active" aria-current="page">
          <ShieldCheck
            v-if="session.user?.role === 'regulator'"
            aria-hidden="true"
          /><Building2 v-else aria-hidden="true" />{{ section }}
        </div>
        <RouterLink class="nav-button" to="/public"
          ><ExternalLink aria-hidden="true" />公开碳护照验真</RouterLink
        >
      </nav>
      <div class="sidebar-footer">
        <strong>{{
          session.user?.enterprise_name || session.user?.username
        }}</strong
        ><small>{{
          session.user?.role === "regulator"
            ? "监管机构"
            : session.user?.enterprise_id
        }}</small>
      </div>
      <button class="nav-button" @click="securityOpen = true">
        <KeyRound />安全设置
      </button>
      <button class="nav-button danger" @click="logout">
        <LogOut />退出登录
      </button>
    </aside>
    <div class="workspace">
      <header class="topbar">
        <h1>{{ title }}</h1>
        <div class="topbar-meta">
          <span class="system-dot" :class="{ disconnected: !serviceConnected }"></span>{{ serviceState }}
        </div>
      </header>
      <main id="main" class="content"><slot /></main>
    </div>
  </div>
  <SecuritySettings v-if="securityOpen" @close="securityOpen = false" />
</template>
