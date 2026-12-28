<script setup lang="ts">
import { onMounted, ref, watch } from "vue";
import { useRoute, useRouter } from "vue-router";
import {
  ArrowRight,
  Database,
  Fingerprint,
  Route as RouteIcon,
  ShieldCheck,
} from "lucide-vue-next";
import { api, ApiError } from "../api";
import { useSessionStore } from "../stores/session";
import { APP_VERSION_LABEL } from "../version";

const router = useRouter();
const route = useRoute();
const session = useSessionStore();
const mode = ref<"login" | "register">("login");
const username = ref("");
const password = ref("");
const otp = ref("");
const mfaRequired = ref(false);
const enterpriseName = ref("");
const email = ref("");
const supplyChainRole = ref("battery_manufacturer");
const province = ref("江苏省");
const city = ref("常州市");
const district = ref("新北区");
const street = ref("");
type RegionOption = { code: string; name: string; level: string };
const provinceCode = ref("320000");
const cityCode = ref("320400");
const districtCode = ref("320411");
const provinceOptions = ref<RegionOption[]>([]);
const cityOptions = ref<RegionOption[]>([]);
const districtOptions = ref<RegionOption[]>([]);

async function loadRegions(parentCode: string, target: typeof provinceOptions) {
  const response = await api<{ version: string; items: RegionOption[] }>(
    `/api/regions${parentCode ? `?parent_code=${encodeURIComponent(parentCode)}` : ""}`,
  );
  target.value = response.data.items;
}

async function loadProvinceRegions() {
  await loadRegions("", provinceOptions);
  const selected = provinceOptions.value.find(item => item.code === provinceCode.value) || provinceOptions.value[0];
  if (!selected) return;
  provinceCode.value = selected.code;
  province.value = selected.name;
  await loadRegions(selected.code, cityOptions);
  const cityItem = cityOptions.value.find(item => item.code === cityCode.value) || cityOptions.value[0];
  if (!cityItem) return;
  cityCode.value = cityItem.code;
  city.value = cityItem.name;
  await loadRegions(cityItem.code, districtOptions);
  const districtItem = districtOptions.value.find(item => item.code === districtCode.value) || districtOptions.value[0];
  districtCode.value = districtItem?.code || "";
  district.value = districtItem?.name || "";
}

watch(provinceCode, async value => {
  await loadRegions(value, cityOptions);
  const selected = cityOptions.value[0];
  cityCode.value = selected?.code || "";
  city.value = selected?.name || "";
});
watch(cityCode, async value => {
  if (!value) return;
  await loadRegions(value, districtOptions);
  const selected = districtOptions.value[0];
  districtCode.value = selected?.code || "";
  district.value = selected?.name || "";
});
const supplyChainRoles = [
  {
    value: "battery_manufacturer",
    label: "动力电池制造商",
    note: "创建产品护照并发起证书审核",
  },
  {
    value: "material_supplier",
    label: "材料供应商",
    note: "补充制造前的上游材料声明",
  },
  {
    value: "logistics_provider",
    label: "物流运输企业",
    note: "补充签发后的物流运输声明",
  },
  {
    value: "operating_enterprise",
    label: "运营维护企业",
    note: "补充使用与维护阶段声明",
  },
  {
    value: "second_life_enterprise",
    label: "梯次利用企业",
    note: "补充梯次利用阶段声明",
  },
  { value: "recycler", label: "回收再生企业", note: "补充回收与材料再生声明" },
];
const busy = ref(false);
const message = ref("");
const success = ref(false);

async function submit() {
  message.value = "";
  success.value = false;
  const minimum = mode.value === "register" ? 10 : 1;
  if (!username.value.trim() || password.value.length < minimum) {
    message.value = `请输入用户名和至少 ${minimum} 位密码`;
    return;
  }
  busy.value = true;
  try {
    if (mode.value === "register") {
      if (!enterpriseName.value.trim()) throw new Error("请输入企业名称");
      await api("/api/auth/register", {
        method: "POST",
        body: JSON.stringify({
          username: username.value.trim(),
          password: password.value,
          enterprise_name: enterpriseName.value.trim(),
          contact_email: email.value.trim(),
          region: district.value,
          province: province.value,
          city: city.value,
          district: district.value,
          province_code: provinceCode.value,
          city_code: cityCode.value,
          district_code: districtCode.value,
          street: street.value.trim(),
          supply_chain_role: supplyChainRole.value,
        }),
      });
      success.value = true;
      message.value = "注册申请已提交，请等待监管端审核";
      mode.value = "login";
      password.value = "";
    } else {
      const user = await session.login(
        username.value.trim(),
        password.value,
        otp.value,
      );
      const redirect =
        typeof route.query.redirect === "string"
          ? route.query.redirect
          : `/${user.role}`;
      await router.replace(redirect);
    }
  } catch (error) {
    const detail =
      error instanceof ApiError || error instanceof Error
        ? error.message
        : "操作失败，请重试";
    if (error instanceof ApiError && error.code === "MFA_REQUIRED") {
      mfaRequired.value = true;
      message.value = "请输入身份验证器动态验证码或恢复码";
    } else {
      message.value = detail;
    }
  } finally {
    busy.value = false;
  }
}

onMounted(() => {
  void loadProvinceRegions();
});
</script>
<template>
  <main class="auth-page">
    <section class="auth-shell" :class="{ 'auth-shell-register': mode === 'register' }">
      <div class="auth-context">
        <div>
          <p class="auth-kicker">CARBONCHAIN · {{ APP_VERSION_LABEL.toUpperCase() }}</p>
          <h1>动力电池全生命周期<span>可信追溯与协同治理</span></h1>
          <p>关联责任主体、碳核算证据与证书状态，支撑跨企业协作、监管审核和公众验真。</p>
        </div>
        <div class="trust-grid">
          <div>
            <Database /><strong>数据采集</strong
            ><span>统一核算边界与因子版本</span>
          </div>
          <div>
            <Fingerprint /><strong>摘要留痕</strong
            ><span>哈希链记录关键数据变更</span>
          </div>
          <div>
            <ShieldCheck /><strong>监管审核</strong
            ><span>证书全生命周期状态管理</span>
          </div>
          <div>
            <RouteIcon /><strong>公开溯源</strong
            ><span>面向产业链的可信共享</span>
          </div>
        </div>
      </div>
      <form
        class="auth-form"
        :class="{ 'auth-form-register': mode === 'register' }"
        @submit.prevent="submit"
      >
        <h2>{{ mode === "login" ? "登录工作台" : "申请企业账号" }}</h2>
        <p>
          {{
            mode === "login"
              ? "使用已审核的企业或监管账号"
              : "账号经监管端审核后方可提交数据"
          }}
        </p>
        <div
          v-if="message"
          class="auth-message"
          :class="success ? 'success' : 'error'"
          role="alert"
        >
          {{ message }}
        </div>
        <div class="field">
          <label for="username">用户名</label
          ><input
            id="username"
            v-model="username"
            autocomplete="username"
            required
          />
        </div>
        <div v-if="mode === 'register'" class="field">
          <label for="enterprise">企业名称</label
          ><input
            id="enterprise"
            v-model="enterpriseName"
            autocomplete="organization"
            required
          />
        </div>
        <div v-if="mode === 'register'" class="field">
          <label for="supply-role">供应链身份</label
          ><select
            id="supply-role"
            v-model="supplyChainRole"
            name="supply_chain_role"
          >
            <option
              v-for="item in supplyChainRoles"
              :key="item.value"
              :value="item.value"
            >
              {{ item.label }} · {{ item.note }}
            </option>
          </select>
        </div>
        <div v-if="mode === 'register'" class="field">
          <label>所属地区（最小到区）</label>
          <div class="location-selects">
            <select v-model="provinceCode" aria-label="所属省份" required>
              <option v-for="item in provinceOptions" :key="item.code" :value="item.code">{{ item.name }}</option>
            </select>
            <select v-model="cityCode" aria-label="所属城市" required>
              <option v-for="item in cityOptions" :key="item.code" :value="item.code">{{ item.name }}</option>
            </select>
            <select v-model="districtCode" aria-label="所属区县" required>
              <option v-for="item in districtOptions" :key="item.code" :value="item.code">{{ item.name }}</option>
            </select>
          </div>
          <small class="field-hint">地图展示到区县；街道地址仅在监管端点击企业后查看。</small>
        </div>
        <div v-if="mode === 'register'" class="field">
          <label for="street">街道地址（可选）</label>
          <input id="street" v-model="street" autocomplete="street-address" maxlength="128" />
        </div>
        <div v-if="mode === 'register'" class="field">
          <label for="email">联系邮箱</label
          ><input
            id="email"
            v-model="email"
            type="email"
            autocomplete="email"
          />
        </div>
        <div class="field">
          <label for="password">密码</label
          ><input
            id="password"
            v-model="password"
            type="password"
            :autocomplete="
              mode === 'login' ? 'current-password' : 'new-password'
            "
            :minlength="mode === 'login' ? 1 : 10"
            required
          />
        </div>
        <div v-if="mode === 'login' && mfaRequired" class="field">
          <label for="otp">动态验证码或恢复码</label
          ><input
            id="otp"
            v-model="otp"
            inputmode="numeric"
            autocomplete="one-time-code"
            maxlength="32"
            required
          />
        </div>
        <button
          class="button primary auth-submit"
          :disabled="busy"
          type="submit"
        >
          {{
            busy ? "处理中…" : mode === "login" ? "进入工作台" : "提交注册申请"
          }}<ArrowRight />
        </button>
        <button
          class="button ghost"
          type="button"
          @click="
            mode = mode === 'login' ? 'register' : 'login';
            message = '';
          "
        >
          {{
            mode === "login" ? "没有账号？申请企业接入" : "已有账号？返回登录"
          }}
        </button>
        <button
          class="public-link"
          type="button"
          @click="router.push('/public')"
        >
          无需登录，进入公开碳护照验真
        </button>
        <p class="auth-footer">
          登录即表示你有权访问对应组织的数据。所有关键操作均记录审计日志。
        </p>
      </form>
    </section>
  </main>
</template>
