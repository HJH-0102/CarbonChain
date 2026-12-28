import { defineStore } from "pinia";
import { api } from "../api";

export interface User {
  id: number;
  username: string;
  role: "enterprise" | "regulator";
  supply_chain_role?: "battery_manufacturer" | "material_supplier" | "logistics_provider" | "operating_enterprise" | "second_life_enterprise" | "recycler";
  enterprise_name?: string;
  enterprise_id?: string;
  region?: string;
  province?: string;
  city?: string;
  district?: string;
  street?: string;
  approved: boolean;
  active: boolean;
  mfa_enabled: boolean;
  mfa_setup_required: boolean;
  regulator_auth_demo_bypass?: boolean;
  regulator_scope?: "super_admin" | "certificate_auditor" | "lifecycle_auditor";
  permissions?: string[];
}

export const useSessionStore = defineStore("session", {
  state: () => ({ user: null as User | null, ready: false }),
  getters: { authenticated: state => Boolean(state.user) },
  actions: {
    async restore() {
      try { this.user = (await api<{ user: User | null }>("/api/auth/session")).data.user; }
      catch { this.user = null; }
      finally { this.ready = true; }
    },
    async login(username: string, password: string, otp = "") {
      const result = await api<{ user: User }>("/api/auth/login", {
        method: "POST", body: JSON.stringify({ username, password, otp })
      });
      this.user = result.data.user;
      return result.data.user;
    },
    async logout() {
      try { await api("/api/auth/logout", { method: "POST" }); }
      finally { this.user = null; }
    }
  }
});
