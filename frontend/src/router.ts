import { createRouter, createWebHashHistory } from "vue-router";
import { useSessionStore } from "./stores/session";
import LoginView from "./views/LoginView.vue";
import EnterpriseView from "./views/EnterpriseView.vue";
import RegulatorView from "./views/RegulatorView.vue";
import PublicView from "./views/PublicView.vue";

function entryRoute() {
  const file = location.pathname.split("/").pop() || "index.html";
  if (file === "enterprise.html") return "/enterprise";
  if (file === "regulator.html") return "/regulator";
  return "/login";
}

export const router = createRouter({
  history: createWebHashHistory(),
  routes: [
    { path: "/", redirect: entryRoute() },
    { path: "/login", component: LoginView, meta: { public: true } },
    { path: "/public", component: PublicView, meta: { public: true } },
    {
      path: "/dashboard",
      component: () => import("./views/PublicDashboardView.vue"),
      meta: { public: true },
    },
    { path: "/verify/:code?", component: PublicView, meta: { public: true } },
    { path: "/enterprise", component: EnterpriseView, meta: { role: "enterprise" } },
    { path: "/regulator", component: RegulatorView, meta: { role: "regulator" } },
    { path: "/regulator-map", component: () => import("./views/RegulatorMapView.vue"), meta: { role: "regulator" } },
    { path: "/:pathMatch(.*)*", redirect: "/login" }
  ]
});

router.beforeEach(async to => {
  const session = useSessionStore();
  if (!session.ready) await session.restore();
  if (to.meta.public) return true;
  if (!session.user) return { path: "/login", query: { redirect: to.fullPath } };
  if (to.meta.role && session.user.role !== to.meta.role) return `/${session.user.role}`;
  return true;
});
