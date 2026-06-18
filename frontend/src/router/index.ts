import { createRouter, createWebHistory, type RouteRecordRaw } from 'vue-router'
import { useAuthStore } from '@/stores/auth'

const routes: RouteRecordRaw[] = [
  {
    path: '/setup',
    name: 'Setup',
    component: () => import('@/pages/setup/SetupWizard.vue'),
    meta: { requiresSetup: true },
  },
  {
    path: '/login',
    name: 'Login',
    component: () => import('@/pages/login/LoginPage.vue'),
  },
  {
    path: '/',
    component: () => import('@/layouts/MainLayout.vue'),
    meta: { requiresAuth: true },
    children: [
      {
        path: '',
        name: 'Dashboard',
        component: () => import('@/pages/dashboard/DashboardPage.vue'),
      },
      {
        path: 'assets/devices',
        name: 'Devices',
        component: () => import('@/pages/assets/DevicesPage.vue'),
      },
      {
        path: 'users',
        name: 'Users',
        component: () => import('@/pages/users/UsersPage.vue'),
      },
      {
        path: 'applications',
        name: 'Applications',
        component: () => import('@/pages/applications/ApplicationsPage.vue'),
      },
      {
        path: 'vpn',
        name: 'VPN',
        component: () => import('@/pages/vpn/VPNSessionsPage.vue'),
      },
      {
        path: 'tor',
        name: 'Tor',
        component: () => import('@/pages/tor/TorDetectionPage.vue'),
      },
      {
        path: 'policies',
        name: 'Policies',
        component: () => import('@/pages/policies/PoliciesPage.vue'),
      },
      {
        path: 'dlp',
        name: 'DLP',
        component: () => import('@/pages/dlp/DLPPage.vue'),
      },
      {
        path: 'events',
        name: 'Events',
        component: () => import('@/pages/events/EventsPage.vue'),
      },
      {
        path: 'reports',
        name: 'Reports',
        component: () => import('@/pages/reports/ReportsPage.vue'),
      },
      {
        path: 'ai-assistant',
        name: 'AIAssistant',
        component: () => import('@/pages/ai-assistant/AIAssistantPage.vue'),
      },
      {
        path: 'system/network',
        name: 'SystemNetwork',
        component: () => import('@/pages/system/NetworkPage.vue'),
      },
      {
        path: 'system/database',
        name: 'SystemDatabase',
        component: () => import('@/pages/system/DatabasePage.vue'),
      },
      {
        path: 'system/feature-library',
        name: 'SystemFeatureLibrary',
        component: () => import('@/pages/system/FeatureLibraryPage.vue'),
      },
      {
        path: 'system/api-keys',
        name: 'SystemAPIKeys',
        component: () => import('@/pages/system/APIKeysPage.vue'),
      },
      {
        path: 'system/audit',
        name: 'SystemAudit',
        component: () => import('@/pages/system/AuditPage.vue'),
      },
    ],
  },
]

const router = createRouter({
  history: createWebHistory(),
  routes,
})

router.beforeEach(async (to, _from, next) => {
  const authStore = useAuthStore()

  // Check setup status first
  try {
    const { data } = await authStore.checkSetupStatus()
    if (!data.initialized && to.name !== 'Setup') {
      return next({ name: 'Setup' })
    }
    if (data.initialized && to.name === 'Setup') {
      return next({ name: 'Login' })
    }
  } catch {
    // If API is not available, allow setup page
    if (to.name !== 'Setup') {
      return next({ name: 'Setup' })
    }
  }

  if (to.meta.requiresAuth && !authStore.isAuthenticated) {
    return next({ name: 'Login', query: { redirect: to.fullPath } })
  }

  if (to.name === 'Login' && authStore.isAuthenticated) {
    return next({ name: 'Dashboard' })
  }

  next()
})

export default router
