import axios from 'axios'
import type { AxiosInstance, AxiosRequestConfig, AxiosResponse } from 'axios'
import { ElMessage } from 'element-plus'

const API_BASE = import.meta.env.VITE_API_BASE || '/api'

const apiClient: AxiosInstance = axios.create({
  baseURL: API_BASE,
  timeout: 130000,  // 130s — slightly above nginx proxy_read_timeout (120s) so nginx returns a proper error before client timeout
  headers: { 'Content-Type': 'application/json' },
})

// Request interceptor — attach JWT token
apiClient.interceptors.request.use((config) => {
  const token = localStorage.getItem('access_token')
  if (token) {
    config.headers.Authorization = `Bearer ${token}`
  }
  return config
})

// Response interceptor — handle errors globally
apiClient.interceptors.response.use(
  (response: AxiosResponse) => response,
  (error) => {
    if (error.response) {
      const { status, data } = error.response

      if (status === 401) {
        localStorage.removeItem('access_token')
        localStorage.removeItem('refresh_token')
        window.location.href = '/login'
        return Promise.reject(error)
      }

      if (status === 412) {
        // Setup not completed
        window.location.href = '/setup'
        return Promise.reject(error)
      }

      // Format error message — handles Pydantic array, string, or object
      let message = ''
      const detail = data?.detail
      if (Array.isArray(detail)) {
        // Pydantic validation error: [{loc: [...], msg: "...", type: "..."}]
        message = detail.map((e: any) => {
          const field = e.loc?.join('.') || ''
          return field ? `${field}: ${e.msg}` : e.msg
        }).join('; ')
      } else if (typeof detail === 'string') {
        message = detail
      } else if (data?.message) {
        message = data.message
      } else {
        message = `请求失败 (${status})`
      }
      ElMessage.error(message)
    } else {
      if (error.code === 'ECONNABORTED' || error.message?.includes('timeout')) {
        ElMessage.error('请求超时，请稍后重试')
      } else {
        ElMessage.error('网络错误 — 无法连接到服务器')
      }
    }
    return Promise.reject(error)
  },
)

// ─── Typed API methods ────────────────────────────────────────────────

export const api = {
  // Setup
  getSetupStatus: () => apiClient.get('/setup/status'),
  getSetupInterfaces: () => apiClient.get('/setup/interfaces'),
  setupAdmin: (data: any) => apiClient.post('/setup/admin', data),
  setupNetwork: (data: any) => apiClient.post('/setup/network', data),
  setupDatabase: (data: any) => apiClient.post('/setup/database', data),
  setupFeatureLibrary: (data: any) => apiClient.post('/setup/feature-library', data),
  setupFeatureLibraryUpload: (formData: FormData) => apiClient.post('/setup/feature-library-upload', formData, {
    headers: { 'Content-Type': 'multipart/form-data' },
  }),
  setupAI: (data: any) => apiClient.post('/setup/ai', data),
  setupDLP: (data: any) => apiClient.post('/setup/dlp', data),
  setupDefaultPolicy: (data: any) => apiClient.post('/setup/default-policy', data),
  finishSetup: () => apiClient.post('/setup/finish'),

  // Auth
  login: (data: { username: string; password: string }) => apiClient.post('/auth/login', data),
  refreshToken: (data: { refresh_token: string }) => apiClient.post('/auth/refresh', data),
  getMe: () => apiClient.get('/auth/me'),
  logout: () => apiClient.post('/auth/logout'),

  // Dashboard
  getMetrics: () => apiClient.get('/dashboard/metrics'),
  getAppRanking: (limit = 20) => apiClient.get('/dashboard/app-ranking', { params: { limit } }),
  getUserRiskRanking: (limit = 20) => apiClient.get('/dashboard/user-risk-ranking', { params: { limit } }),
  getTrafficTrend: (window = '24h') => apiClient.get('/dashboard/traffic-trend', { params: { window } }),
  getPolicyHitTrend: (hours = 24) => apiClient.get('/dashboard/policy-hit-trend', { params: { hours } }),
  getDeviceAppMapping: (minutes = 5) => apiClient.get('/dashboard/device-app-mapping', { params: { minutes } }),

  // Applications
  getApps: (params: any) => apiClient.get('/apps', { params }),
  getAppCategories: () => apiClient.get('/apps/categories'),
  getCustomApps: (params: any) => apiClient.get('/apps/custom/list', { params }),
  createCustomApp: (data: any) => apiClient.post('/apps/custom', data),
  deleteCustomApp: (appId: string) => apiClient.delete(`/apps/custom/${appId}`),
  getFeatureVersions: () => apiClient.get('/apps/feature-library/versions'),
  getFeatureStats: () => apiClient.get('/apps/feature-library/stats'),
  uploadFeatureLibrary: (formData: FormData) => apiClient.post('/apps/feature-library/upload', formData, {
    headers: { 'Content-Type': 'multipart/form-data' },
  }),
  rollbackFeatureVersion: (versionId: number) => apiClient.post(`/apps/feature-library/rollback/${versionId}`),

  // Policies
  getPolicySets: (params: any) => apiClient.get('/policies/sets', { params }),
  createPolicySet: (data: any) => apiClient.post('/policies/sets', data),
  deletePolicySet: (id: number) => apiClient.delete(`/policies/sets/${id}`),
  getPolicies: (params: any) => apiClient.get('/policies', { params }),
  createPolicy: (data: any) => apiClient.post('/policies', data),
  updatePolicy: (id: number, data: any) => apiClient.put(`/policies/${id}`, data),
  deletePolicy: (id: number) => apiClient.delete(`/policies/${id}`),
  enablePolicy: (id: number) => apiClient.post(`/policies/${id}/enable`),
  disablePolicy: (id: number) => apiClient.post(`/policies/${id}/disable`),
  compilePolicies: () => apiClient.post('/policies/compile'),
  publishPolicies: () => apiClient.post('/policies/publish'),

  // DLP
  getDLPGroups: () => apiClient.get('/dlp/groups'),
  createDLPGroup: (name: string, description?: string) => apiClient.post('/dlp/groups', null, { params: { name, description } }),
  getDLPRules: (params: any) => apiClient.get('/dlp/rules', { params }),
  createDLPRule: (data: any) => apiClient.post('/dlp/rules', data),
  updateDLPRule: (id: number, data: any) => apiClient.put(`/dlp/rules/${id}`, data),
  deleteDLPRule: (id: number) => apiClient.delete(`/dlp/rules/${id}`),
  getDLPEvents: (params: any) => apiClient.get('/dlp/events', { params }),
  getDLPTemplates: () => apiClient.get('/dlp/templates'),

  // Auth
  changePassword: (current_password: string, new_password: string) =>
    apiClient.put('/auth/me/password', null, { params: { current_password, new_password } }),

  // Events
  getFlowLogs: (params: any) => apiClient.get('/events/flows', { params }),
  getDNSLogs: (params: any) => apiClient.get('/events/dns', { params }),
  getTLSLogs: (params: any) => apiClient.get('/events/tls', { params }),
  getPolicyHits: (params: any) => apiClient.get('/events/policy-hits', { params }),
  getRiskEvents: (params: any) => apiClient.get('/events/risk', { params }),

  // AI
  getAIStatus: () => apiClient.get('/ai/status'),
  generatePolicy: (data: { natural_language: string }) => apiClient.post('/ai/generate-policy', data),
  explainEvent: (data: any) => apiClient.post('/ai/explain-event', data),
  generateReport: (data: any) => apiClient.post('/ai/generate-report', data),
  summarizeUserRisk: (userId: string) => apiClient.post('/ai/summarize-user-risk', null, { params: { user_id: userId } }),
  summarizeAppRisk: (appId: string) => apiClient.post('/ai/summarize-app-risk', null, { params: { app_id: appId } }),

  // System
  getNetworkInterfaces: () => apiClient.get('/system/network/interfaces'),
  updateNetworkInterface: (id: number, data: any) => apiClient.put(`/system/network/interfaces/${id}`, null, { params: data }),
  getDatabaseConfig: () => apiClient.get('/system/database'),
  getAPIKeys: (params: any) => apiClient.get('/system/api-keys', { params }),
  createAPIKey: (data: any) => apiClient.post('/system/api-keys', data),
  deleteAPIKey: (id: number) => apiClient.delete(`/system/api-keys/${id}`),
  getAuditLogs: (params: any) => apiClient.get('/system/audit', { params }),
  getSystemHealth: () => apiClient.get('/system/health'),

  // Users
  getUsers: (params: any) => apiClient.get('/users', { params }),
  createUser: (data: any) => apiClient.post('/users', data),
  deleteUser: (id: number) => apiClient.delete(`/users/${id}`),
  getUserRiskProfile: (userId: string) => apiClient.get(`/users/${userId}/risk`),

  // VPN Detection
  getVPNStats: () => apiClient.get('/vpn/stats'),
  getVPNSessions: (params: any) => apiClient.get('/vpn/sessions', { params }),
  getVPNSessionsAggregated: (params: any) => apiClient.get('/vpn/sessions/aggregated', { params }),
  getVPNRemoteIPProfile: (ip: string) => apiClient.get(`/vpn/remote-ip/${ip}/profile`),
  triggerVPNDetection: (data: any) => apiClient.post('/vpn/detect', data),
  getVPNExplain: (traceId: string) => apiClient.get(`/vpn/explain/${traceId}`),

  // Tor Detection
  getTorStats: () => apiClient.get('/tor/stats'),
  getTorSessions: (params: any) => apiClient.get('/tor/sessions', { params }),
  triggerTorDetection: () => apiClient.post('/tor/detect', {}),

  // Reports
  getDailyReport: () => apiClient.get('/reports/daily'),
  getWeeklyReport: () => apiClient.get('/reports/weekly'),
  getMonthlyReport: () => apiClient.get('/reports/monthly'),

  // Devices
  getDevices: (params: any) => apiClient.get('/devices', { params }),
  quarantineDevice: (id: number) => apiClient.post(`/devices/${id}/quarantine`),
  trustDevice: (id: number) => apiClient.post(`/devices/${id}/trust`),
}

export default apiClient
