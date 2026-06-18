<template>
  <div class="dashboard">
    <!-- Top metrics cards -->
    <el-row :gutter="16" class="metrics-row">
      <el-col :span="3" v-for="metric in metricsCards" :key="metric.label">
        <el-card shadow="hover" class="metric-card">
          <div class="metric-value" :style="{ color: metric.color }">
            <span class="metric-num">{{ metric.display }}</span>
          </div>
          <div class="metric-label">{{ metric.label }}</div>
        </el-card>
      </el-col>
    </el-row>

    <!-- VPN detection banner -->
    <el-row :gutter="16" class="vpn-banner-row" v-if="vpnStats.vpn_detected_today > 0">
      <el-col :span="24">
        <el-card shadow="hover" class="vpn-banner-card">
          <div style="display:flex;align-items:center;justify-content:space-between;">
            <div>
              <el-icon :size="20"><WarningFilled /></el-icon>
              <span style="margin-left:8px;font-weight:bold;">VPN/代理检测</span>
              <el-tag type="danger" size="small" style="margin-left:12px;">{{ vpnStats.vpn_detected_today }} 条可疑连接</el-tag>
              <span style="margin-left:8px;color:#909399;font-size:13px;">
                今日占比 {{ vpnStats.vpn_rate }}% &nbsp;|&nbsp;
                <span v-for="(t, i) in (vpnStats.top_vpn_types || []).slice(0,5)" :key="t.type">
                  {{ t.type }}({{ t.count }}){{ i < Math.min(vpnStats.top_vpn_types?.length || 0, 5) - 1 ? ', ' : '' }}
                </span>
              </span>
            </div>
            <el-button type="primary" size="small" @click="$router.push('/vpn')">查看详情</el-button>
          </div>
        </el-card>
      </el-col>
    </el-row>

    <!-- Tor detection banner -->
    <el-row :gutter="16" class="tor-banner-row" v-if="torStats.tor_detected_today > 0" style="margin-bottom: 12px;">
      <el-col :span="24">
        <el-card shadow="hover" class="tor-banner-card">
          <div style="display:flex;align-items:center;justify-content:space-between;">
            <div>
              <el-icon :size="20"><Hide /></el-icon>
              <span style="margin-left:8px;font-weight:bold;">Tor 流量检测</span>
              <el-tag type="danger" size="small" style="margin-left:12px;">{{ torStats.tor_detected_today }} 个 Tor 会话</el-tag>
              <span style="margin-left:8px;color:#909399;font-size:13px;">
                今日共 {{ torStats.total_sessions_today }} 个会话 | 检出率 {{ torStats.tor_rate }}%
              </span>
            </div>
            <el-button type="primary" size="small" @click="$router.push('/tor')">查看详情</el-button>
          </div>
        </el-card>
      </el-col>
    </el-row>

    <!-- Charts row -->
    <el-row :gutter="16" class="charts-row">
      <el-col :span="12">
        <el-card shadow="hover">
          <template #header>
            <div style="display: flex; justify-content: space-between; align-items: center;">
              <span>流量趋势</span>
              <el-radio-group v-model="trafficWindow" size="small" @change="fetchTrafficTrend">
                <el-radio-button value="5m">5分钟</el-radio-button>
                <el-radio-button value="1h">1小时</el-radio-button>
                <el-radio-button value="6h">6小时</el-radio-button>
                <el-radio-button value="12h">12小时</el-radio-button>
                <el-radio-button value="24h">24小时</el-radio-button>
              </el-radio-group>
            </div>
          </template>
          <v-chart :option="trafficChartOption" autoresize style="height: 300px" :update-options="{ notMerge: false }" />
        </el-card>
      </el-col>
      <el-col :span="12">
        <el-card shadow="hover">
          <template #header>策略命中趋势</template>
          <v-chart :option="policyChartOption" autoresize style="height: 300px" :update-options="{ notMerge: false }" />
        </el-card>
      </el-col>
    </el-row>

    <!-- Rankings row -->
    <el-row :gutter="16" class="rankings-row">
      <el-col :span="12">
        <el-card shadow="hover" class="fixed-table-card">
          <template #header>应用流量排行 TOP 20</template>
          <el-table :data="appRanking" stripe size="small" max-height="420" row-key="app_id">
            <el-table-column type="index" label="#" width="50" />
            <el-table-column prop="app_name" label="应用" min-width="120" show-overflow-tooltip />
            <el-table-column prop="category" label="分类" width="90" />
            <el-table-column prop="flow_count" label="流数" width="70" />
            <el-table-column label="置信度" width="75">
              <template #default="{ row }">
                <el-tag :type="confidenceTagType(row.confidence)" size="small">{{ row.confidence || 0 }}%</el-tag>
              </template>
            </el-table-column>
            <el-table-column label="流量" width="120">
              <template #default="{ row }">
                {{ formatBytes(row.total_bytes) }}
              </template>
            </el-table-column>
          </el-table>
        </el-card>
      </el-col>
      <el-col :span="12">
        <el-card shadow="hover" class="fixed-table-card">
          <template #header>用户风险排行 TOP 20</template>
          <el-table :data="userRiskRanking" stripe size="small" max-height="420" row-key="user_id">
            <el-table-column type="index" label="#" width="50" />
            <el-table-column prop="username" label="用户" />
            <el-table-column prop="risk_score" label="风险分" width="80">
              <template #default="{ row }">
                <el-tag :type="riskTagType(row.risk_level)" size="small">{{ row.risk_score }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="risk_level" label="风险等级" width="90">
              <template #default="{ row }">
                <el-tag :type="riskTagType(row.risk_level)" size="small">{{ riskLevelLabel(row.risk_level) }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="alerts_count" label="告警数" width="70" />
          </el-table>
        </el-card>
      </el-col>
    </el-row>

    <!-- Device-App mapping row -->
    <el-row :gutter="16" class="device-app-row">
      <el-col :span="24">
        <el-card shadow="hover" class="fixed-table-card">
          <template #header>
            <div style="display: flex; justify-content: space-between; align-items: center;">
              <span>设备 → 应用关联（最近 5 分钟）</span>
              <span style="font-size:12px;color:#909399">{{ deviceAppMapping.length }} 条记录</span>
            </div>
          </template>
          <el-table :data="deviceAppMapping" stripe size="small" max-height="350" row-key="device_id+app_id">
            <el-table-column type="index" label="#" width="50" />
            <el-table-column prop="device_id" label="MAC 地址" width="180" />
            <el-table-column prop="device_ip" label="IP 地址" width="170" show-overflow-tooltip />
            <el-table-column prop="app_name" label="应用" min-width="140" show-overflow-tooltip />
            <el-table-column prop="category" label="分类" width="90" />
            <el-table-column label="置信度" width="75">
              <template #default="{ row }">
                <el-tag :type="confidenceTagType(row.confidence)" size="small">{{ row.confidence || 0 }}%</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="flow_count" label="流数" width="70" />
            <el-table-column label="流量" width="120">
              <template #default="{ row }">
                {{ formatBytes(row.total_bytes) }}
              </template>
            </el-table-column>
          </el-table>
        </el-card>
      </el-col>
    </el-row>
  </div>
</template>

<script setup lang="ts">
import { ref, computed, onMounted, onUnmounted } from 'vue'
import VChart from 'vue-echarts'
import { use } from 'echarts/core'
import { CanvasRenderer } from 'echarts/renderers'
import { LineChart, BarChart } from 'echarts/charts'
import { GridComponent, TooltipComponent, LegendComponent, TitleComponent } from 'echarts/components'
import { api } from '@/api/client'

use([CanvasRenderer, LineChart, BarChart, GridComponent, TooltipComponent, LegendComponent, TitleComponent])

const metrics = ref({
  current_throughput_mbps: 0,
  active_users: 0,
  active_devices: 0,
  blocks_today: 0,
  dlp_hits_today: 0,
  high_risk_events_today: 0,
})

const appRanking = ref<any[]>([])
const userRiskRanking = ref<any[]>([])
const trafficTrend = ref<any[]>([])
const policyHitTrend = ref<any[]>([])
const deviceAppMapping = ref<any[]>([])
const vpnStats = ref<any>({})
const torStats = ref<any>({})
const trafficWindow = ref('24h')

let metricsTimer: number | null = null
let fullTimer: number | null = null

// Smooth number animation helper
function animateValue(key: string, target: number, isFloat: boolean) {
  const current = (metrics.value as any)[key]
  if (current === target) return
  const diff = target - current
  const steps = 8
  let step = 0
  const tick = () => {
    step++
    const t = step / steps
    const eased = t < 0.5 ? 2 * t * t : -1 + (4 - 2 * t) * t // easeInOutQuad
    const val = current + diff * eased
    ;(metrics.value as any)[key] = isFloat ? Number(val.toFixed(1)) : Math.round(val)
    if (step < steps) requestAnimationFrame(tick)
    else (metrics.value as any)[key] = target
  }
  requestAnimationFrame(tick)
}

const metricsCards = computed(() => [
  { label: '实时带宽 (Mbps)', value: metrics.value.current_throughput_mbps, display: metrics.value.current_throughput_mbps.toFixed(2), color: '#409EFF' },
  { label: '今日总流数', value: (metrics.value as any).total_flows_today ?? 0, display: String((metrics.value as any).total_flows_today ?? 0), color: '#67C23A' },
  { label: '今日活跃设备', value: metrics.value.active_devices, display: String(metrics.value.active_devices), color: '#E6A23C' },
  { label: '今日阻断', value: metrics.value.blocks_today, display: String(metrics.value.blocks_today), color: '#F56C6C' },
  { label: 'DLP 命中', value: metrics.value.dlp_hits_today, display: String(metrics.value.dlp_hits_today), color: '#E040FB' },
  { label: '高风险事件', value: metrics.value.high_risk_events_today, display: String(metrics.value.high_risk_events_today), color: '#FF5722' },
])

const bucketDuration: Record<string, number> = {
  '5m': 10, '1h': 60, '6h': 300, '12h': 900, '24h': 3600,
}

const trafficChartOption = computed(() => ({
  animation: true,
  animationDuration: 400,
  animationDurationUpdate: 300,
  animationEasingUpdate: 'cubicInOut' as const,
  tooltip: { trigger: 'axis', formatter: (params: any) => {
    const p = params[0]; const bytes = p?.data?.total_bytes ?? 0
    const mbps = (bytes * 8 / bucketDuration[trafficWindow.value] / 1e6).toFixed(2)
    return `${p.axisValue}<br/>${mbps} Mbps<br/>流数: ${p?.data?.flows ?? 0}`
  }},
  xAxis: {
    type: 'category',
    data: trafficTrend.value.map((t: any) => {
      const ts = t.timestamp || ''
      if (trafficWindow.value === '24h' || trafficWindow.value === '12h') return ts.slice(11, 16)
      return ts.slice(11, 19)
    }),
  },
  yAxis: { type: 'value', name: 'Mbps' },
  series: [{
    type: 'line', smooth: true,
    data: trafficTrend.value.map((t: any) => {
      const mbps = (t.total_bytes || 0) * 8 / bucketDuration[trafficWindow.value] / 1e6
      return { value: mbps, total_bytes: t.total_bytes, flows: t.flows }
    }),
    areaStyle: { opacity: 0.15 }, lineStyle: { width: 2 }, itemStyle: { color: '#409EFF' },
  }],
}))

const policyChartOption = computed(() => ({
  animation: true,
  animationDuration: 400,
  animationDurationUpdate: 300,
  animationEasingUpdate: 'cubicInOut' as const,
  tooltip: { trigger: 'axis' },
  legend: { data: ['allow', 'block', 'alert'] },
  xAxis: { type: 'category', data: [...new Set(policyHitTrend.value.map((t: any) => t.timestamp?.slice(11, 16) || ''))] },
  yAxis: { type: 'value', name: '命中次数' },
  series: ['allow', 'block', 'alert'].map(action => ({
    name: action, type: 'bar', stack: 'total',
    data: policyHitTrend.value.filter((t: any) => t.action === action).map((t: any) => t.hits || 0),
  })),
}))

function formatBytes(bytes: number): string {
  if (!bytes) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let i = 0
  let val = bytes
  while (val >= 1024 && i < units.length - 1) { val /= 1024; i++ }
  return `${val.toFixed(1)} ${units[i]}`
}

function riskTagType(level: string): 'success' | 'warning' | 'danger' | 'info' {
  const map: Record<string, 'success' | 'warning' | 'danger' | 'info'> = { low: 'success', medium: 'warning', high: 'danger', critical: 'danger' }
  return map[level] || 'info'
}

function confidenceTagType(conf: number): 'success' | 'warning' | 'danger' | 'info' {
  if (conf >= 80) return 'success'
  if (conf >= 50) return 'warning'
  if (conf > 0) return 'danger'
  return 'info'
}

function riskLevelLabel(level: string): string {
  const map: Record<string, string> = { low: '低风险', medium: '中风险', high: '高风险', critical: '严重风险' }
  return map[level] || level
}

function appTagType(appId: string): string {
  const m: Record<string, string> = { https: 'success', http: '', dns: 'primary', mdns: 'primary', llmnr: 'info',
    ssh: 'warning', telnet: 'danger', rdp: 'danger', smb: 'warning', dhcp_srv: 'info' }
  return m[appId] || ''
}

async function fetchTrafficTrend() {
  try {
    const { data } = await api.getTrafficTrend(trafficWindow.value)
    trafficTrend.value = data
  } catch { /* ignore */ }
}

async function fetchMetrics() {
  try {
    const { data } = await api.getMetrics()
    animateValue('current_throughput_mbps', data.current_throughput_mbps || 0, true)
    ;(metrics.value as any).total_flows_today = data.total_flows_today || 0
    animateValue('active_devices', data.active_devices || 0, false)
    animateValue('blocks_today', data.blocks_today || 0, false)
    animateValue('dlp_hits_today', data.dlp_hits_today || 0, false)
    animateValue('high_risk_events_today', data.high_risk_events_today || 0, false)
  } catch { /* ignore */ }
}

async function fetchFullData() {
  try {
    const [aRes, uRes, pRes, dRes, vRes, tRes] = await Promise.all([
      api.getAppRanking(20),
      api.getUserRiskRanking(20),
      api.getPolicyHitTrend(24),
      api.getDeviceAppMapping(5),
      api.getVPNStats(),
      api.getTorStats(),
    ])
    appRanking.value = aRes.data
    userRiskRanking.value = uRes.data
    policyHitTrend.value = pRes.data
    deviceAppMapping.value = dRes.data
    vpnStats.value = vRes.data
    torStats.value = tRes.data
  } catch { /* ignore */ }
  fetchTrafficTrend()
}

onMounted(() => {
  // Fast metrics refresh — every 3 seconds for real-time feel
  fetchMetrics()
  metricsTimer = window.setInterval(fetchMetrics, 3000)

  // Full data refresh — every 10 seconds
  fetchFullData()
  fullTimer = window.setInterval(fetchFullData, 10000)
})

onUnmounted(() => {
  if (metricsTimer) clearInterval(metricsTimer)
  if (fullTimer) clearInterval(fullTimer)
})
</script>

<style lang="scss" scoped>
.dashboard {
  .metrics-row { margin-bottom: 16px; }
  .vpn-banner-row { margin-bottom: 16px; }
  .charts-row { margin-bottom: 16px; }
  .rankings-row { margin-bottom: 16px; }
}

.metric-card {
  text-align: center;

  .metric-value {
    font-size: 28px;
    font-weight: bold;
    transition: all 0.3s ease;

    .metric-num {
      display: inline-block;
      transition: transform 0.2s ease;
    }
  }

  .metric-label {
    color: #909399;
    font-size: 13px;
    margin-top: 4px;
  }
}

.fixed-table-card {
  :deep(.el-card__body) {
    overflow: hidden;
  }
}

.vpn-banner-card {
  border-left: 4px solid #F56C6C;
}
</style>
