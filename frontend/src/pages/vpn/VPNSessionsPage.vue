<template>
  <div class="vpn-page">
    <div class="page-header">
      <h2>VPN / 代理识别</h2>
      <div class="header-actions">
        <el-select v-model="confidenceFilter" size="small" style="width:140px" @change="fetchData">
          <el-option label="全部 (≥0)" :value="0" />
          <el-option label="中置信 (≥50%)" :value="0.5" />
          <el-option label="高置信 (≥70%)" :value="0.7" />
          <el-option label="极高置信 (≥85%)" :value="0.85" />
        </el-select>
        <el-button type="primary" size="small" @click="triggerDetection" :loading="detecting">
          <el-icon><Search /></el-icon> 触发检测
        </el-button>
      </div>
    </div>

    <!-- Stats cards -->
    <el-row :gutter="16" class="stats-row">
      <el-col :span="6">
        <el-card shadow="hover" class="stat-card">
          <div class="stat-num" style="color:#409EFF">{{ stats.total_flows_today?.toLocaleString() || 0 }}</div>
          <div class="stat-label">今日总流量</div>
        </el-card>
      </el-col>
      <el-col :span="6">
        <el-card shadow="hover" class="stat-card">
          <div class="stat-num" style="color:#F56C6C">{{ stats.vpn_detected_today?.toLocaleString() || 0 }}</div>
          <div class="stat-label">VPN 检测数</div>
        </el-card>
      </el-col>
      <el-col :span="6">
        <el-card shadow="hover" class="stat-card">
          <div class="stat-num" style="color:#E6A23C">{{ stats.vpn_rate || 0 }}%</div>
          <div class="stat-label">VPN 占比</div>
        </el-card>
      </el-col>
      <el-col :span="6">
        <el-card shadow="hover" class="stat-card">
          <div class="stat-num" style="color:#67C23A">{{ vpnSessionCount }}</div>
          <div class="stat-label">当前查询结果</div>
        </el-card>
      </el-col>
    </el-row>

    <!-- VPN Type distribution -->
    <el-row :gutter="16" class="chart-row" v-if="stats.top_vpn_types?.length">
      <el-col :span="24">
        <el-card shadow="hover">
          <template #header>VPN 类型分布</template>
          <div style="display:flex; gap:12px; flex-wrap:wrap;">
            <el-tag
              v-for="t in stats.top_vpn_types" :key="t.type"
              :type="vpnTypeColor(t.type)"
              size="large"
            >{{ t.type }} ({{ t.count }})</el-tag>
          </div>
        </el-card>
      </el-col>
    </el-row>

    <!-- Sessions table -->
    <el-card shadow="hover" class="table-card">
      <template #header>
        <div style="display:flex; justify-content:space-between; align-items:center;">
          <span>实时 VPN 会话 ({{ confidenceFilter >= 0.5 ? '≥' + (confidenceFilter * 100).toFixed(0) + '%' : '全部' }})</span>
          <el-input v-model="userFilter" placeholder="搜索用户" size="small" style="width:200px" clearable @change="fetchData" />
        </div>
      </template>
      <el-table :data="sessions" stripe size="small" max-height="500" row-key="trace_id"
        highlight-current-row @row-click="openReport">
        <el-table-column prop="event_time" label="时间" width="170" />
        <el-table-column prop="user_id" label="用户" width="120" show-overflow-tooltip />
        <el-table-column label="源 IP → 远端" min-width="260">
          <template #default="{ row }">
            <span style="font-family:monospace;font-size:12px;">
              {{ row.src_ip }}:{{ row.src_port }} → {{ row.dst_ip }}:{{ row.dst_port }}
            </span>
          </template>
        </el-table-column>
        <el-table-column prop="protocol" label="协议" width="60" />
        <el-table-column label="VPN 概率" width="110">
          <template #default="{ row }">
            <el-progress :percentage="Math.round(row.vpn_probability * 100)" :color="probColor(row.vpn_probability)" :stroke-width="16">
              <span style="font-size:11px;">{{ (row.vpn_probability * 100).toFixed(0) }}%</span>
            </el-progress>
          </template>
        </el-table-column>
        <el-table-column prop="vpn_type" label="类型" width="130">
          <template #default="{ row }">
            <el-tag :type="vpnTypeColor(row.vpn_type)" size="small">{{ row.vpn_type }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column label="流量" width="120">
          <template #default="{ row }">
            {{ formatBytes((row.bytes_up || 0) + (row.bytes_down || 0)) }}
          </template>
        </el-table-column>
        <el-table-column label="时长" width="80">
          <template #default="{ row }">
            {{ formatDuration(row.duration_ms) }}
          </template>
        </el-table-column>
      </el-table>
      <div style="margin-top:12px; text-align:right;">
        <el-pagination
          v-model:current-page="page"
          :page-size="pageSize"
          :total="vpnSessionCount"
          layout="prev, pager, next"
          small
          @current-change="fetchSessions"
        />
      </div>
    </el-card>

    <!-- Confidence Report Dialog -->
    <el-dialog v-model="reportVisible" title="VPN 置信报告" width="680px" top="5vh">
      <template v-if="reportRow">
        <!-- Probability gauge -->
        <div class="report-gauge">
          <div class="gauge-ring" :style="{ '--prob': reportRow.vpn_probability }">
            <div class="gauge-inner">
              <div class="gauge-value" :style="{ color: probColor(reportRow.vpn_probability) }">
                {{ (reportRow.vpn_probability * 100).toFixed(1) }}%
              </div>
              <div class="gauge-label">VPN 置信度</div>
            </div>
          </div>
          <div class="gauge-verdict">
            <el-tag :type="verdictType(reportRow.vpn_probability)" size="large">
              {{ verdictText(reportRow.vpn_probability) }}
            </el-tag>
            <div class="verdict-detail">
              阈值 {{ ((reportRow.threshold || 0.5) * 100).toFixed(0) }}%，
              {{ reportRow.vpn_probability >= (reportRow.threshold || 0.5) ? '已标记为 VPN 流量' : '未达到告警阈值' }}
            </div>
          </div>
        </div>

        <el-divider />

        <!-- Traffic analysis -->
        <el-descriptions :column="3" border size="small" title="流量分析">
          <el-descriptions-item label="上行流量">{{ formatBytes(reportRow.bytes_up || 0) }}</el-descriptions-item>
          <el-descriptions-item label="下行流量">{{ formatBytes(reportRow.bytes_down || 0) }}</el-descriptions-item>
          <el-descriptions-item label="总流量">{{ formatBytes((reportRow.bytes_up || 0) + (reportRow.bytes_down || 0)) }}</el-descriptions-item>
          <el-descriptions-item label="上行包数">{{ (reportRow.packets_up || 0).toLocaleString() }}</el-descriptions-item>
          <el-descriptions-item label="下行包数">{{ (reportRow.packets_down || 0).toLocaleString() }}</el-descriptions-item>
          <el-descriptions-item label="流速">{{ formatBps(reportRow) }}</el-descriptions-item>
          <el-descriptions-item label="平均包大小">{{ formatBytes(reportPktSize) }}</el-descriptions-item>
          <el-descriptions-item label="下行/上行比">{{ reportDownUpRatio }}</el-descriptions-item>
          <el-descriptions-item label="时长">{{ formatDuration(reportRow.duration_ms) }}</el-descriptions-item>
        </el-descriptions>

        <el-divider />

        <!-- Connection info -->
        <el-descriptions :column="3" border size="small" title="连接信息">
          <el-descriptions-item label="协议">{{ (reportRow.protocol || '').toUpperCase() }}</el-descriptions-item>
          <el-descriptions-item label="源地址">{{ reportRow.src_ip }}:{{ reportRow.src_port }}</el-descriptions-item>
          <el-descriptions-item label="远端地址">{{ reportRow.dst_ip }}:{{ reportRow.dst_port }}</el-descriptions-item>
          <el-descriptions-item label="用户">{{ reportRow.user_id || '-' }}</el-descriptions-item>
          <el-descriptions-item label="设备">{{ reportRow.device_id || '-' }}</el-descriptions-item>
          <el-descriptions-item label="应用">{{ reportRow.app_id || '-' }}</el-descriptions-item>
          <el-descriptions-item label="分类">{{ reportRow.vpn_type }}</el-descriptions-item>
          <el-descriptions-item label="时间">{{ reportRow.event_time }}</el-descriptions-item>
          <el-descriptions-item label="Trace ID" :span="2">
            <span style="font-family:monospace;font-size:11px;">{{ reportRow.trace_id }}</span>
          </el-descriptions-item>
        </el-descriptions>

        <!-- Feature Contributions -->
        <template v-if="explainData">
          <el-divider />
          <div style="margin-bottom:8px;font-weight:600;font-size:14px;">预测特征贡献（为什么判定为 VPN）</div>
          <div style="font-size:12px;color:#909399;margin-bottom:12px;">
            正向贡献（蓝色）= 推高 VPN 概率，负向贡献（灰色）= 降低 VPN 概率。
            模型综合 78 维特征得出最终置信度 {{ (explainData.vpn_probability * 100).toFixed(0) }}%。
          </div>
          <div style="display:flex;flex-wrap:wrap;gap:8px;">
            <div
              v-for="f in explainData.top_features" :key="f.feature"
              style="display:flex;align-items:center;gap:8px;width:calc(50% - 4px);"
            >
              <div
                :style="{
                  width: Math.min(Math.abs(f.contribution) * 500, 120) + 'px',
                  height: '6px',
                  borderRadius: '3px',
                  background: f.contribution > 0 ? '#409EFF' : '#C0C4CC',
                  flexShrink: 0,
                }"
              />
              <el-tooltip :content="f.description" placement="top" :show-after="300">
                <span style="font-size:12px;cursor:help;flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">
                  {{ f.feature }}
                  <span :style="{color: f.contribution > 0 ? '#409EFF' : '#909399'}">
                    {{ f.contribution > 0 ? '+' : '' }}{{ f.contribution.toFixed(4) }}
                  </span>
                </span>
              </el-tooltip>
            </div>
          </div>
        </template>
        <div v-else-if="explainLoading" style="text-align:center;padding:12px;color:#909399;">
          <el-icon class="is-loading"><Loading /></el-icon> 正在分析特征贡献...
        </div>

        <!-- Remote IP Profile -->
        <template v-if="remoteProfile">
          <el-divider />
          <el-descriptions :column="3" border size="small" title="远端 IP 画像">
            <el-descriptions-item label="ASN">{{ remoteProfile.asn || '-' }}</el-descriptions-item>
            <el-descriptions-item label="国家/地区">{{ remoteProfile.country || '-' }}</el-descriptions-item>
            <el-descriptions-item label="云厂商">{{ remoteProfile.cloud_vendor || '-' }}</el-descriptions-item>
            <el-descriptions-item label="VPN 流数">{{ remoteProfile.vpn_flow_count || 0 }}</el-descriptions-item>
            <el-descriptions-item label="关联用户数">{{ remoteProfile.unique_users || 0 }}</el-descriptions-item>
            <el-descriptions-item label="风险评分">
              <span :style="{ color: (remoteProfile.risk_score || 0) >= 70 ? '#F56C6C' : (remoteProfile.risk_score || 0) >= 40 ? '#E6A23C' : '#67C23A' }">
                {{ remoteProfile.risk_score ?? '-' }}
              </span>
            </el-descriptions-item>
          </el-descriptions>
        </template>
        <div v-else-if="profileLoading" style="text-align:center;padding:12px;color:#909399;">
          <el-icon class="is-loading"><Loading /></el-icon> 正在获取远端 IP 画像...
        </div>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { ref, computed, onMounted, onUnmounted } from 'vue'
import { ElMessage } from 'element-plus'
import { api } from '@/api/client'

const stats = ref<any>({})
const sessions = ref<any[]>([])
const confidenceFilter = ref(0.5)
const userFilter = ref('')
const page = ref(1)
const pageSize = ref(50)
const vpnSessionCount = ref(0)
const detecting = ref(false)
let refreshTimer: number | undefined
let sessionTimer: number | undefined

// ─── Confidence Report ───────────────────────────────────────────
const reportVisible = ref(false)
const reportRow = ref<any>(null)
const remoteProfile = ref<any>(null)
const profileLoading = ref(false)
const explainData = ref<any>(null)
const explainLoading = ref(false)

const reportPktSize = computed(() => {
  const r = reportRow.value; if (!r) return 0
  const totalPkts = (r.packets_up || 0) + (r.packets_down || 0)
  const totalBytes = (r.bytes_up || 0) + (r.bytes_down || 0)
  return totalPkts > 0 ? Math.round(totalBytes / totalPkts) : 0
})
const reportDownUpRatio = computed(() => {
  const r = reportRow.value; if (!r) return '-'
  const up = r.bytes_up || 0
  if (up === 0) return r.bytes_down > 0 ? '∞' : '1:1'
  return (r.bytes_down / up).toFixed(2)
})

function openReport(row: any) {
  reportRow.value = row
  reportVisible.value = true
  remoteProfile.value = null
  profileLoading.value = true
  explainData.value = null
  explainLoading.value = true
  api.getVPNRemoteIPProfile(row.dst_ip).then(({ data }: any) => {
    remoteProfile.value = data
  }).catch(() => {}).finally(() => {
    profileLoading.value = false
  })
  api.getVPNExplain(row.trace_id).then(({ data }: any) => {
    explainData.value = data
  }).catch(() => {}).finally(() => {
    explainLoading.value = false
  })
}

function verdictType(p: number): 'danger' | 'warning' | 'success' | 'info' {
  if (p >= 0.85) return 'danger'
  if (p >= 0.7) return 'warning'
  if (p >= 0.5) return 'info'
  return 'success'
}
function verdictText(p: number): string {
  if (p >= 0.85) return '极高风险 — 几乎确定是 VPN/代理'
  if (p >= 0.7) return '高风险 — 很可能是 VPN/代理'
  if (p >= 0.5) return '可疑 — 存在 VPN/代理特征'
  return '正常流量'
}
function formatBps(row: any): string {
  const dur = (row.duration_ms || 1000) / 1000
  const total = (row.bytes_up || 0) + (row.bytes_down || 0)
  const bps = (total * 8) / dur
  if (bps >= 1e9) return (bps / 1e9).toFixed(2) + ' Gbps'
  if (bps >= 1e6) return (bps / 1e6).toFixed(1) + ' Mbps'
  if (bps >= 1e3) return (bps / 1e3).toFixed(1) + ' Kbps'
  return bps.toFixed(0) + ' bps'
}

function formatBytes(bytes: number): string {
  if (!bytes) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let i = 0; let val = bytes
  while (val >= 1024 && i < units.length - 1) { val /= 1024; i++ }
  return `${val.toFixed(1)} ${units[i]}`
}

function formatDuration(ms: number): string {
  if (!ms) return '-'
  const s = ms / 1000
  if (s < 60) return `${s.toFixed(0)}s`
  if (s < 3600) return `${Math.floor(s / 60)}m${Math.floor(s % 60)}s`
  return `${Math.floor(s / 3600)}h${Math.floor((s % 3600) / 60)}m`
}

function probColor(p: number): string {
  if (p >= 0.85) return '#F56C6C'
  if (p >= 0.7) return '#E6A23C'
  if (p >= 0.5) return '#409EFF'
  return '#909399'
}

function vpnTypeColor(t: string): 'danger' | 'warning' | 'success' | 'info' | 'primary' {
  const m: Record<string, string> = {
    openvpn: 'danger', wireguard: 'danger', ipsec: 'danger',
    trojan: 'danger', shadowsocks: 'warning', v2ray: 'warning',
    unknown_tunnel: 'warning', suspected_tunnel: 'info',
    normal: 'success', pptp: 'danger', l2tp: 'warning',
    openvpn_tcp: 'danger', hysteria: 'danger',
  }
  return (m[t] || 'info') as any
}

async function fetchStats() {
  try { const { data } = await api.getVPNStats(); stats.value = data } catch { /* */ }
}

async function fetchSessions() {
  try {
    const { data } = await api.getVPNSessions({
      confidence_min: confidenceFilter.value,
      user_id: userFilter.value,
      limit: pageSize.value,
      offset: (page.value - 1) * pageSize.value,
    })
    sessions.value = data
    vpnSessionCount.value = data.length
  } catch { /* */ }
}

async function fetchData() {
  await Promise.all([fetchStats(), fetchSessions()])
}

async function triggerDetection() {
  detecting.value = true
  try {
    const { data } = await api.triggerVPNDetection({
      threshold: 0.5,
      lookback_minutes: 5,
    })
    ElMessage.success(`检测完成: ${data.total} 条流, 发现 ${data.vpn_count} 条 VPN`)
    await fetchData()
  } catch {
    ElMessage.error('检测失败')
  } finally { detecting.value = false }
}

onMounted(() => {
  fetchData()
  // 每 10 秒自动刷新 stats
  refreshTimer = window.setInterval(fetchStats, 10000)
  // 每 30 秒自动刷新 sessions
  sessionTimer = window.setInterval(fetchSessions, 30000)
})

onUnmounted(() => {
  if (refreshTimer) clearInterval(refreshTimer)
  if (sessionTimer) clearInterval(sessionTimer)
})
</script>

<style lang="scss" scoped>
.vpn-page {
  .page-header {
    display: flex; justify-content: space-between; align-items: center;
    margin-bottom: 16px;
    h2 { margin: 0; }
    .header-actions { display: flex; gap: 8px; }
  }
  .stats-row { margin-bottom: 16px; }
  .chart-row { margin-bottom: 16px; }
  .stat-card {
    text-align: center;
    .stat-num { font-size: 28px; font-weight: bold; }
    .stat-label { color: #909399; font-size: 13px; margin-top: 4px; }
  }
  .table-card { margin-top: 16px; }
}

/* Confidence Report */
.report-gauge {
  display: flex; align-items: center; gap: 40px; padding: 8px 0;
}
.gauge-ring {
  --prob: 0.5;
  width: 140px; height: 140px; flex-shrink: 0;
  border-radius: 50%;
  background: conic-gradient(
    from 0deg,
    #67C23A 0deg,
    #E6A23C calc(var(--prob) * 360deg * 0.6),
    #F56C6C calc(var(--prob) * 360deg * 0.85),
    #F56C6C calc(var(--prob) * 360deg),
    #dcdfe6 calc(var(--prob) * 360deg)
  );
  display: flex; align-items: center; justify-content: center;
}
.gauge-inner {
  width: 108px; height: 108px; border-radius: 50%;
  background: #fff;
  display: flex; flex-direction: column; align-items: center; justify-content: center;
}
.gauge-value { font-size: 28px; font-weight: 800; line-height: 1.1; }
.gauge-label { font-size: 12px; color: #909399; margin-top: 2px; }
.gauge-verdict { display: flex; flex-direction: column; gap: 8px; }
.verdict-detail { font-size: 13px; color: #606266; }
</style>
