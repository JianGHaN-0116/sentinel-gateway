<template>
  <div class="tor-page">
    <!-- Version indicator — if you don't see this, you're on an old cached page -->
    <div style="background:#f0f9eb;border:1px solid #67c23a;border-radius:4px;padding:4px 12px;margin-bottom:12px;font-size:13px;color:#67c23a;">
      ✅ Tor 检测页面 v3 — 已修复统计数字 | 实时数据 + MAC/IP 定位 | 已加载: {{ stats.total_sessions_today ?? 0 }} 条会话
    </div>

    <!-- Stats bar -->
    <el-row :gutter="16" class="stats-row">
      <el-col :span="6">
        <el-statistic title="今日 Pcap 文件" :value="stats.total_pcaps_today ?? 0" :value-style="{ fontSize: '22px', fontWeight: 700, color: '#303133' }">
          <template #prefix><el-icon><Folder /></el-icon></template>
        </el-statistic>
      </el-col>
      <el-col :span="6">
        <el-statistic title="今日会话总数" :value="stats.total_sessions_today ?? 0" :value-style="{ fontSize: '22px', fontWeight: 700, color: '#303133' }">
          <template #prefix><el-icon><List /></el-icon></template>
        </el-statistic>
      </el-col>
      <el-col :span="6">
        <el-statistic title="Tor 会话检出" :value="stats.tor_detected_today ?? 0" :value-style="{ fontSize: '22px', fontWeight: 700, color: stats.tor_detected_today > 0 ? '#f56c6c' : '#303133' }">
          <template #prefix><el-icon><Hide /></el-icon></template>
        </el-statistic>
      </el-col>
      <el-col :span="6">
        <el-statistic title="Tor 检出率" :value="stats.tor_rate ?? 0" :value-style="{ fontSize: '22px', fontWeight: 700, color: '#303133' }">
          <template #prefix><el-icon><TrendCharts /></el-icon></template>
          <template #suffix>%</template>
        </el-statistic>
      </el-col>
    </el-row>

    <!-- Actions bar -->
    <el-row :gutter="16" class="actions-row" style="margin-top: 16px;">
      <el-col :span="24">
        <el-card shadow="never">
          <div style="display: flex; justify-content: space-between; align-items: center;">
            <div>
              <el-switch v-model="autoRefresh" active-text="实时刷新" style="margin-right: 16px;" @change="onAutoRefreshChange" />
              <span v-if="autoRefresh" style="color: #67c23a; font-size: 12px; margin-right: 16px;">
                <el-icon><Loading /></el-icon> 每 5 秒自动更新
              </span>
              <el-input
                v-model="filterLabel"
                placeholder="筛选标签 (normal / tor)"
                clearable
                style="width: 150px; margin-right: 8px;"
                size="small"
                @change="fetchData"
              />
            </div>
            <el-button type="primary" size="small" :loading="detecting" @click="triggerDetection">
              <el-icon><Refresh /></el-icon>
              手动检测最新 Pcap
            </el-button>
          </div>
        </el-card>
      </el-col>
    </el-row>

    <!-- Sessions table -->
    <el-row :gutter="16" style="margin-top: 16px;">
      <el-col :span="24">
        <el-card shadow="hover">
          <template #header>
            <span>Tor 检测记录</span>
            <span v-if="lastRefresh" style="color:#909399;font-size:12px;margin-left:12px;">
              上次更新: {{ lastRefresh }}
            </span>
          </template>
          <el-table :data="sessions" stripe v-loading="loading" style="width: 100%;" size="small">
            <el-table-column prop="event_time" label="检测时间" width="160" />
            <el-table-column label="源 MAC → 目标 MAC" width="230">
              <template #default="{ row }">
                <span style="font-family: monospace; font-size: 12px;">
                  {{ row.src_mac || '??' }}
                </span>
                <el-icon style="margin: 0 4px; color: #909399;"><Right /></el-icon>
                <span style="font-family: monospace; font-size: 12px;">
                  {{ row.dst_mac || '??' }}
                </span>
              </template>
            </el-table-column>
            <el-table-column label="源 IP:端口 → 目标 IP:端口" min-width="280">
              <template #default="{ row }">
                <span style="font-family: monospace; font-size: 12px;">
                  {{ row.src_ip || '?' }}:{{ row.src_port }}
                </span>
                <el-icon style="margin: 0 4px; color: #909399;"><Right /></el-icon>
                <span style="font-family: monospace; font-size: 12px;">
                  {{ row.dst_ip || '?' }}:{{ row.dst_port }}
                </span>
                <el-tag size="small" style="margin-left: 4px;">{{ row.protocol }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="label" label="结果" width="80" align="center">
              <template #default="{ row }">
                <el-tag :type="row.prediction === 1 ? 'danger' : 'success'" size="small" effect="dark">
                  {{ row.label === 'tor' ? 'Tor' : row.label === 'normal' ? '正常' : row.label }}
                </el-tag>
              </template>
            </el-table-column>
          </el-table>

          <div class="pagination-wrap">
            <el-pagination
              v-model:current-page="page"
              :page-size="pageSize"
              :total="total"
              layout="prev, pager, next, total"
              @current-change="fetchSessions"
            />
          </div>
        </el-card>
      </el-col>
    </el-row>

    <!-- Detection result dialog -->
    <el-dialog v-model="resultDialogVisible" title="手动检测结果" width="500px">
      <template v-if="detectResult">
        <el-descriptions :column="1" border size="small">
          <el-descriptions-item label="Pcap 文件">{{ detectResult.pcap_path }}</el-descriptions-item>
          <el-descriptions-item label="会话总数">{{ detectResult.total_sessions }}</el-descriptions-item>
          <el-descriptions-item label="Tor 会话">{{ detectResult.tor_sessions }}</el-descriptions-item>
          <el-descriptions-item label="正常会话">{{ detectResult.normal_sessions }}</el-descriptions-item>
          <el-descriptions-item label="耗时">{{ detectResult.elapsed_ms }} ms</el-descriptions-item>
        </el-descriptions>
        <div v-if="detectResult.error" style="color: #f56c6c; margin-top: 12px;">
          错误: {{ detectResult.error }}
        </div>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { ref, onMounted, onUnmounted } from 'vue'
import { api } from '@/api/client'

const stats = ref<any>({})
const sessions = ref<any[]>([])
const loading = ref(false)
const detecting = ref(false)
const detectResult = ref<any>(null)
const resultDialogVisible = ref(false)
const lastRefresh = ref('')

const filterLabel = ref('')
const page = ref(1)
const pageSize = 50
const total = ref(0)
const autoRefresh = ref(true)

let refreshTimer: number | null = null

async function fetchStats() {
  try {
    const res = await api.getTorStats()
    stats.value = res.data
  } catch(e: any) { console.error('[TorPage] fetchStats failed:', e?.response?.status, e?.message) }
}

async function fetchSessions() {
  loading.value = true
  try {
    const params: any = { limit: pageSize, offset: (page.value - 1) * pageSize }
    if (filterLabel.value) params.label = filterLabel.value
    const res = await api.getTorSessions(params)
    sessions.value = res.data
    total.value = stats.value.total_sessions_today ?? 0
    lastRefresh.value = new Date().toLocaleTimeString()
  } catch(e: any) { console.error('[TorPage] fetchSessions failed:', e?.response?.status, e?.message) }
  loading.value = false
}

async function fetchData() {
  await fetchStats()
  await fetchSessions()
}

function onAutoRefreshChange(val: boolean | string | number) {
  if (val) {
    startRefresh()
  } else {
    stopRefresh()
  }
}

function startRefresh() {
  stopRefresh()
  refreshTimer = window.setInterval(fetchData, 5000)
}

function stopRefresh() {
  if (refreshTimer) {
    clearInterval(refreshTimer)
    refreshTimer = null
  }
}

async function triggerDetection() {
  detecting.value = true
  try {
    const res = await api.triggerTorDetection()
    detectResult.value = res.data
    resultDialogVisible.value = true
    await fetchData()
  } catch {
    detectResult.value = { error: '检测请求失败' }
    resultDialogVisible.value = true
  }
  detecting.value = false
}

onMounted(() => {
  fetchData()
  if (autoRefresh.value) startRefresh()
})

onUnmounted(() => {
  stopRefresh()
})
</script>

<style scoped>
.tor-page {
  padding: 4px;
}
.stat-value {
  font-size: 22px;
  font-weight: 700;
  color: #303133;
}
.tor-hit {
  color: #f56c6c;
}
.pagination-wrap {
  margin-top: 16px;
  display: flex;
  justify-content: flex-end;
}
</style>
