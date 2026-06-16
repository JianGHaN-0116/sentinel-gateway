<template>
  <div class="page-container">
    <div class="page-header">
      <h2>审计报告</h2>
      <el-radio-group v-model="mode" size="small">
        <el-radio-button label="data">📊 数据报告</el-radio-button>
        <el-radio-button label="ai">🤖 AI 增强报告</el-radio-button>
      </el-radio-group>
    </div>

    <el-row :gutter="16">
      <el-col :span="8">
        <el-card>
          <template #header>日报</template>
          <p style="color:#909399;margin-bottom:16px;">今日高风险用户、应用排行、DLP 命中统计</p>
          <el-button type="primary" @click="generate('daily')" :loading="loading === 'daily'">
            {{ mode === 'ai' ? 'AI 生成日报' : '生成日报' }}
          </el-button>
        </el-card>
      </el-col>
      <el-col :span="8">
        <el-card>
          <template #header>周报</template>
          <p style="color:#909399;margin-bottom:16px;">本周流量趋势、策略命中排行、异常行为汇总</p>
          <el-button type="primary" @click="generate('weekly')" :loading="loading === 'weekly'">
            {{ mode === 'ai' ? 'AI 生成周报' : '生成周报' }}
          </el-button>
        </el-card>
      </el-col>
      <el-col :span="8">
        <el-card>
          <template #header>月报</template>
          <p style="color:#909399;margin-bottom:16px;">月度安全态势、用户行为画像、整改建议</p>
          <el-button type="primary" @click="generate('monthly')" :loading="loading === 'monthly'">
            {{ mode === 'ai' ? 'AI 生成月报' : '生成月报' }}
          </el-button>
        </el-card>
      </el-col>
    </el-row>

    <!-- Report preview -->
    <el-card v-if="currentReport" class="report-preview-card" style="margin-top:16px">
      <template #header>
        <div style="display:flex;justify-content:space-between;align-items:center;">
          <span>{{ reportLabel }} — {{ currentReport.period?.start?.slice(0,10) || '' }} 至 {{ currentReport.period?.end?.slice(0,10) || '' }}</span>
          <div>
            <el-button size="small" @click="downloadCSV" v-if="mode === 'data'">导出 CSV</el-button>
            <el-button size="small" @click="copyReport">复制内容</el-button>
            <el-button size="small" type="info" @click="currentReport = null">关闭</el-button>
          </div>
        </div>
      </template>

      <!-- Data report view -->
      <template v-if="mode === 'data' && currentReport.summary">
        <el-alert :title="currentReport.summary" type="info" :closable="false" style="margin-bottom:16px" />

        <el-row :gutter="16">
          <el-col :span="6" v-for="m in dataMetrics" :key="m.label">
            <el-statistic :value="m.value" :title="m.label" />
          </el-col>
        </el-row>

        <el-row :gutter="16" style="margin-top:16px">
          <el-col :span="12">
            <el-card shadow="never" v-if="currentReport.top_apps?.length">
              <template #header>TOP 10 应用</template>
              <el-table :data="currentReport.top_apps" size="small" max-height="300">
                <el-table-column prop="app" label="应用" />
                <el-table-column prop="flows" label="流量数" width="100" sortable />
                <el-table-column label="流量" width="120">
                  <template #default="{ row }">{{ formatBytes(row.bytes) }}</template>
                </el-table-column>
              </el-table>
            </el-card>
          </el-col>
          <el-col :span="12">
            <el-card shadow="never" v-if="currentReport.top_risk_users?.length">
              <template #header>TOP 10 高风险用户</template>
              <el-table :data="currentReport.top_risk_users" size="small" max-height="300">
                <el-table-column prop="user" label="用户" />
                <el-table-column prop="events" label="事件数" width="80" />
                <el-table-column label="平均风险" width="100">
                  <template #default="{ row }">
                    <el-tag :type="row.avg_risk >= 60 ? 'danger' : row.avg_risk >= 30 ? 'warning' : 'info'" size="small">
                      {{ row.avg_risk }}
                    </el-tag>
                  </template>
                </el-table-column>
              </el-table>
            </el-card>
          </el-col>
        </el-row>

        <el-card shadow="never" style="margin-top:16px" v-if="currentReport.top_vpn_types?.length">
          <template #header>VPN 类型分布</template>
          <div style="display:flex;gap:8px;flex-wrap:wrap;">
            <el-tag v-for="t in currentReport.top_vpn_types" :key="t.type" type="warning" size="large">
              {{ t.type }}: {{ t.count }}
            </el-tag>
          </div>
        </el-card>
      </template>

      <!-- AI report view -->
      <template v-if="mode === 'ai'">
        <div v-if="aiLoading" style="text-align:center;padding:40px;color:#909399;">
          <el-icon class="is-loading" style="font-size:32px;"><Loading /></el-icon>
          <p>AI 正在生成{{ reportLabel }}，请稍候...</p>
        </div>
        <div v-else class="markdown-body" v-html="renderedAIReport" />
      </template>
    </el-card>

    <!-- History -->
    <el-card style="margin-top:16px">
      <template #header>已生成报告</template>
      <el-table :data="reports" stripe size="small" max-height="400">
        <el-table-column prop="type" label="类型" width="80">
          <template #default="{ row }"><el-tag size="small">{{ labelMap[row.type] }}</el-tag></template>
        </el-table-column>
        <el-table-column prop="mode" label="模式" width="70">
          <template #default="{ row }"><span>{{ row.mode === 'ai' ? '🤖 AI' : '📊 数据' }}</span></template>
        </el-table-column>
        <el-table-column prop="created_at" label="生成时间" width="180" />
        <el-table-column prop="summary" label="摘要" min-width="300" show-overflow-tooltip />
        <el-table-column label="操作" width="140">
          <template #default="{ row }">
            <el-button size="small" @click="viewReport(row)">查看</el-button>
            <el-button size="small" type="danger" @click="deleteReport(row.id)">删除</el-button>
          </template>
        </el-table-column>
      </el-table>
      <el-empty v-if="reports.length === 0" description="暂无报告" />
    </el-card>
  </div>
</template>

<script setup lang="ts">
import { ref, computed } from 'vue'
import { ElMessage } from 'element-plus'
import { api } from '@/api/client'

const mode = ref<'data' | 'ai'>('data')
const loading = ref('')
const currentReport = ref<any>(null)
const aiLoading = ref(false)
const reportLabel = ref('')
const reports = ref<any[]>(loadReports())
const labelMap: Record<string, string> = { daily: '日报', weekly: '周报', monthly: '月报' }

function formatBytes(bytes: number): string {
  if (!bytes) return '0 B'
  const u = ['B', 'KB', 'MB', 'GB', 'TB']
  let i = 0, v = bytes
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++ }
  return `${v.toFixed(1)} ${u[i]}`
}

const dataMetrics = computed(() => {
  const r = currentReport.value; if (!r) return []
  return [
    { label: '总流量', value: r.total_flows?.toLocaleString() || '0' },
    { label: '活跃用户', value: r.active_users || 0 },
    { label: '活跃设备', value: r.active_devices || 0 },
    { label: 'VPN 检测', value: r.vpn_detected || 0 },
    { label: '高风险事件', value: r.high_risk_events || 0 },
    { label: '策略拦截', value: r.blocks || 0 },
    { label: 'DLP 命中', value: r.dlp_hits || 0 },
    { label: '总字节', value: formatBytes(r.total_bytes || 0) },
  ]
})

const renderedAIReport = computed(() => {
  const text = currentReport.value?.message || currentReport.value?.content || ''
  return text
    .replace(/\n/g, '<br>')
    .replace(/^#\s(.+)$/gm, '<h3>$1</h3>')
    .replace(/^##\s(.+)$/gm, '<h4>$1</h4>')
    .replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')
    .replace(/^\d\.\s(.+)$/gm, '<li>$1</li>')
    .replace(/(<li>.*<\/li>)/s, '<ul>$1</ul>')
})

function loadReports(): any[] {
  try { return JSON.parse(localStorage.getItem('sentinel_reports') || '[]') } catch { return [] }
}
function saveReports() { localStorage.setItem('sentinel_reports', JSON.stringify(reports.value)) }

async function generate(type: string) {
  loading.value = type
  reportLabel.value = labelMap[type] || type
  try {
    if (mode.value === 'data') {
      const endpoint = { daily: 'getDailyReport', weekly: 'getWeeklyReport', monthly: 'getMonthlyReport' }[type]!
      const { data } = await (api as any)[endpoint]()
      currentReport.value = data
    } else {
      currentReport.value = null
      aiLoading.value = true
      const { data } = await api.generateReport({ report_type: type })
      currentReport.value = data
      aiLoading.value = false
    }
    ElMessage.success(`${labelMap[type]}生成成功`)
    reports.value.unshift({
      id: Date.now(),
      type,
      mode: mode.value,
      created_at: new Date().toISOString(),
      summary: currentReport.value?.summary || currentReport.value?.message?.slice(0, 200) || '',
      _data: JSON.stringify(currentReport.value),
    })
    saveReports()
  } catch (e: any) {
    if (e?.response?.status === 412) {
      ElMessage.warning('AI 未配置：请在系统管理 → API 密钥 中添加 AI API Key，并在下方启用')
    } else {
      ElMessage.error('生成失败')
    }
  } finally {
    loading.value = ''
    if (mode.value === 'ai') aiLoading.value = false
  }
}

function viewReport(row: any) {
  mode.value = row.mode || 'data'
  reportLabel.value = labelMap[row.type] || row.type
  try { currentReport.value = JSON.parse(row._data || '{}') } catch { currentReport.value = row }
  // 滚动到报告区域
  setTimeout(() => {
    const el = document.querySelector('.report-preview-card')
    if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' })
  }, 100)
}
function deleteReport(id: number) {
  reports.value = reports.value.filter(r => r.id !== id)
  saveReports()
  ElMessage.success('已删除')
}
function copyReport() {
  const text = mode.value === 'data'
    ? currentReport.value?.summary || ''
    : (currentReport.value?.message || currentReport.value?.content || '')
  navigator.clipboard.writeText(text).then(() => ElMessage.success('已复制'))
}
function downloadCSV() {
  const r = currentReport.value; if (!r) return
  let csv = 'metric,value\n'
  csv += `总流量,${r.total_flows}\n活跃用户,${r.active_users}\n活跃设备,${r.active_devices}\n`
  csv += `VPN检测,${r.vpn_detected}\n高风险事件,${r.high_risk_events}\n`
  csv += `策略拦截,${r.blocks}\nDLP命中,${r.dlp_hits}\n`
  const blob = new Blob([csv], { type: 'text/csv' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a'); a.href = url; a.download = `${r.report_type}_report.csv`; a.click()
}
</script>

<style scoped>
.page-header {
  display: flex; justify-content: space-between; align-items: center;
  margin-bottom: 16px;
}
.page-header h2 { margin: 0; }
.markdown-body { line-height: 1.8; font-size: 14px; }
.markdown-body :deep(h3) { font-size: 18px; margin: 12px 0 8px; }
.markdown-body :deep(h4) { font-size: 15px; margin: 10px 0 6px; color: #409EFF; }
.markdown-body :deep(ul) { padding-left: 20px; }
</style>
