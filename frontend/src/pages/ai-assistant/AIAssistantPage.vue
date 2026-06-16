<template>
  <div class="page-container">
    <div class="page-header">
      <h2>AI 安全助手</h2>
      <el-tag v-if="aiStatus?.enabled" type="success">AI 已就绪: {{ aiStatus.provider }} / {{ aiStatus.model }}</el-tag>
      <el-tag v-else type="info">AI 未配置 — 请在「API 密钥」中添加并启用</el-tag>
      <el-button size="small" @click="checkStatus" :loading="statusLoading">检测状态</el-button>
    </div>

    <el-row :gutter="16">
      <el-col :span="12">
        <el-card>
          <template #header>AI 策略生成</template>
          <el-input v-model="nlInput" type="textarea" :rows="4" placeholder="用自然语言描述策略需求，例如：工作日 8 点到 18 点禁止学生访问游戏和短视频，教师不受限制。" />
          <el-button type="primary" style="margin-top:12px" @click="generatePolicy" :loading="genLoading">生成策略草案</el-button>
          <div v-if="policyResult" style="margin-top:16px">
            <el-alert :title="policyResult.explanation" type="success" :closable="false" />
            <pre style="background:#f5f7fa;padding:12px;border-radius:4px;margin-top:8px;overflow-x:auto">{{ JSON.stringify(policyResult.draft_rules, null, 2) }}</pre>
          </div>
        </el-card>
      </el-col>
      <el-col :span="12">
        <el-card>
          <template #header>AI 风险解释</template>
          <el-input v-model="eventDesc" type="textarea" :rows="4" placeholder="描述风险事件：用户 A 在 10 分钟内向外部网盘上传 1.8GB 数据，命中 42 个手机号和 3 个疑似 Token。" />
          <el-select v-model="eventType" style="width:200px;margin-top:12px"><el-option label="DLP 事件" value="dlp" /><el-option label="风险事件" value="risk" /><el-option label="策略命中" value="policy_hit" /><el-option label="异常行为" value="anomaly" /></el-select>
          <el-button type="primary" style="margin-left:8px" @click="explainEvent" :loading="explainLoading">分析事件</el-button>
          <div v-if="explainResult" style="margin-top:16px">
            <h4>风险分析</h4><p>{{ explainResult.risk_analysis }}</p>
            <h4 style="margin-top:8px">根因分析</h4><ul><li v-for="r in explainResult.root_causes" :key="r">{{ r }}</li></ul>
            <h4 style="margin-top:8px">建议措施</h4><ul><li v-for="s in explainResult.suggestions" :key="s">{{ s }}</li></ul>
          </div>
        </el-card>
      </el-col>
    </el-row>
    <el-row :gutter="16" style="margin-top:16px">
      <el-col :span="24">
        <el-card>
          <template #header>AI 报告生成（基于实时数据）</template>
          <el-select v-model="reportType"><el-option label="日报" value="daily" /><el-option label="周报" value="weekly" /><el-option label="月报" value="monthly" /></el-select>
          <el-button type="primary" style="margin-left:8px" @click="generateReport" :loading="reportLoading">AI 生成报告</el-button>
          <div v-if="reportResult" style="margin-top:16px" class="markdown-body" v-html="renderedReport" />
        </el-card>
      </el-col>
    </el-row>
  </div>
</template>

<script setup lang="ts">
import { ref, computed, onMounted } from 'vue'
import { ElMessage } from 'element-plus'
import { api } from '@/api/client'

const nlInput = ref('')
const genLoading = ref(false)
const policyResult = ref<any>(null)

const eventDesc = ref('')
const eventType = ref('dlp')
const explainLoading = ref(false)
const explainResult = ref<any>(null)

const reportType = ref('daily')
const reportLoading = ref(false)
const reportResult = ref<any>(null)

const aiStatus = ref<any>(null)
const statusLoading = ref(false)

const renderedReport = computed(() => {
  const text = reportResult.value?.message || reportResult.value?.content || ''
  return text
    .replace(/\n/g, '<br>')
    .replace(/^#\s(.+)$/gm, '<h3>$1</h3>')
    .replace(/^##\s(.+)$/gm, '<h4>$1</h4>')
    .replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')
    .replace(/^(\d)\.\s(.+)$/gm, '<strong>$1.</strong> $2')
})

async function checkStatus() {
  statusLoading.value = true
  try { const { data } = await api.getAIStatus(); aiStatus.value = data } finally { statusLoading.value = false }
}
async function generatePolicy() {
  if (!nlInput.value) return
  genLoading.value = true
  try { const { data } = await api.generatePolicy({ natural_language: nlInput.value }); policyResult.value = data; ElMessage.success('策略草案已生成') }
  catch (e: any) { if (e?.response?.status === 412) ElMessage.warning('AI 未配置') }
  finally { genLoading.value = false }
}
async function explainEvent() {
  if (!eventDesc.value) return
  explainLoading.value = true
  try { const { data } = await api.explainEvent({ event_description: eventDesc.value, event_type: eventType.value }); explainResult.value = data }
  catch (e: any) { if (e?.response?.status === 412) ElMessage.warning('AI 未配置') }
  finally { explainLoading.value = false }
}
async function generateReport() {
  reportLoading.value = true
  reportResult.value = null
  try {
    const { data } = await api.generateReport({ report_type: reportType.value })
    reportResult.value = data
    ElMessage.success('报告生成完成')
  } catch (e: any) { if (e?.response?.status === 412) ElMessage.warning('AI 未配置') }
  finally { reportLoading.value = false }
}
onMounted(checkStatus)
</script>

<style scoped>
.page-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px; }
.page-header h2 { margin: 0; }
.markdown-body { line-height: 1.8; font-size: 14px; }
.markdown-body :deep(h3) { font-size: 18px; margin: 12px 0 8px; }
.markdown-body :deep(h4) { font-size: 15px; margin: 10px 0 6px; color: #409EFF; }
.markdown-body :deep(strong) { color: #303133; }
</style>
