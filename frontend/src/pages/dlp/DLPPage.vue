<template>
  <div class="page-container">
    <el-card><template #header><div class="page-header"><span>DLP 数据防泄漏</span><el-button type="primary" @click="showCreate = true">新建规则</el-button></div></template>
      <el-tabs v-model="activeTab">
        <el-tab-pane label="检测规则" name="rules">
          <el-table :data="dlpRules" stripe v-loading="loading">
            <el-table-column prop="name" label="规则名称" min-width="200" />
            <el-table-column prop="rule_type" label="检测方式" width="100" />
            <el-table-column prop="pattern" label="匹配模式" min-width="180" show-overflow-tooltip />
            <el-table-column prop="sensitive_type" label="敏感类型" width="110">
              <template #default="{ row }"><el-tag size="small">{{ sensitiveLabel(row.sensitive_type) }}</el-tag></template>
            </el-table-column>
            <el-table-column prop="risk_level" label="风险等级" width="90">
              <template #default="{ row }"><el-tag :type="riskType(row.risk_level)" size="small">{{ riskLabel(row.risk_level) }}</el-tag></template>
            </el-table-column>
            <el-table-column prop="action" label="动作" width="80">
              <template #default="{ row }"><el-tag :type="row.action==='block'?'danger':'warning'" size="small">{{ row.action==='block'?'阻断' : row.action==='alert'?'告警' : row.action}}</el-tag></template>
            </el-table-column>
            <el-table-column prop="enabled" label="状态" width="80">
              <template #default="{ row }"><el-tag :type="row.enabled?'success':'info'" size="small">{{ row.enabled?'启用':'禁用' }}</el-tag></template>
            </el-table-column>
            <el-table-column label="操作" width="200">
              <template #default="{ row }">
                <el-button size="small" @click="toggleRule(row)">{{ row.enabled?'禁用':'启用' }}</el-button>
                <el-button size="small" type="danger" @click="deleteRule(row)">删除</el-button>
              </template>
            </el-table-column>
          </el-table>
        </el-tab-pane>
        <el-tab-pane label="DLP 事件" name="events">
          <el-table :data="dlpEvents" stripe>
            <el-table-column prop="timestamp" label="时间" width="180" />
            <el-table-column prop="user_id" label="用户" width="100" />
            <el-table-column prop="sensitive_type" label="敏感类型" width="110" />
            <el-table-column prop="sensitive_count" label="命中数" width="80" />
            <el-table-column prop="risk_level" label="风险等级" width="90" />
            <el-table-column prop="masked_excerpt" label="脱敏摘要" min-width="250" show-overflow-tooltip />
          </el-table>
        </el-tab-pane>
      </el-tabs>
    </el-card>

    <!-- Create DLP Rule Dialog -->
    <el-dialog v-model="showCreate" title="新建 DLP 规则" width="620px" destroy-on-close>
      <el-form :model="f" label-width="110px">
        <el-row :gutter="16">
          <el-col :span="12">
            <el-form-item label="规则名称" required><el-input v-model="f.name" placeholder="如：身份证号检测" /></el-form-item>
          </el-col>
          <el-col :span="12">
            <el-form-item label="检测方式" required>
              <el-select v-model="f.rule_type">
                <el-option label="正则匹配" value="regex" />
                <el-option label="关键字" value="keyword" />
                <el-option label="密钥模式" value="key_pattern" />
                <el-option label="文件类型" value="file_type" />
              </el-select>
            </el-form-item>
          </el-col>
        </el-row>
        <el-row :gutter="16">
          <el-col :span="12">
            <el-form-item label="敏感类型" required>
              <el-select v-model="f.sensitive_type">
                <el-option v-for="(label, val) in sensitiveLabels" :key="val" :label="label" :value="val" />
              </el-select>
            </el-form-item>
          </el-col>
          <el-col :span="12">
            <el-form-item label="规则组">
              <el-select v-model="f.rule_group_id" clearable placeholder="默认组">
                <el-option v-for="g in ruleGroups" :key="g.id" :label="g.name" :value="g.id" />
              </el-select>
            </el-form-item>
          </el-col>
        </el-row>
        <el-row :gutter="16">
          <el-col :span="12">
            <el-form-item label="风险等级">
              <el-select v-model="f.risk_level">
                <el-option label="低风险" value="low" /><el-option label="中风险" value="medium" />
                <el-option label="高风险" value="high" /><el-option label="严重风险" value="critical" />
              </el-select>
            </el-form-item>
          </el-col>
        </el-row>
        <el-row :gutter="16">
          <el-col :span="12">
            <el-form-item label="处理动作">
              <el-select v-model="f.action">
                <el-option label="阻断" value="block" /><el-option label="告警" value="alert" />
                <el-option label="仅审计" value="audit_only" />
              </el-select>
            </el-form-item>
          </el-col>
          <el-col :span="12">
            <el-form-item label="脱敏规则">
              <el-input v-model="f.masking_pattern" placeholder="如：****" />
            </el-form-item>
          </el-col>
        </el-row>
        <el-form-item :label="f.rule_type === 'keyword' ? '关键字（一行一个）' : f.rule_type === 'file_type' ? '文件扩展名（逗号分隔）' : '正则表达式'">
          <el-input v-if="f.rule_type === 'keyword'" v-model="f.keywords_input" type="textarea" :rows="4" placeholder="密码&#10;password&#10;passwd" />
          <el-input v-else-if="f.rule_type === 'file_type'" v-model="f.file_ext_input" placeholder="sql,csv,xlsx,zip" />
          <el-input v-else v-model="f.pattern" placeholder="如：[1-9]\d{5}(18|19|20)\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\d{3}[\dXx]" />
        </el-form-item>
        <el-form-item label="描述">
          <el-input v-model="f.description" type="textarea" :rows="2" placeholder="规则说明（可选）" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="showCreate = false">取消</el-button>
        <el-button type="primary" @click="createRule" :loading="creating">创建</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { ref, reactive, onMounted } from 'vue'
import { ElMessage } from 'element-plus'
import { api } from '@/api/client'

const activeTab = ref('rules')
const loading = ref(false)
const creating = ref(false)
const dlpRules = ref<any[]>([])
const dlpEvents = ref<any[]>([])
const ruleGroups = ref<any[]>([])
const showCreate = ref(false)

const f = reactive({
  name: '', rule_type: 'regex', sensitive_type: 'id_card', risk_level: 'high',
  action: 'block', masking_pattern: '****', rule_group_id: null as number | null,
  pattern: '', keywords_input: '', file_ext_input: '', description: '',
})

const sensitiveLabels: Record<string, string> = {
  id_card: '身份证', phone: '手机号', email: '邮箱', bank_card: '银行卡',
  password_field: '密码字段', token: 'API Token', ak_sk: 'AK/SK', private_key: '私钥',
  internal_doc: '内部文档', source_code: '源代码', db_export: '数据库导出',
}
function sensitiveLabel(t: string) { return sensitiveLabels[t] || t }
function riskType(l: string): 'success' | 'warning' | 'danger' | 'info' { return ({ low: 'success', medium: 'warning', high: 'danger', critical: 'danger' } as Record<string, 'success' | 'warning' | 'danger' | 'info'>)[l] || 'info' }
function riskLabel(l: string) { return { low: '低', medium: '中', high: '高', critical: '严重' }[l] || l }

async function loadRules() {
  loading.value = true
  try {
    const [rRes, gRes] = await Promise.all([
      api.getDLPRules({ page: 1, page_size: 50 }),
      api.getDLPGroups(),
    ])
    dlpRules.value = rRes.data.items
    ruleGroups.value = gRes.data
  } finally { loading.value = false }
}
async function loadEvents() {
  try { const { data } = await api.getDLPEvents({ page: 1, page_size: 50 }); dlpEvents.value = data.items } catch { /* */ }
}

async function createRule() {
  creating.value = true
  try {
    let pattern = f.pattern
    let keywords: string[] | undefined
    let file_extensions: string[] | undefined
    if (f.rule_type === 'keyword') {
      keywords = f.keywords_input.split('\n').map(s => s.trim()).filter(Boolean)
    } else if (f.rule_type === 'file_type') {
      file_extensions = f.file_ext_input.split(',').map(s => s.trim()).filter(Boolean)
    }

    await api.createDLPRule({
      name: f.name, rule_type: f.rule_type, sensitive_type: f.sensitive_type,
      risk_level: f.risk_level, action: f.action, masking_pattern: f.masking_pattern,
      pattern: pattern || undefined, keywords, file_extensions,
      rule_group_id: f.rule_group_id || undefined,
    })
    ElMessage.success('DLP 规则创建成功')
    showCreate.value = false
    Object.assign(f, { name: '', pattern: '', keywords_input: '', file_ext_input: '' })
    loadRules()
  } catch { /* handled */ }
  finally { creating.value = false }
}

async function toggleRule(row: any) {
  const body = { name: row.name, rule_type: row.rule_type, sensitive_type: row.sensitive_type, risk_level: row.risk_level, action: row.action, masking_pattern: row.masking_pattern, pattern: row.pattern }
  if (row.enabled) {
    await api.updateDLPRule(row.id, { ...body, enabled: false })
  } else {
    await api.updateDLPRule(row.id, { ...body, enabled: true })
  }
  ElMessage.success(row.enabled ? '已禁用' : '已启用')
  loadRules()
}
async function deleteRule(row: any) { await api.deleteDLPRule(row.id); ElMessage.success('已删除'); loadRules() }

onMounted(() => { loadRules(); loadEvents() })
</script>
<style scoped>.page-container .page-header { display: flex; justify-content: space-between; align-items: center; }</style>
