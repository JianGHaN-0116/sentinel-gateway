<template>
  <div class="page-container">
    <el-card>
      <template #header>
        <div class="page-header">
          <span>策略管理</span>
          <div class="header-actions">
            <el-button @click="compilePolicies" :loading="compiling">编译策略</el-button>
            <el-button type="warning" @click="publishPolicies" :loading="publishing">发布到数据面</el-button>
            <el-button type="primary" @click="openCreate">新建策略</el-button>
          </div>
        </div>
      </template>

      <el-form :inline="true" class="filter-bar">
        <el-form-item label="搜索"><el-input v-model="policySearch" size="small" placeholder="策略名称" clearable style="width:180px" @keyup.enter="loadPolicies" /></el-form-item>
        <el-form-item label="动作">
          <el-select v-model="policyActionFilter" size="small" clearable style="width:120px" @change="loadPolicies">
            <el-option label="放行" value="allow" /><el-option label="阻断" value="block" />
            <el-option label="限速" value="rate_limit" /><el-option label="告警" value="alert" />
          </el-select>
        </el-form-item>
        <el-form-item label="状态">
          <el-select v-model="policyEnabledFilter" size="small" clearable style="width:100px" @change="loadPolicies">
            <el-option label="启用" :value="true" /><el-option label="禁用" :value="false" />
          </el-select>
        </el-form-item>
        <el-form-item><el-button type="primary" size="small" @click="loadPolicies">查询</el-button></el-form-item>
      </el-form>

      <el-table :data="policies" stripe v-loading="loading" @row-click="openEdit">
        <el-table-column prop="name" label="规则名称" min-width="200" show-overflow-tooltip />
        <el-table-column prop="policy_set_id" label="策略集" width="80" />
        <el-table-column prop="priority" label="优先级" width="80" />
        <el-table-column prop="action" label="动作" width="90">
          <template #default="{ row }">
            <el-tag :type="actionType(row.action)" size="small">{{ actionLabel(row.action) }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="app_category" label="应用分类" width="110">
          <template #default="{ row }">{{ row.app_category || '-' }}</template>
        </el-table-column>
        <el-table-column prop="user_group" label="用户组" width="90">
          <template #default="{ row }">{{ row.user_group || '-' }}</template>
        </el-table-column>
        <el-table-column prop="src_ip" label="源 IP" width="130">
          <template #default="{ row }">{{ row.src_ip || '-' }}</template>
        </el-table-column>
        <el-table-column prop="dst_domain" label="目标域名" width="150" show-overflow-tooltip>
          <template #default="{ row }">{{ row.dst_domain || '-' }}</template>
        </el-table-column>
        <el-table-column prop="enabled" label="状态" width="80">
          <template #default="{ row }">
            <el-switch :model-value="row.enabled" @change="() => togglePolicy(row)" size="small" />
          </template>
        </el-table-column>
        <el-table-column label="操作" width="100" fixed="right">
          <template #default="{ row }">
            <el-button size="small" type="danger" @click.stop="deletePolicy(row)">删除</el-button>
          </template>
        </el-table-column>
      </el-table>
      <el-pagination v-model:current-page="page" v-model:page-size="pageSize" :total="total"
        layout="total,prev,pager,next,sizes" @change="loadPolicies" style="margin-top:16px;justify-content:flex-end" />
    </el-card>

    <!-- Create / Edit Policy Set Dialog -->
    <el-dialog v-model="showSetDialog" title="新建策略集" width="500px" destroy-on-close>
      <el-form :model="setForm" label-width="80px">
        <el-form-item label="名称" required>
          <el-input v-model="setForm.name" placeholder="如：默认策略集" />
        </el-form-item>
        <el-form-item label="描述">
          <el-input v-model="setForm.description" type="textarea" :rows="2" placeholder="策略集说明（可选）" />
        </el-form-item>
        <el-form-item label="优先级">
          <el-input-number v-model="setForm.priority" :min="1" :max="9999" />
        </el-form-item>
        <el-form-item label="模式">
          <el-select v-model="setForm.mode">
            <el-option label="宽松 (permissive)" value="permissive" />
            <el-option label="均衡 (balanced)" value="balanced" />
            <el-option label="严格 (strict)" value="strict" />
            <el-option label="仅审计 (audit_only)" value="audit_only" />
          </el-select>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="showSetDialog = false">取消</el-button>
        <el-button type="primary" @click="savePolicySet" :loading="savingSet">创建</el-button>
      </template>
    </el-dialog>

    <!-- Create / Edit Dialog -->
    <el-dialog v-model="showDialog" :title="editing ? '编辑策略' : '新建策略'" width="700px" destroy-on-close>
      <el-form :model="form" label-width="110px">
        <el-row :gutter="16">
          <el-col :span="12">
            <el-form-item label="策略名称" required>
              <el-input v-model="form.name" placeholder="如：上课时间禁止游戏" />
            </el-form-item>
          </el-col>
          <el-col :span="12">
            <el-form-item label="优先级" required>
              <el-input-number v-model="form.priority" :min="1" :max="9999" />
            </el-form-item>
          </el-col>
        </el-row>
        <el-form-item label="描述">
          <el-input v-model="form.description" type="textarea" :rows="2" placeholder="策略说明（可选）" />
        </el-form-item>
        <el-row :gutter="16">
          <el-col :span="12">
            <el-form-item label="动作">
              <el-select v-model="form.action">
                <el-option label="放行" value="allow" />
                <el-option label="阻断" value="block" />
                <el-option label="限速" value="rate_limit" />
                <el-option label="告警" value="alert" />
                <el-option label="仅审计" value="audit_only" />
                <el-option label="隔离" value="quarantine" />
              </el-select>
            </el-form-item>
          </el-col>
          <el-col :span="12">
            <el-form-item label="策略集">
              <div style="display:flex;gap:8px;">
                <el-select v-model="form.policy_set_id" placeholder="选择策略集" style="flex:1">
                  <el-option v-for="s in policySets" :key="s.id" :label="s.name" :value="s.id" />
                </el-select>
                <el-button size="small" @click="openCreateSet">新建</el-button>
              </div>
            </el-form-item>
          </el-col>
        </el-row>
        <el-divider content-position="left">匹配条件（留空 = 匹配全部）</el-divider>
        <el-row :gutter="16">
          <el-col :span="12">
            <el-form-item label="用户组">
              <el-input v-model="form.user_group" placeholder="如：学生" />
            </el-form-item>
          </el-col>
          <el-col :span="12">
            <el-form-item label="设备组">
              <el-input v-model="form.device_group" placeholder="如：机房" />
            </el-form-item>
          </el-col>
        </el-row>
        <el-row :gutter="16">
          <el-col :span="12">
            <el-form-item label="源 IP / 网段">
              <el-input v-model="form.src_ip" placeholder="如：192.168.1.0/24" />
            </el-form-item>
          </el-col>
          <el-col :span="12">
            <el-form-item label="目标域名">
              <el-input v-model="form.dst_domain" placeholder="如：*.douyin.com" />
            </el-form-item>
          </el-col>
        </el-row>
        <el-row :gutter="16">
          <el-col :span="12">
            <el-form-item label="应用分类">
              <el-select v-model="form.app_category" clearable filterable placeholder="全部应用">
                <el-option v-for="cat in categories" :key="cat.name" :label="cat.name_cn || cat.name" :value="cat.name" />
              </el-select>
            </el-form-item>
          </el-col>
          <el-col :span="12">
            <el-form-item label="应用 ID">
              <el-input v-model="form.app_id" placeholder="具体应用 ID" />
            </el-form-item>
          </el-col>
        </el-row>
        <el-divider content-position="left">时间与风险条件</el-divider>
        <el-row :gutter="16">
          <el-col :span="8">
            <el-form-item label="生效日期">
              <el-select v-model="form.time_days" multiple placeholder="全部">
                <el-option label="周一" :value="0" /><el-option label="周二" :value="1" />
                <el-option label="周三" :value="2" /><el-option label="周四" :value="3" />
                <el-option label="周五" :value="4" /><el-option label="周六" :value="5" />
                <el-option label="周日" :value="6" />
              </el-select>
            </el-form-item>
          </el-col>
          <el-col :span="8">
            <el-form-item label="开始时间">
              <el-time-picker v-model="form.time_start" format="HH:mm" value-format="HH:mm" placeholder="00:00" />
            </el-form-item>
          </el-col>
          <el-col :span="8">
            <el-form-item label="结束时间">
              <el-time-picker v-model="form.time_end" format="HH:mm" value-format="HH:mm" placeholder="23:59" />
            </el-form-item>
          </el-col>
        </el-row>
        <el-row :gutter="16">
          <el-col :span="12">
            <el-form-item label="最低风险分">
              <el-input-number v-model="form.min_risk" :min="0" :max="100" />
            </el-form-item>
          </el-col>
          <el-col :span="12">
            <el-form-item label="最高风险分">
              <el-input-number v-model="form.max_risk" :min="0" :max="100" />
            </el-form-item>
          </el-col>
        </el-row>
      </el-form>
      <template #footer>
        <el-button @click="showDialog = false">取消</el-button>
        <el-button type="primary" @click="savePolicy" :loading="saving">
          {{ editing ? '更新' : '创建' }}
        </el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { ref, reactive, onMounted } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { api } from '@/api/client'

const loading = ref(false)
const policies = ref<any[]>([])
const policySets = ref<any[]>([])
const categories = ref<any[]>([])
const policySearch = ref('')
const policyActionFilter = ref('')
const policyEnabledFilter = ref<boolean | null>(null)
const page = ref(1)
const pageSize = ref(20)
const total = ref(0)
const showDialog = ref(false)
const editing = ref(false)
const saving = ref(false)
const compiling = ref(false)
const publishing = ref(false)

const form = reactive({
  id: 0, name: '', description: '', priority: 100, action: 'block',
  policy_set_id: 0, user_group: '', device_group: '', src_ip: '',
  dst_domain: '', app_category: '', app_id: '',
  time_days: [] as number[], time_start: '', time_end: '',
  min_risk: 0, max_risk: 100,
})

const showSetDialog = ref(false)
const savingSet = ref(false)
const setForm = reactive({ name: '', description: '', priority: 100, mode: 'balanced' })

function actionType(a: string): 'success' | 'danger' | 'warning' | 'info' {
  return ({ allow: 'success', block: 'danger', rate_limit: 'warning', alert: 'warning', audit_only: 'info', quarantine: 'danger' } as Record<string, 'success' | 'danger' | 'warning' | 'info'>)[a] || 'info'
}
function actionLabel(a: string) {
  return { allow: '放行', block: '阻断', rate_limit: '限速', alert: '告警', audit_only: '仅审计', quarantine: '隔离' }[a] || a
}

async function loadPolicies() {
  loading.value = true
  try {
    const params: any = { page: page.value, page_size: pageSize.value }
    if (policyActionFilter.value) params.action = policyActionFilter.value
    if (policyEnabledFilter.value !== null) params.enabled = policyEnabledFilter.value
    const [pRes, sRes, cRes] = await Promise.all([
      api.getPolicies(params),
      api.getPolicySets({ page: 1, page_size: 100 }),
      api.getAppCategories(),
    ])
    policies.value = pRes.data.items
    total.value = pRes.data.total
    policySets.value = sRes.data.items
    categories.value = cRes.data
  } finally { loading.value = false }
}

function openCreate() {
  editing.value = false
  Object.assign(form, { id: 0, name: '', description: '', priority: 100, action: 'block',
    policy_set_id: policySets.value[0]?.id || 0, user_group: '', device_group: '', src_ip: '',
    dst_domain: '', app_category: '', app_id: '',
    time_days: [], time_start: '', time_end: '', min_risk: 0, max_risk: 100 })
  showDialog.value = true
}

function openCreateSet() {
  Object.assign(setForm, { name: '', description: '', priority: 100, mode: 'balanced' })
  showSetDialog.value = true
}

async function savePolicySet() {
  if (!setForm.name.trim()) { ElMessage.warning('请输入策略集名称'); return }
  savingSet.value = true
  try {
    const res = await api.createPolicySet({
      name: setForm.name, description: setForm.description,
      priority: setForm.priority, mode: setForm.mode,
    })
    ElMessage.success('策略集已创建')
    showSetDialog.value = false
    // Refresh policy sets and select the new one
    const sRes = await api.getPolicySets({ page: 1, page_size: 100 })
    policySets.value = sRes.data.items
    form.policy_set_id = res.data.id
  } catch { /* handled */ }
  finally { savingSet.value = false }
}

function openEdit(row: any) {
  editing.value = true
  const tr = row.time_range || {}
  const rc = row.risk_condition || {}
  Object.assign(form, {
    id: row.id, name: row.name, description: row.description || '',
    priority: row.priority, action: row.action, policy_set_id: row.policy_set_id,
    user_group: row.user_group || '', device_group: row.device_group || '',
    src_ip: row.src_ip || '', dst_domain: row.dst_domain || '',
    app_category: row.app_category || '', app_id: row.app_id || '',
    time_days: tr.days || [], time_start: tr.start_time || '', time_end: tr.end_time || '',
    min_risk: rc.min_score || 0, max_risk: rc.max_score || 100,
  })
  showDialog.value = true
}

async function savePolicy() {
  if (!form.policy_set_id || form.policy_set_id === 0) {
    ElMessage.warning('请先创建或选择一个策略集')
    return
  }
  saving.value = true
  try {
    const payload = {
      name: form.name, description: form.description, priority: form.priority,
      action: form.action, policy_set_id: form.policy_set_id,
      user_group: form.user_group || undefined, device_group: form.device_group || undefined,
      src_ip: form.src_ip || undefined, dst_domain: form.dst_domain || undefined,
      app_category: form.app_category || undefined, app_id: form.app_id || undefined,
      time_range: form.time_days.length || form.time_start ? {
        days: form.time_days.length ? form.time_days : [0,1,2,3,4,5,6],
        start_time: form.time_start || '00:00',
        end_time: form.time_end || '23:59',
      } : undefined,
      risk_condition: form.min_risk > 0 || form.max_risk < 100 ? {
        min_score: form.min_risk, max_score: form.max_risk, risk_levels: [],
      } : undefined,
    }
    if (editing.value) {
      await api.updatePolicy(form.id, payload)
      ElMessage.success('策略已更新')
    } else {
      await api.createPolicy(payload)
      ElMessage.success('策略已创建')
    }
    showDialog.value = false
    loadPolicies()
    await api.compilePolicies()
  } catch { /* handled */ }
  finally { saving.value = false }
}

async function togglePolicy(row: any) {
  if (row.enabled) { await api.disablePolicy(row.id) } else { await api.enablePolicy(row.id) }
  loadPolicies()
}

async function deletePolicy(row: any) {
  try {
    await ElMessageBox.confirm(`确定删除策略「${row.name}」？`, '确认删除', { type: 'warning' })
    await api.deletePolicy(row.id)
    ElMessage.success('已删除')
    loadPolicies()
  } catch { /* cancelled */ }
}

async function compilePolicies() { compiling.value = true; await api.compilePolicies(); compiling.value = false; ElMessage.success('策略已编译') }
async function publishPolicies() { publishing.value = true; await api.publishPolicies(); publishing.value = false; ElMessage.success('已发布到数据面') }

onMounted(loadPolicies)
</script>
<style scoped>
.page-container .page-header { display: flex; justify-content: space-between; align-items: center; }
.header-actions { display: flex; gap: 8px; }
.filter-bar { margin-bottom: 12px; }
</style>
