<template>
  <div class="page-container">
    <el-card>
      <template #header>
        <div class="page-header"><span>用户管理</span><el-button type="primary" @click="showCreate = true">添加用户</el-button></div>
      </template>

      <el-alert type="info" :closable="false" show-icon style="margin-bottom:16px">
        网络用户由数据面引擎自动发现（通过 MAC-IP 绑定、DHCP、RADIUS 等方式识别）。
        你也可以手动添加用户并关联到设备，用于策略中的"用户组"条件匹配。
      </el-alert>

      <el-table :data="users" stripe v-loading="loading">
        <el-table-column prop="username" label="用户名" width="140" />
        <el-table-column prop="display_name" label="显示名" width="140" />
        <el-table-column prop="department" label="部门" width="120" />
        <el-table-column prop="role" label="角色" width="100">
          <template #default="{ row }"><el-tag size="small">{{ roleLabel(row.role) }}</el-tag></template>
        </el-table-column>
        <el-table-column prop="user_group" label="用户组" width="110">
          <template #default="{ row }"><el-tag type="primary" size="small">{{ row.user_group || '-' }}</el-tag></template>
        </el-table-column>
        <el-table-column prop="risk_score" label="风险分" width="90">
          <template #default="{ row }">
            <el-tag :type="riskTagType(row.risk_level)" size="small">{{ row.risk_score }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="risk_level" label="风险等级" width="100">
          <template #default="{ row }">
            <el-tag :type="riskTagType(row.risk_level)" size="small">{{ riskLabel(row.risk_level) }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="is_active" label="状态" width="80">
          <template #default="{ row }"><el-tag :type="row.is_active ? 'success' : 'danger'" size="small">{{ row.is_active ? '活跃' : '禁用' }}</el-tag></template>
        </el-table-column>
        <el-table-column label="操作" width="80">
          <template #default="{ row }">
            <el-button size="small" type="danger" @click="deleteUser(row)">删除</el-button>
          </template>
        </el-table-column>
      </el-table>
      <el-pagination v-model:current-page="page" :total="total" layout="total,prev,pager,next" @change="load" style="margin-top:16px;justify-content:flex-end" />
      <el-empty v-if="!loading && users.length === 0" description="暂无用户 — 数据面引擎启动后将自动发现网络中的用户" />
    </el-card>

    <!-- Add User Dialog -->
    <el-dialog v-model="showCreate" title="添加用户" width="500px" destroy-on-close>
      <el-form :model="f" label-width="100px">
        <el-row :gutter="16">
          <el-col :span="12">
            <el-form-item label="用户名" required><el-input v-model="f.username" /></el-form-item>
          </el-col>
          <el-col :span="12">
            <el-form-item label="显示名"><el-input v-model="f.display_name" /></el-form-item>
          </el-col>
        </el-row>
        <el-row :gutter="16">
          <el-col :span="12">
            <el-form-item label="角色">
              <el-select v-model="f.role">
                <el-option label="学生" value="student" /><el-option label="教师" value="teacher" />
                <el-option label="职员" value="staff" /><el-option label="访客" value="guest" />
              </el-select>
            </el-form-item>
          </el-col>
          <el-col :span="12">
            <el-form-item label="用户组">
              <el-input v-model="f.user_group" placeholder="如：计算机系" />
            </el-form-item>
          </el-col>
        </el-row>
        <el-form-item label="部门"><el-input v-model="f.department" /></el-form-item>
        <el-form-item label="邮箱"><el-input v-model="f.email" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="showCreate = false">取消</el-button>
        <el-button type="primary" @click="createUser" :loading="saving">创建</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { ref, reactive, onMounted } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { api } from '@/api/client'

const loading = ref(false), saving = ref(false), users = ref<any[]>([]), page = ref(1), total = ref(0)
const showCreate = ref(false)
const f = reactive({ username: '', display_name: '', role: '', user_group: '', department: '', email: '' })

function roleLabel(r: string) { return { student: '学生', teacher: '教师', staff: '职员', guest: '访客' }[r] || (r || '-') }
function riskTagType(l: string): 'success' | 'warning' | 'danger' | 'info' { return ({ low: 'success', medium: 'warning', high: 'danger', critical: 'danger' } as Record<string, 'success' | 'warning' | 'danger' | 'info'>)[l] || 'info' }
function riskLabel(l: string) { return { low: '低', medium: '中', high: '高', critical: '严重' }[l] || l }

async function load() { loading.value = true; try { const { data } = await api.getUsers({ page: page.value, page_size: 50 }); users.value = data.items; total.value = data.total } finally { loading.value = false } }

async function createUser() {
  saving.value = true
  try { await api.createUser(f); ElMessage.success('用户创建成功'); showCreate.value = false; load() } finally { saving.value = false }
}

async function deleteUser(row: any) {
  try { await ElMessageBox.confirm('删除后数据面重新发现时可能再次出现', '确认删除', { type: 'warning' }); await api.deleteUser(row.id); ElMessage.success('已删除'); load() } catch { /* */ }
}

onMounted(load)
</script>
<style scoped>.page-header { display: flex; justify-content: space-between; align-items: center; }</style>
