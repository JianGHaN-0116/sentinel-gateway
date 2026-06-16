<template>
  <div class="page-container">
    <el-card>
      <template #header>
        <div class="page-header"><span>API 密钥管理</span><el-button type="primary" @click="showCreate = true">添加密钥</el-button></div>
      </template>
      <el-table :data="keys" stripe v-loading="loading">
        <el-table-column prop="provider" label="服务商" width="200" />
        <el-table-column prop="credential_type" label="类型" width="140">
          <template #default="{ row }"><el-tag size="small">{{ typeLabel(row.credential_type) }}</el-tag></template>
        </el-table-column>
        <el-table-column prop="key_fingerprint" label="指纹" width="160" />
        <el-table-column prop="enabled" label="状态" width="80">
          <template #default="{ row }"><el-tag :type="row.enabled ? 'success' : 'info'" size="small">{{ row.enabled ? '启用' : '禁用' }}</el-tag></template>
        </el-table-column>
        <el-table-column prop="created_at" label="创建时间" width="200" />
        <el-table-column label="操作" width="100">
          <template #default="{ row }">
            <el-button size="small" type="danger" @click="deleteKey(row)">删除</el-button>
          </template>
        </el-table-column>
      </el-table>
      <el-pagination v-model:current-page="page" :total="total" layout="total,prev,pager,next" @change="load" style="margin-top:16px;justify-content:flex-end" />
    </el-card>

    <el-dialog v-model="showCreate" title="添加 API 密钥" width="500px">
      <el-form :model="keyForm" label-width="100px">
        <el-form-item label="服务商" required><el-input v-model="keyForm.provider" placeholder="如：OpenAI" /></el-form-item>
        <el-form-item label="密钥类型" required>
          <el-select v-model="keyForm.credential_type">
            <el-option label="AI API Key" value="ai_api_key" />
            <el-option label="特征库更新密钥" value="feature_update_key" />
            <el-option label="Webhook 密钥" value="webhook_key" />
          </el-select>
        </el-form-item>
        <el-form-item label="API Key" required>
          <el-input v-model="keyForm.api_key" type="password" show-password placeholder="加密存储，前端不回显" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="showCreate = false">取消</el-button>
        <el-button type="primary" @click="createKey" :loading="creating">添加</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { ref, reactive, onMounted } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { api } from '@/api/client'

const loading = ref(false), keys = ref<any[]>([]), page = ref(1), total = ref(0)
const showCreate = ref(false), creating = ref(false)
const keyForm = reactive({ provider: '', credential_type: 'ai_api_key', api_key: '' })

function typeLabel(t: string) { return { ai_api_key: 'AI API Key', feature_update_key: '特征库密钥', webhook_key: 'Webhook 密钥' }[t] || t }

async function load() { loading.value = true; try { const { data } = await api.getAPIKeys({ page: page.value, page_size: 50 }); keys.value = data.items; total.value = data.total } finally { loading.value = false } }

async function createKey() {
  creating.value = true
  try { await api.createAPIKey(keyForm); ElMessage.success('密钥已添加'); showCreate.value = false; load() } finally { creating.value = false }
}

async function deleteKey(row: any) {
  try { await ElMessageBox.confirm('确定删除此密钥？', '确认', { type: 'warning' }); await api.deleteAPIKey(row.id); ElMessage.success('已删除'); load() } catch { /* */ }
}

onMounted(load)
</script>
<style scoped>.page-header { display: flex; justify-content: space-between; align-items: center; }</style>
