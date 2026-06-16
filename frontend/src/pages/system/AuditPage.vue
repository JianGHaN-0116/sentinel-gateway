<template>
  <div class="page-container">
    <el-card><template #header><span>系统审计日志</span></template>
      <el-form :inline="true" class="filter-form">
        <el-form-item label="操作人"><el-input v-model="f.actor" placeholder="用户名" clearable @clear="load" @keyup.enter="load" /></el-form-item>
        <el-form-item label="操作"><el-input v-model="f.action" placeholder="如：create_admin" clearable @clear="load" @keyup.enter="load" /></el-form-item>
        <el-form-item label="资源类型"><el-input v-model="f.resource_type" placeholder="如：policy_rule" clearable @clear="load" @keyup.enter="load" /></el-form-item>
        <el-form-item><el-button type="primary" @click="load">查询</el-button></el-form-item>
      </el-form>
      <el-table :data="logs" stripe v-loading="loading" max-height="600">
        <el-table-column prop="created_at" label="时间" width="180" />
        <el-table-column prop="actor" label="操作人" width="140" />
        <el-table-column prop="action" label="操作" width="180" show-overflow-tooltip />
        <el-table-column prop="resource_type" label="资源类型" width="140" />
        <el-table-column prop="resource_id" label="资源 ID" width="100" />
        <el-table-column label="详情" min-width="250">
          <template #default="{ row }">{{ JSON.stringify(row.detail || {}).slice(0, 200) }}</template>
        </el-table-column>
        <el-table-column prop="success" label="结果" width="80">
          <template #default="{ row }"><el-tag :type="row.success ? 'success' : 'danger'" size="small">{{ row.success ? '成功' : '失败' }}</el-tag></template>
        </el-table-column>
      </el-table>
      <el-pagination v-model:current-page="page" :total="total" layout="total,prev,pager,next" @change="load" style="margin-top:16px;justify-content:flex-end" />
    </el-card>
  </div>
</template>

<script setup lang="ts">
import { ref, reactive, onMounted } from 'vue'
import { api } from '@/api/client'
const loading = ref(false), logs = ref<any[]>([]), page = ref(1), total = ref(0)
const f = reactive({ actor: '', action: '', resource_type: '' })
async function load() {
  loading.value = true
  try {
    const params: any = { page: page.value, page_size: 50 }
    if (f.actor) params.actor = f.actor
    if (f.action) params.action = f.action
    if (f.resource_type) params.resource_type = f.resource_type
    const { data } = await api.getAuditLogs(params)
    logs.value = data.items; total.value = data.total
  } finally { loading.value = false }
}
onMounted(load)
</script>
<style scoped>.filter-form { margin-bottom: 16px; }</style>
