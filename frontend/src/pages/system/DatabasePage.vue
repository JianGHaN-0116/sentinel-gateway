<template>
  <div class="page-container">
    <el-card><template #header><span>数据库配置</span></template>
      <el-table :data="dbConfigs" stripe v-loading="loading">
        <el-table-column prop="db_type" label="类型" width="120">
          <template #default="{ row }"><el-tag size="small">{{ row.db_type }}</el-tag></template>
        </el-table-column>
        <el-table-column prop="host" label="主机" width="160" />
        <el-table-column prop="port" label="端口" width="80" />
        <el-table-column prop="username" label="用户名" width="120" />
        <el-table-column prop="database_name" label="数据库名" width="180" />
        <el-table-column prop="enabled" label="状态" width="80">
          <template #default="{ row }"><el-tag :type="row.enabled ? 'success' : 'danger'" size="small">{{ row.enabled ? '正常' : '禁用' }}</el-tag></template>
        </el-table-column>
      </el-table>
    </el-card>
  </div>
</template>

<script setup lang="ts">
import { ref, onMounted } from 'vue'
import { api } from '@/api/client'
const loading = ref(false), dbConfigs = ref<any[]>([])
onMounted(async () => { loading.value = true; try { dbConfigs.value = (await api.getDatabaseConfig()).data } finally { loading.value = false } })
</script>
