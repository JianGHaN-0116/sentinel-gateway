<template>
  <div class="page-container">
    <el-card>
      <template #header>
        <div class="page-header">
          <span>应用特征库管理</span>
          <el-upload :auto-upload="false" :limit="1" accept=".bin,.tar.gz,.tgz" :on-change="handleUpload" :show-file-list="false">
            <el-button type="primary">上传 .bin 特征库</el-button>
          </el-upload>
        </div>
      </template>

      <el-alert v-if="stats" type="success" :closable="false" style="margin-bottom:16px">
        当前活跃: <b>{{ stats.unique_apps }} 个应用</b>, {{ stats.active_signatures }} 条签名
        <span v-if="activeVersion">(版本 {{ activeVersion }})</span>
      </el-alert>

      <el-table :data="versions" stripe v-loading="loading">
        <el-table-column prop="version" label="版本" width="140" />
        <el-table-column prop="signature_count" label="签名数" width="100" />
        <el-table-column label="状态" width="100">
          <template #default="{ row }">
            <el-tag :type="row.is_active ? 'success' : 'info'" size="small">{{ row.is_active ? '活跃' : '历史' }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="created_at" label="导入时间" width="200" />
        <el-table-column label="操作" width="200">
          <template #default="{ row }">
            <el-button v-if="!row.is_active" size="small" type="primary" @click="rollback(row)">回滚到此版本</el-button>
            <span v-else style="color:#67C23A">当前版本</span>
          </template>
        </el-table-column>
      </el-table>
    </el-card>
  </div>
</template>

<script setup lang="ts">
import { ref, onMounted } from 'vue'
import { ElMessage } from 'element-plus'
import { api } from '@/api/client'

const loading = ref(false), versions = ref<any[]>([]), stats = ref<any>(null), activeVersion = ref('')
const uploading = ref(false)

async function load() {
  loading.value = true
  try {
    const [vRes, sRes] = await Promise.all([api.getFeatureVersions(), api.getFeatureStats()])
    versions.value = vRes.data
    stats.value = sRes.data
    activeVersion.value = versions.value.find((v: any) => v.is_active)?.version || ''
  } finally { loading.value = false }
}

async function handleUpload(file: any) {
  uploading.value = true
  try {
    const fd = new FormData(); fd.append('file', file.raw); fd.append('auto_activate', 'true')
    await api.uploadFeatureLibrary(fd)
    ElMessage.success('特征库导入成功')
    load()
  } catch { /* handled */ }
  finally { uploading.value = false }
}

async function rollback(row: any) {
  await api.rollbackFeatureVersion(row.id)
  ElMessage.success(`已回滚到版本 ${row.version}`)
  load()
}

onMounted(load)
</script>
<style scoped>.page-header { display: flex; justify-content: space-between; align-items: center; }</style>
