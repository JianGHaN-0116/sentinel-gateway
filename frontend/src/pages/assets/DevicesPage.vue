<template>
  <div class="page-container">
    <el-card><template #header><span>资产设备</span></template>
      <el-table :data="devices" stripe v-loading="loading">
        <el-table-column prop="mac_address" label="MAC 地址" width="160" />
        <el-table-column prop="ip_address" label="IP 地址" width="140" />
        <el-table-column prop="hostname" label="主机名" width="160" />
        <el-table-column prop="device_type" label="设备类型" width="100">
          <template #default="{ row }"><el-tag size="small">{{ row.device_type || '未知' }}</el-tag></template>
        </el-table-column>
        <el-table-column prop="os_family" label="操作系统" width="120" />
        <el-table-column prop="vendor" label="厂商" width="120" />
        <el-table-column prop="is_trusted" label="信任" width="80">
          <template #default="{ row }"><el-tag :type="row.is_trusted ? 'success' : 'warning'" size="small">{{ row.is_trusted ? '已信任' : '未信任' }}</el-tag></template>
        </el-table-column>
        <el-table-column prop="risk_score" label="风险分" width="80" />
        <el-table-column prop="last_seen" label="最近活跃" width="180" />
        <el-table-column label="操作" width="160">
          <template #default="{ row }">
            <el-button v-if="!row.is_trusted" size="small" type="success" @click="trust(row)">信任</el-button>
            <el-button v-if="!row.is_quarantined" size="small" type="danger" @click="quarantine(row)">隔离</el-button>
          </template>
        </el-table-column>
      </el-table>
      <el-pagination v-model:current-page="page" :total="total" layout="total, prev, pager, next" @change="load" style="margin-top:16px;justify-content:flex-end" />
    </el-card>
  </div>
</template>

<script setup lang="ts">
import { ref, onMounted } from 'vue'
import { ElMessage } from 'element-plus'
import { api } from '@/api/client'
const loading = ref(false), devices = ref<any[]>([]), page = ref(1), total = ref(0)
async function load() { loading.value = true; try { const { data } = await api.getDevices({ page: page.value, page_size: 50 }); devices.value = data.items; total.value = data.total } finally { loading.value = false } }
async function trust(row: any) { await api.trustDevice(row.id); ElMessage.success('已信任'); load() }
async function quarantine(row: any) { await api.quarantineDevice(row.id); ElMessage.success('已隔离'); load() }
onMounted(load)
</script>
