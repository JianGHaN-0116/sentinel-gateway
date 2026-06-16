<template>
  <div class="page-container">
    <el-card>
      <template #header><span>网络配置</span></template>
      <el-table :data="interfaces" stripe v-loading="loading">
        <el-table-column prop="name" label="网卡名称" width="140" />
        <el-table-column prop="mac_address" label="MAC 地址" width="160" />
        <el-table-column prop="role" label="角色" width="100">
          <template #default="{ row }">
            <el-tag :type="roleType(row.role)" size="small">{{ roleLabel(row.role) }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="ip_address" label="IP 地址" width="150" />
        <el-table-column prop="mtu" label="MTU" width="80" />
        <el-table-column label="速率" width="100">
          <template #default="{ row }">{{ row.speed_mbps ? row.speed_mbps + ' Mbps' : '-' }}</template>
        </el-table-column>
        <el-table-column label="链路状态" width="100">
          <template #default="{ row }">
            <el-tag :type="row.link_up ? 'success' : 'info'" size="small">{{ row.link_up ? '已连接' : '未连接' }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column label="实时流量" width="200">
          <template #default="{ row }">
            <span style="color:#67C23A">RX {{ formatBytes(row.rx_bytes || 0) }}</span>
            <span style="margin:0 8px">|</span>
            <span style="color:#409EFF">TX {{ formatBytes(row.tx_bytes || 0) }}</span>
          </template>
        </el-table-column>
      </el-table>
    </el-card>
  </div>
</template>

<script setup lang="ts">
import { ref, onMounted } from 'vue'
import { api } from '@/api/client'

const loading = ref(false)
const interfaces = ref<any[]>([])

function roleType(r: string): 'success' | 'warning' | 'info' { return ({ lan: 'success', wan: 'warning', mgmt: 'info' } as Record<string, 'success' | 'warning' | 'info'>)[r] || 'info' }
function roleLabel(r: string) { return { lan: 'LAN', wan: 'WAN', mgmt: '管理口', mirror: '镜像口', unassigned: '未分配' }[r] || r }

function formatBytes(bytes: number): string {
  if (!bytes) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let i = 0, val = bytes
  while (val >= 1024 && i < units.length - 1) { val /= 1024; i++ }
  return val.toFixed(1) + ' ' + units[i]
}

async function load() {
  loading.value = true
  try { interfaces.value = (await api.getNetworkInterfaces()).data } finally { loading.value = false }
}

onMounted(load)
</script>
