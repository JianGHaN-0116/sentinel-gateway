<template>
  <div class="page-container">
    <el-card><template #header>事件日志查询</template>
      <el-form :inline="true" class="filter-bar">
        <el-form-item label="开始时间"><el-date-picker v-model="filters.start_time" type="datetime" placeholder="选择" size="small" style="width:180px" /></el-form-item>
        <el-form-item label="结束时间"><el-date-picker v-model="filters.end_time" type="datetime" placeholder="选择" size="small" style="width:180px" /></el-form-item>
        <el-form-item label="源IP"><el-input v-model="filters.src_ip" size="small" style="width:140px" clearable /></el-form-item>
        <el-form-item v-if="activeTab==='dns'" label="域名"><el-input v-model="filters.query" size="small" style="width:160px" clearable /></el-form-item>
        <el-form-item v-if="activeTab==='tls'" label="SNI"><el-input v-model="filters.sni" size="small" style="width:160px" clearable /></el-form-item>
        <el-form-item><el-button type="primary" size="small" @click="loadData">查询</el-button></el-form-item>
      </el-form>
      <el-tabs v-model="activeTab" @tab-change="loadData">
        <el-tab-pane label="流量日志" name="flows" />
        <el-tab-pane label="DNS 日志" name="dns" />
        <el-tab-pane label="TLS 日志" name="tls" />
        <el-tab-pane label="策略命中" name="policy-hits" />
        <el-tab-pane label="风险事件" name="risk" />
      </el-tabs>
      <el-table :data="items" stripe v-loading="loading" max-height="500">
        <el-table-column prop="timestamp" label="时间" width="180" />
        <el-table-column prop="src_ip" label="源 IP" width="140" />
        <el-table-column prop="dst_ip" label="目标 IP" width="140" v-if="activeTab !== 'dns'" />
        <el-table-column prop="query" label="查询域名" width="200" v-if="activeTab === 'dns'" />
        <el-table-column prop="sni" label="SNI" width="200" v-if="activeTab === 'tls'" />
        <el-table-column prop="app_id" label="应用" width="120" />
        <el-table-column prop="action" label="动作" width="80">
          <template #default="{ row }"><el-tag :type="row.action==='block'?'danger':row.action==='alert'?'warning':'success'" size="small">{{ row.action }}</el-tag></template>
        </el-table-column>
        <el-table-column prop="risk_score" label="风险分" width="80" v-if="activeTab !== 'dns'" />
      </el-table>
      <el-pagination v-model:current-page="page" :total="total" layout="total, prev, pager, next" @change="loadData" style="margin-top:16px;justify-content:flex-end" />
    </el-card>
  </div>
</template>

<script setup lang="ts">
import { ref, reactive, onMounted } from 'vue'
import { api } from '@/api/client'

const activeTab = ref('flows')
const loading = ref(false)
const items = ref<any[]>([])
const page = ref(1)
const total = ref(0)
const filters = reactive({ start_time: '', end_time: '', src_ip: '', query: '', sni: '' })

const apiMap: Record<string, Function> = {
  flows: api.getFlowLogs, dns: api.getDNSLogs, tls: api.getTLSLogs,
  'policy-hits': api.getPolicyHits, risk: api.getRiskEvents,
}

async function loadData() {
  loading.value = true
  try {
    const params: any = { page: page.value, page_size: 50 }
    if (filters.start_time) params.start_time = new Date(filters.start_time).toISOString()
    if (filters.end_time) params.end_time = new Date(filters.end_time).toISOString()
    if (filters.src_ip) params.src_ip = filters.src_ip
    if (filters.query) params.query_domain = filters.query
    if (filters.sni) params.sni = filters.sni
    const fn = apiMap[activeTab.value]
    if (fn) { const { data } = await fn(params); items.value = data.items; total.value = data.total }
  } finally { loading.value = false }
}

onMounted(loadData)
</script>
<style scoped>.filter-bar { margin-bottom: 12px; }</style>
