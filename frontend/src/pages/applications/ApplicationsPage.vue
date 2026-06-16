<template>
  <div class="page-container">
    <el-card>
      <template #header>
        <div class="page-header">
          <span>应用识别管理</span>
          <el-button type="primary" @click="showCustomDialog = true">添加自定义应用</el-button>
        </div>
      </template>

      <el-form :inline="true" class="filter-form">
        <el-form-item label="分类">
          <el-select v-model="filters.category" clearable placeholder="全部" @change="loadApps">
            <el-option v-for="cat in categories" :key="cat.name" :label="cat.name_cn || cat.name" :value="cat.name" />
          </el-select>
        </el-form-item>
        <el-form-item label="风险等级">
          <el-select v-model="filters.risk_level" clearable placeholder="全部" @change="loadApps">
            <el-option label="低风险" value="low" />
            <el-option label="中风险" value="medium" />
            <el-option label="高风险" value="high" />
            <el-option label="严重风险" value="critical" />
          </el-select>
        </el-form-item>
        <el-form-item label="搜索">
          <el-input v-model="filters.search" placeholder="应用名称/ID" clearable @clear="loadApps" @keyup.enter="loadApps" />
        </el-form-item>
        <el-form-item>
          <el-button type="primary" @click="loadApps">查询</el-button>
        </el-form-item>
      </el-form>

      <el-table :data="apps" stripe v-loading="loading">
        <el-table-column prop="app_id" label="应用 ID" width="180" />
        <el-table-column prop="app_name" label="应用名称" width="200" />
        <el-table-column prop="category" label="分类" width="120">
          <template #default="{ row }">
            <el-tag size="small">{{ getCategoryName(row.category) }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="matcher_type" label="匹配方式" width="100" />
        <el-table-column prop="matcher_value" label="匹配值" min-width="200" show-overflow-tooltip />
        <el-table-column prop="risk_level" label="风险等级" width="100">
          <template #default="{ row }">
            <el-tag :type="riskTagType(row.risk_level)" size="small">{{ riskLabel(row.risk_level) }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="feature_version" label="特征库版本" width="120" />
        <el-table-column prop="enabled" label="状态" width="80">
          <template #default="{ row }">
            <el-tag :type="row.enabled ? 'success' : 'info'" size="small">
              {{ row.enabled ? '启用' : '禁用' }}
            </el-tag>
          </template>
        </el-table-column>
      </el-table>

      <el-pagination
        v-model:current-page="pagination.page"
        v-model:page-size="pagination.page_size"
        :total="pagination.total"
        layout="total, prev, pager, next, sizes"
        @change="loadApps"
        style="margin-top: 16px; justify-content: flex-end"
      />
    </el-card>

    <!-- Custom App Dialog -->
    <el-dialog v-model="showCustomDialog" title="添加自定义应用" width="600px">
      <el-form :model="customAppForm" label-width="120px">
        <el-form-item label="应用 ID" required>
          <el-input v-model="customAppForm.app_id" placeholder="唯一标识符" />
        </el-form-item>
        <el-form-item label="应用名称" required>
          <el-input v-model="customAppForm.app_name" placeholder="显示名称" />
        </el-form-item>
        <el-form-item label="分类" required>
          <el-select v-model="customAppForm.category">
            <el-option v-for="cat in categories" :key="cat.name" :label="cat.name_cn || cat.name" :value="cat.name" />
          </el-select>
        </el-form-item>
        <el-form-item label="风险等级">
          <el-select v-model="customAppForm.risk_level">
            <el-option label="低风险" value="low" />
            <el-option label="中风险" value="medium" />
            <el-option label="高风险" value="high" />
            <el-option label="严重风险" value="critical" />
          </el-select>
        </el-form-item>
        <el-form-item label="匹配规则">
          <div v-for="(m, i) in customAppForm.matchers" :key="i" style="display: flex; gap: 8px; margin-bottom: 8px">
            <el-select v-model="m.type" style="width: 140px">
              <el-option label="域名" value="domain" />
              <el-option label="SNI" value="sni" />
              <el-option label="端口" value="port" />
              <el-option label="IP" value="ip" />
              <el-option label="URL" value="url" />
            </el-select>
            <el-input v-model="m.value" placeholder="匹配值" />
            <el-button type="danger" :icon="Delete" circle @click="customAppForm.matchers.splice(i, 1)" />
          </div>
          <el-button type="primary" text @click="customAppForm.matchers.push({ type: 'domain', value: '' })">
            + 添加匹配规则
          </el-button>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="showCustomDialog = false">取消</el-button>
        <el-button type="primary" @click="createCustomApp" :loading="creating">创建</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { ref, reactive, onMounted } from 'vue'
import { ElMessage } from 'element-plus'
import { Delete } from '@element-plus/icons-vue'
import { api } from '@/api/client'

const loading = ref(false)
const apps = ref<any[]>([])
const categories = ref<any[]>([])
const showCustomDialog = ref(false)
const creating = ref(false)

const filters = reactive({ category: '', risk_level: '', search: '' })
const pagination = reactive({ page: 1, page_size: 50, total: 0, total_pages: 0 })

const customAppForm = reactive({
  app_id: '', app_name: '', category: '', risk_level: 'medium',
  matchers: [{ type: 'domain', value: '' }] as { type: string; value: string }[],
})

const categoryNames: Record<string, string> = {
  instant_messaging: '即时通讯', short_video: '短视频', long_video: '长视频',
  online_game: '网络游戏', cloud_drive: '网盘', download: '下载工具',
  remote_control: '远程控制', proxy_vpn: '代理/VPN', dev_tools: '开发工具',
  office_collab: '办公协作', email: '邮件', finance: '金融支付',
  cloud_service: '云服务', ai_app: 'AI 应用', social_media: '社交媒体',
  news: '新闻资讯', education: '学习教育', malicious: '恶意/高风险', unknown: '未知应用',
}

function getCategoryName(cat: string) { return categoryNames[cat] || cat }
function riskTagType(l: string): 'success' | 'warning' | 'danger' | 'info' { const m: Record<string, 'success' | 'warning' | 'danger' | 'info'> = { low: 'success', medium: 'warning', high: 'danger', critical: 'danger' }; return m[l] || 'info' }
function riskLabel(l: string) { const m: Record<string, string> = { low: '低', medium: '中', high: '高', critical: '严重' }; return m[l] || l }

async function loadApps() {
  loading.value = true
  try {
    const { data } = await api.getApps({
      page: pagination.page, page_size: pagination.page_size,
      category: filters.category || undefined,
      risk_level: filters.risk_level || undefined,
      search: filters.search || undefined,
    })
    apps.value = data.items
    pagination.total = data.total
    pagination.total_pages = data.total_pages
  } catch { /* handled */ }
  finally { loading.value = false }
}

async function loadCategories() {
  try {
    const { data } = await api.getAppCategories()
    categories.value = data
  } catch { /* handled */ }
}

async function createCustomApp() {
  creating.value = true
  try {
    await api.createCustomApp({
      app_id: customAppForm.app_id,
      app_name: customAppForm.app_name,
      category: customAppForm.category,
      risk_level: customAppForm.risk_level,
      matchers: customAppForm.matchers,
    })
    ElMessage.success('自定义应用创建成功')
    showCustomDialog.value = false
    loadApps()
  } catch { /* handled */ }
  finally { creating.value = false }
}

onMounted(() => {
  loadCategories()
  loadApps()
})
</script>

<style lang="scss" scoped>
.page-container { .page-header { display: flex; justify-content: space-between; align-items: center; } }
.filter-form { margin-bottom: 16px; }
</style>
