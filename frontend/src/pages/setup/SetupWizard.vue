<template>
  <div class="setup-container">
    <div class="setup-card">
      <div class="setup-header">
        <h1>Sentinel Gateway — 部署初始化向导</h1>
        <p>首次部署需要完成以下配置步骤，所有配置将加密存储并记录审计日志。</p>
      </div>

      <el-steps :active="currentStep" align-center finish-status="success">
        <el-step title="创建管理员" />
        <el-step title="部署模式" />
        <el-step title="网络配置" />
        <el-step title="数据库" />
        <el-step title="特征库" />
        <el-step title="AI 配置" />
        <el-step title="DLP 策略" />
        <el-step title="默认策略" />
      </el-steps>

      <div class="step-content">
        <!-- Step 1: Admin -->
        <el-form
          v-if="currentStep === 0"
          :model="adminForm"
          :rules="adminRules"
          ref="adminFormRef"
          label-width="120px"
        >
          <el-form-item label="管理员用户名" prop="username">
            <el-input v-model="adminForm.username" placeholder="字母、数字、下划线" />
          </el-form-item>
          <el-form-item label="管理员密码" prop="password">
            <el-input v-model="adminForm.password" type="password" show-password placeholder="至少12位，包含大小写、数字、特殊字符" />
          </el-form-item>
          <el-form-item label="确认密码" prop="confirmPassword">
            <el-input v-model="adminForm.confirmPassword" type="password" show-password />
          </el-form-item>
          <el-form-item label="邮箱">
            <el-input v-model="adminForm.email" placeholder="选填" />
          </el-form-item>
          <el-form-item label="手机号">
            <el-input v-model="adminForm.phone" placeholder="选填" />
          </el-form-item>
          <el-form-item label="全名">
            <el-input v-model="adminForm.full_name" placeholder="选填" />
          </el-form-item>
          <el-form-item label="启用 MFA">
            <el-switch v-model="adminForm.mfa_enabled" />
          </el-form-item>
        </el-form>

        <!-- Step 2: Deployment Mode -->
        <div v-if="currentStep === 1" class="deploy-modes">
          <el-radio-group v-model="deployMode" size="large">
            <el-radio-button value="bridge">
              <div class="mode-card">
                <el-icon :size="32"><Connection /></el-icon>
                <h3>透明网桥模式</h3>
                <p>不改变现有网络拓扑，部署在交换机与路由器之间，支持阻断和限速。推荐用于生产部署。</p>
              </div>
            </el-radio-button>
            <el-radio-button value="router">
              <div class="mode-card">
                <el-icon :size="32"><Guide /></el-icon>
                <h3>路由网关模式</h3>
                <p>作为默认网关部署，支持 NAT、DHCP、DNS 代理，管控能力最强。</p>
              </div>
            </el-radio-button>
            <el-radio-button value="mirror">
              <div class="mode-card">
                <el-icon :size="32"><View /></el-icon>
                <h3>旁路审计模式</h3>
                <p>通过交换机镜像口采集流量，只能审计告警，不可直接阻断。适合第一阶段开发。</p>
              </div>
            </el-radio-button>
          </el-radio-group>
        </div>

        <!-- Step 3: Network -->
        <el-form
          v-if="currentStep === 2"
          :model="networkForm"
          label-width="140px"
        >
          <el-alert type="warning" :closable="false" show-icon style="margin-bottom:12px">
            <template #title>
              <span v-if="deployMode === 'mirror'">旁路审计模式：只需指定交换机镜像口，系统被动接收流量副本，只审计不阻断。镜像口和内网口可以是同一个网卡。</span>
              <span v-else>LAN 和 WAN 不能选同一个网卡。建议管理口独立于数据口。</span>
            </template>
          </el-alert>

          <!-- Mirror mode: only mirror interface -->
          <template v-if="deployMode === 'mirror'">
            <el-form-item label="镜像网卡 (Mirror)" required>
              <el-select v-model="networkForm.mirror_interface" placeholder="选择交换机镜像流量打入的网卡" style="width:100%">
                <el-option v-for="iface in detectedInterfaces" :key="iface.name" :label="iface.name" :value="iface.name">
                  <span>{{ iface.name }}</span>
                  <span style="float:right;color:#909399;font-size:12px">{{ iface.link_up ? '🟢' : '🔴' }} {{ iface.mac_address || '' }}</span>
                </el-option>
              </el-select>
              <div style="color:#909399;font-size:12px;margin-top:4px">
                交换机配置端口镜像(SPAN)，将内外网流量复制到该网卡。此网卡可与内网网卡相同。
              </div>
            </el-form-item>
            <el-form-item label="管理网卡 (MGMT)">
              <el-select v-model="networkForm.mgmt_interface" placeholder="可选，访问 Web 后台" style="width:100%">
                <el-option v-for="iface in detectedInterfaces" :key="iface.name" :label="iface.name" :value="iface.name">
                  <span>{{ iface.name }}</span>
                  <span style="float:right;color:#909399;font-size:12px">{{ iface.link_up ? '🟢' : '🔴' }} {{ iface.mac_address || '' }}</span>
                </el-option>
              </el-select>
            </el-form-item>
          </template>

          <!-- Bridge / Router mode: LAN + WAN -->
          <template v-else>
            <el-form-item label="内网网卡 (LAN)" required>
              <el-select v-model="networkForm.lan_interface" placeholder="内网交换机" style="width:100%">
                <el-option v-for="iface in detectedInterfaces" :key="iface.name" :label="iface.name" :value="iface.name">
                  <span>{{ iface.name }}</span>
                  <span style="float:right;color:#909399;font-size:12px">{{ iface.link_up ? '🟢' : '🔴' }} {{ iface.mac_address || '' }}</span>
                </el-option>
              </el-select>
            </el-form-item>
            <el-form-item label="外网网卡 (WAN)" required>
              <el-select v-model="networkForm.wan_interface" placeholder="出口路由器" style="width:100%">
                <el-option v-for="iface in detectedInterfaces" :key="iface.name" :label="iface.name" :value="iface.name">
                  <span>{{ iface.name }}</span>
                  <span style="float:right;color:#909399;font-size:12px">{{ iface.link_up ? '🟢' : '🔴' }} {{ iface.mac_address || '' }}</span>
                </el-option>
              </el-select>
            </el-form-item>
            <el-form-item label="管理网卡 (MGMT)">
              <el-select v-model="networkForm.mgmt_interface" placeholder="可选，访问 Web 后台" style="width:100%">
                <el-option v-for="iface in detectedInterfaces" :key="iface.name" :label="iface.name" :value="iface.name">
                  <span>{{ iface.name }}</span>
                  <span style="float:right;color:#909399;font-size:12px">{{ iface.link_up ? '🟢' : '🔴' }} {{ iface.mac_address || '' }}</span>
                </el-option>
              </el-select>
            </el-form-item>
          </template>

          <el-form-item label="MTU">
            <el-input-number v-model="networkForm.mtu" :min="576" :max="9216" />
          </el-form-item>

          <el-form-item label="启用网桥" v-if="deployMode === 'bridge'">
            <el-switch v-model="networkForm.enable_bridge" />
          </el-form-item>
          <el-form-item label="启用 NAT" v-if="deployMode === 'router'">
            <el-switch v-model="networkForm.enable_nat" />
          </el-form-item>
          <el-form-item label="启用 DHCP" v-if="deployMode === 'router'">
            <el-switch v-model="networkForm.enable_dhcp" />
          </el-form-item>

          <el-divider content-position="left">检测到的物理网卡</el-divider>
          <el-table :data="detectedInterfaces" size="small" stripe>
            <el-table-column prop="name" label="名称" width="100" />
            <el-table-column prop="mac_address" label="MAC 地址" width="170" />
            <el-table-column label="速率" width="100">
              <template #default="{ row }">{{ row.speed_mbps ? row.speed_mbps + ' Mbps' : (row.link_up ? '未知' : '-') }}</template>
            </el-table-column>
            <el-table-column label="链路状态" width="100">
              <template #default="{ row }">
                <el-tag :type="row.link_up ? 'success' : 'info'" size="small">{{ row.link_up ? '🟢 已连接' : '🔴 离线' }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column label="说明" min-width="200">
              <template #default="{ row }">
                <span v-if="row.link_up && row.speed_mbps && row.speed_mbps >= 10000" style="color:#67C23A">✅ 10GbE 就绪</span>
                <span v-else-if="row.link_up && row.speed_mbps && row.speed_mbps >= 1000" style="color:#E6A23C">⚠️ 千兆口 (10GbE 推荐)</span>
                <span v-else-if="!row.link_up" style="color:#909399">未插网线或未连接</span>
                <span v-else style="color:#909399">速率未知</span>
              </template>
            </el-table-column>
          </el-table>
          <el-form-item label="启用网桥" v-if="deployMode === 'bridge'">
            <el-switch v-model="networkForm.enable_bridge" />
          </el-form-item>
          <el-form-item label="启用 NAT" v-if="deployMode === 'router'">
            <el-switch v-model="networkForm.enable_nat" />
          </el-form-item>
          <el-form-item label="启用 DHCP" v-if="deployMode === 'router'">
            <el-switch v-model="networkForm.enable_dhcp" />
          </el-form-item>
        </el-form>

        <!-- Step 4: Database -->
        <el-form v-if="currentStep === 3" :model="dbForm" label-width="160px">
          <el-divider content-position="left">PostgreSQL 配置</el-divider>
          <el-form-item label="主机地址"><el-input v-model="dbForm.pg_host" /></el-form-item>
          <el-form-item label="端口"><el-input-number v-model="dbForm.pg_port" :min="1" :max="65535" /></el-form-item>
          <el-form-item label="用户名"><el-input v-model="dbForm.pg_user" /></el-form-item>
          <el-form-item label="密码"><el-input v-model="dbForm.pg_password" type="password" show-password /></el-form-item>
          <el-form-item label="数据库名"><el-input v-model="dbForm.pg_database" /></el-form-item>

          <el-divider content-position="left">ClickHouse 配置</el-divider>
          <el-form-item label="主机地址"><el-input v-model="dbForm.ch_host" /></el-form-item>
          <el-form-item label="Native 端口"><el-input-number v-model="dbForm.ch_port" :min="1" :max="65535" /></el-form-item>
          <el-form-item label="HTTP 端口"><el-input-number v-model="dbForm.ch_http_port" :min="1" :max="65535" /></el-form-item>
          <el-form-item label="用户名"><el-input v-model="dbForm.ch_user" /></el-form-item>
          <el-form-item label="密码"><el-input v-model="dbForm.ch_password" type="password" show-password /></el-form-item>
          <el-form-item label="数据库名"><el-input v-model="dbForm.ch_database" /></el-form-item>

          <el-divider content-position="left">保留策略</el-divider>
          <el-form-item label="日志保留天数"><el-input-number v-model="dbForm.retention_days" :min="1" :max="3650" /></el-form-item>
          <el-form-item label="分区策略">
            <el-select v-model="dbForm.partition_by">
              <el-option label="按天" value="day" />
              <el-option label="按周" value="week" />
              <el-option label="按月" value="month" />
            </el-select>
          </el-form-item>
          <el-form-item label="保存原始包"><el-switch v-model="dbForm.raw_payload_enabled" /></el-form-item>
          <el-form-item label="批量写入大小"><el-input-number v-model="dbForm.batch_size" :min="1000" :max="500000" :step="1000" /></el-form-item>
          <el-form-item label="启用压缩"><el-switch v-model="dbForm.compression_enabled" /></el-form-item>
        </el-form>

        <!-- Step 5: Feature Library -->
        <el-form v-if="currentStep === 4" :model="featureForm" label-width="180px">
          <el-alert type="info" :closable="false" show-icon style="margin-bottom:12px">
            系统已内置 v26.4.10 特征库（311 个应用）。你也可以上传新的 .bin 文件或填写远程更新 URL。
          </el-alert>
          <el-form-item label="上传特征库文件">
            <el-upload
              ref="uploadRef"
              :auto-upload="false"
              :limit="1"
              accept=".bin,.tar.gz,.tgz"
              :on-change="handleFeatureFileChange"
              :on-remove="handleFeatureFileRemove"
            >
              <el-button type="primary">选择 .bin 文件</el-button>
              <template #tip>
                <span style="color:#909399;font-size:12px">OpenAppFilter 格式，.bin 或 .tar.gz</span>
              </template>
            </el-upload>
          </el-form-item>
          <el-divider content-position="left">远程更新（可选）</el-divider>
          <el-form-item label="特征库来源 URL">
            <el-input v-model="featureForm.source_url" placeholder="https://...（选填，不上传文件则可留空）" />
          </el-form-item>
          <el-form-item label="更新周期">
            <el-select v-model="featureForm.update_interval">
              <el-option label="每日" value="daily" />
              <el-option label="每周" value="weekly" />
              <el-option label="手动" value="manual" />
            </el-select>
          </el-form-item>
          <el-form-item label="启用自动更新"><el-switch v-model="featureForm.auto_update" /></el-form-item>
          <el-form-item label="启用域名规则"><el-switch v-model="featureForm.enable_domain_rules" /></el-form-item>
          <el-form-item label="启用端口规则"><el-switch v-model="featureForm.enable_port_rules" /></el-form-item>
          <el-form-item label="启用 URL 规则"><el-switch v-model="featureForm.enable_url_rules" /></el-form-item>
          <el-form-item label="启用 SNI 规则"><el-switch v-model="featureForm.enable_sni_rules" /></el-form-item>
          <el-form-item label="启用 L7 特征"><el-switch v-model="featureForm.enable_l7_rules" /></el-form-item>
        </el-form>

        <!-- Step 6: AI Config -->
        <el-form v-if="currentStep === 5" :model="aiForm" label-width="180px">
          <el-alert type="info" :closable="false" show-icon>
            AI 为可选配置，关闭后系统仍可完成应用过滤、DLP 和零信任评分。
          </el-alert>
          <el-form-item label="AI 服务类型">
            <el-select v-model="aiForm.service_type">
              <el-option label="云端 API" value="cloud_api" />
              <el-option label="本地模型" value="local_model" />
            </el-select>
          </el-form-item>
          <el-form-item label="API Base URL">
            <el-input v-model="aiForm.api_base_url" placeholder="https://api.openai.com/v1" />
          </el-form-item>
          <el-form-item label="API Key">
            <el-input v-model="aiForm.api_key" type="password" show-password placeholder="加密存储，前端不回显完整 Key" />
          </el-form-item>
          <el-form-item label="默认模型">
            <el-input v-model="aiForm.default_model" placeholder="gpt-4o" />
          </el-form-item>
          <el-form-item label="允许发送日志摘要"><el-switch v-model="aiForm.allow_log_summary" /></el-form-item>
          <el-form-item label="调用前脱敏"><el-switch v-model="aiForm.sanitize_before_call" /></el-form-item>
          <el-form-item label="最大上下文"><el-input-number v-model="aiForm.max_context_length" :min="512" :max="128000" /></el-form-item>
        </el-form>

        <!-- Step 7: DLP Template -->
        <div v-if="currentStep === 6">
          <el-radio-group v-model="dlpTemplate" size="large">
            <el-radio-button value="personal_privacy">
              <h4>个人隐私保护</h4>
              <p>检测身份证、手机号、邮箱、银行卡</p>
            </el-radio-button>
            <el-radio-button value="enterprise">
              <h4>企业数据防泄漏</h4>
              <p>API Key、私钥、数据库导出、内部文档</p>
            </el-radio-button>
            <el-radio-button value="campus">
              <h4>高校办公网络</h4>
              <p>平衡检测，适合校园环境</p>
            </el-radio-button>
            <el-radio-button value="dev_lab">
              <h4>实验室代码保护</h4>
              <p>SSH Key、Git 凭证、云平台 AK/SK</p>
            </el-radio-button>
            <el-radio-button value="audit_loose">
              <h4>宽松审计</h4>
              <p>仅记录不阻断</p>
            </el-radio-button>
            <el-radio-button value="strict_block">
              <h4>严格阻断</h4>
              <p>全面检测并阻断所有敏感数据外发</p>
            </el-radio-button>
          </el-radio-group>
        </div>

        <!-- Step 8: Default Policy -->
        <div v-if="currentStep === 7">
          <el-radio-group v-model="defaultPolicyMode" size="large">
            <el-radio-button value="permissive">
              <h4>宽松模式</h4>
              <p>默认放行，只记录高风险行为</p>
            </el-radio-button>
            <el-radio-button value="balanced">
              <h4>平衡模式</h4>
              <p>阻断明显违规，记录中低风险</p>
            </el-radio-button>
            <el-radio-button value="strict">
              <h4>严格模式</h4>
              <p>高风险应用和外发行为直接阻断</p>
            </el-radio-button>
            <el-radio-button value="audit_only">
              <h4>仅审计模式</h4>
              <p>不阻断，只记录和告警</p>
            </el-radio-button>
          </el-radio-group>
        </div>
      </div>

      <div class="step-actions">
        <el-button v-if="currentStep > 0" @click="currentStep--">上一步</el-button>
        <el-button
          v-if="currentStep < 7"
          type="primary"
          @click="handleNext"
          :loading="submitting"
        >
          下一步
        </el-button>
        <el-button
          v-if="currentStep === 7"
          type="success"
          @click="handleFinish"
          :loading="submitting"
        >
          完成初始化
        </el-button>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { ref, reactive } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import { api } from '@/api/client'

const router = useRouter()
const currentStep = ref(0)
const submitting = ref(false)
const featureFile = ref<File | null>(null)
const uploadRef = ref()

const detectedInterfaces = ref<{name: string; mac_address: string | null; speed_mbps: number | null; link_up: boolean; type: string}[]>([])

const adminForm = reactive({
  username: '',
  password: '',
  confirmPassword: '',
  email: '',
  phone: '',
  full_name: '',
  mfa_enabled: false,
})

const adminRules = {
  username: [{ required: true, message: '请输入管理员用户名', trigger: 'blur' }],
  password: [
    { required: true, message: '请输入密码', trigger: 'blur' },
    { min: 12, message: '密码至少12位', trigger: 'blur' },
    {
      validator: (_rule: any, value: string, callback: any) => {
        if (!/[a-z]/.test(value)) callback(new Error('密码需包含小写字母'))
        else if (!/[A-Z]/.test(value)) callback(new Error('密码需包含大写字母'))
        else if (!/[0-9]/.test(value)) callback(new Error('密码需包含数字'))
        else if (!/[!@#$%^&*()_+\-=\[\]{}|;:',.<>?\/]/.test(value)) callback(new Error('密码需包含特殊字符'))
        else callback()
      },
      trigger: 'blur',
    },
  ],
  confirmPassword: [
    { required: true, message: '请确认密码', trigger: 'blur' },
    {
      validator: (_rule: any, value: string, callback: any) => {
        if (value !== adminForm.password) callback(new Error('两次输入的密码不一致'))
        else callback()
      },
      trigger: 'blur',
    },
  ],
}

const deployMode = ref('bridge')

const networkForm = reactive({
  lan_interface: '',
  wan_interface: '',
  mgmt_interface: '',
  mirror_interface: '',
  mtu: 1500,
  enable_bridge: true,
  enable_nat: false,
  enable_dhcp: false,
})

const dbForm = reactive({
  pg_host: 'postgresql', pg_port: 5432, pg_user: 'sentinel', pg_password: 'sentinel', pg_database: 'sentinel_gateway',
  ch_host: 'clickhouse', ch_port: 9000, ch_http_port: 8123, ch_user: 'sentinel', ch_password: 'sentinel', ch_database: 'sentinel_events',
  retention_days: 30, partition_by: 'day', raw_payload_enabled: false, batch_size: 50000, compression_enabled: true,
})

const featureForm = reactive({
  source_url: '', update_interval: 'weekly', auto_update: true,
  enable_domain_rules: true, enable_port_rules: true, enable_url_rules: true,
  enable_sni_rules: true, enable_l7_rules: true,
})

const aiForm = reactive({
  service_type: 'cloud_api', api_base_url: '', api_key: '', default_model: 'gpt-4o',
  allow_log_summary: false, sanitize_before_call: true, max_context_length: 8192,
})

const dlpTemplate = ref('campus')
const defaultPolicyMode = ref('balanced')

function handleFeatureFileChange(file: any) {
  featureFile.value = file.raw
}
function handleFeatureFileRemove() {
  featureFile.value = null
}

async function handleNext() {
  submitting.value = true
  try {
    switch (currentStep.value) {
      case 0:
        await api.setupAdmin(adminForm)
        break
      case 1:
        currentStep.value++
        submitting.value = false
        return // No API call for deployment mode selection
      case 2:
        await api.setupNetwork({ ...networkForm, deployment_mode: deployMode.value })
        break
      case 3:
        await api.setupDatabase(dbForm)
        break
      case 4:
        if (featureFile.value) {
          // Upload .bin file via multipart
          const formData = new FormData()
          formData.append('file', featureFile.value)
          formData.append('auto_activate', 'true')
          await api.setupFeatureLibraryUpload(formData)
        } else {
          await api.setupFeatureLibrary({
            ...featureForm,
            enable_custom_rules: true,
          })
        }
        break
      case 5:
        await api.setupAI(aiForm)
        break
      case 6:
        await api.setupDLP({ template: dlpTemplate.value, enable_default_rules: true })
        break
    }
    currentStep.value++
    ElMessage.success('配置已保存')
  } catch (err: any) {
    ElMessage.error(err?.response?.data?.detail || '配置保存失败')
  } finally {
    submitting.value = false
  }
}

// Fetch real network interfaces when reaching the network step
import { watch } from 'vue'
watch(currentStep, async (step) => {
  if (step === 2 && detectedInterfaces.value.length === 0) {
    try {
      const { data } = await api.getSetupInterfaces()
      detectedInterfaces.value = data.interfaces || []
    } catch {
      // Fallback to empty list
    }
  }
})

async function handleFinish() {
  submitting.value = true
  try {
    await api.setupDefaultPolicy({ policy_mode: defaultPolicyMode.value })
    await api.finishSetup()
    ElMessage.success('系统初始化完成！即将跳转登录页。')
    setTimeout(() => router.push('/login'), 1500)
  } catch (err: any) {
    ElMessage.error(err?.response?.data?.detail || '初始化完成失败')
  } finally {
    submitting.value = false
  }
}
</script>

<style lang="scss" scoped>
.setup-container {
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
  padding: 20px;
}

.setup-card {
  background: #fff;
  border-radius: 12px;
  padding: 40px;
  width: 100%;
  max-width: 900px;
  box-shadow: 0 20px 60px rgba(0, 0, 0, 0.3);
}

.setup-header {
  text-align: center;
  margin-bottom: 30px;

  h1 { color: #303133; margin-bottom: 8px; }
  p { color: #909399; }
}

.step-content {
  min-height: 300px;
  padding: 30px 0;
}

.step-actions {
  display: flex;
  justify-content: center;
  gap: 12px;
  margin-top: 20px;
}

.deploy-modes, .mode-card {
  text-align: center;
  padding: 20px;
}

.mode-card h3 { margin: 12px 0 8px; }
.mode-card p { color: #909399; font-size: 13px; }
</style>
