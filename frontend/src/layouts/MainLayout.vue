<template>
  <div class="main-layout">
    <el-container>
      <el-aside :width="isCollapsed ? '64px' : '220px'" class="sidebar">
        <div class="logo">
          <img src="/logo.svg" alt="Sentinel" v-if="!isCollapsed" />
          <span v-if="!isCollapsed">Sentinel Gateway</span>
          <el-icon v-else :size="28"><Monitor /></el-icon>
        </div>
        <el-menu
          :default-active="activeMenu"
          :collapse="isCollapsed"
          router
          background-color="#001529"
          text-color="#ffffffb3"
          active-text-color="#409EFF"
        >
          <el-menu-item index="/">
            <el-icon><Odometer /></el-icon>
            <span>态势大屏</span>
          </el-menu-item>
          <el-menu-item index="/assets/devices">
            <el-icon><Monitor /></el-icon>
            <span>资产设备</span>
          </el-menu-item>
          <el-menu-item index="/users">
            <el-icon><User /></el-icon>
            <span>用户管理</span>
          </el-menu-item>
          <el-menu-item index="/applications">
            <el-icon><Grid /></el-icon>
            <span>应用识别</span>
          </el-menu-item>
          <el-menu-item index="/vpn">
            <el-icon><Connection /></el-icon>
            <span>VPN/代理识别</span>
          </el-menu-item>
          <el-menu-item index="/tor">
            <el-icon><Hide /></el-icon>
            <span>Tor 流量检测</span>
          </el-menu-item>
          <el-menu-item index="/policies">
            <el-icon><Lock /></el-icon>
            <span>策略管理</span>
          </el-menu-item>
          <el-menu-item index="/dlp">
            <el-icon><Warning /></el-icon>
            <span>DLP 数据防泄漏</span>
          </el-menu-item>
          <el-menu-item index="/events">
            <el-icon><Document /></el-icon>
            <span>事件日志</span>
          </el-menu-item>
          <el-menu-item index="/reports">
            <el-icon><DataAnalysis /></el-icon>
            <span>审计报告</span>
          </el-menu-item>
          <el-menu-item index="/ai-assistant">
            <el-icon><ChatDotRound /></el-icon>
            <span>AI 安全助手</span>
          </el-menu-item>
          <el-sub-menu index="/system">
            <template #title>
              <el-icon><Setting /></el-icon>
              <span>系统管理</span>
            </template>
            <el-menu-item index="/system/network">网络配置</el-menu-item>
            <el-menu-item index="/system/database">数据库配置</el-menu-item>
            <el-menu-item index="/system/feature-library">特征库管理</el-menu-item>
            <el-menu-item index="/system/api-keys">API 密钥</el-menu-item>
            <el-menu-item index="/system/audit">审计日志</el-menu-item>
          </el-sub-menu>
        </el-menu>
      </el-aside>

      <el-container>
        <el-header class="top-header">
          <div class="header-left">
            <el-button
              :icon="isCollapsed ? 'Expand' : 'Fold'"
              @click="isCollapsed = !isCollapsed"
              text
            />
            <el-breadcrumb separator="/">
              <el-breadcrumb-item :to="{ path: '/' }">首页</el-breadcrumb-item>
              <el-breadcrumb-item v-if="pageTitle">{{ pageTitle }}</el-breadcrumb-item>
            </el-breadcrumb>
          </div>
          <div class="header-right">
            <el-badge :value="riskAlerts" :max="99" class="alert-badge">
              <el-icon :size="20"><Bell /></el-icon>
            </el-badge>
            <el-dropdown trigger="click">
              <span class="user-info">
                <el-avatar :size="32" icon="UserFilled" />
                <span class="username">{{ authStore.user?.username || 'Admin' }}</span>
              </span>
              <template #dropdown>
                <el-dropdown-menu>
                  <el-dropdown-item @click="handleChangePassword">
                    <el-icon><Key /></el-icon>修改密码
                  </el-dropdown-item>
                  <el-dropdown-item @click="router.push('/system/network')">
                    <el-icon><Setting /></el-icon>系统设置
                  </el-dropdown-item>
                  <el-dropdown-item divided @click="handleLogout">
                    <el-icon><SwitchButton /></el-icon>退出登录
                  </el-dropdown-item>
                </el-dropdown-menu>
              </template>
            </el-dropdown>
          </div>
        </el-header>

        <el-main class="main-content">
          <router-view />
        </el-main>
      </el-container>
    </el-container>

    <!-- Password Change Dialog -->
    <el-dialog v-model="showPwdDialog" title="修改密码" width="420px">
      <el-form :model="pwdForm" label-width="100px">
        <el-form-item label="当前密码"><el-input v-model="pwdForm.current" type="password" show-password /></el-form-item>
        <el-form-item label="新密码"><el-input v-model="pwdForm.newPass" type="password" show-password placeholder="12位以上，含大小写数字特殊字符" /></el-form-item>
        <el-form-item label="确认密码"><el-input v-model="pwdForm.confirm" type="password" show-password /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="showPwdDialog = false">取消</el-button>
        <el-button type="primary" @click="doChangePassword" :loading="pwdChanging">确认修改</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { ref, computed, reactive } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import { useAuthStore } from '@/stores/auth'
import { api } from '@/api/client'

const route = useRoute()
const router = useRouter()
const authStore = useAuthStore()

const isCollapsed = ref(false)
const riskAlerts = ref(0)

const showPwdDialog = ref(false)
const pwdChanging = ref(false)
const pwdForm = reactive({ current: '', newPass: '', confirm: '' })

function handleChangePassword() {
  pwdForm.current = ''
  pwdForm.newPass = ''
  pwdForm.confirm = ''
  showPwdDialog.value = true
}

async function doChangePassword() {
  if (pwdForm.newPass !== pwdForm.confirm) {
    ElMessage.error('两次输入的密码不一致')
    return
  }
  pwdChanging.value = true
  try {
    await api.changePassword(pwdForm.current, pwdForm.newPass)
    ElMessage.success('密码修改成功，请重新登录')
    showPwdDialog.value = false
    authStore.logout()
    router.push('/login')
  } catch { /* handled */ }
  finally { pwdChanging.value = false }
}

const activeMenu = computed(() => route.path)
const pageTitle = computed(() => {
  const titles: Record<string, string> = {
    '/': '态势大屏',
    '/assets/devices': '资产设备',
    '/users': '用户管理',
    '/applications': '应用识别',
    '/vpn': 'VPN/代理识别',
    '/tor': 'Tor 流量检测',
    '/policies': '策略管理',
    '/dlp': 'DLP 数据防泄漏',
    '/events': '事件日志',
    '/reports': '审计报告',
    '/ai-assistant': 'AI 安全助手',
    '/system/network': '网络配置',
    '/system/database': '数据库配置',
    '/system/feature-library': '特征库管理',
    '/system/api-keys': 'API 密钥',
    '/system/audit': '审计日志',
  }
  return titles[route.path] || ''
})

function handleLogout() {
  authStore.logout()
  router.push('/login')
}
</script>

<style lang="scss" scoped>
.main-layout {
  height: 100vh;

  .sidebar {
    background-color: #001529;
    overflow: hidden;
    transition: width 0.3s;

    .logo {
      height: 64px;
      display: flex;
      align-items: center;
      justify-content: center;
      color: #fff;
      font-size: 18px;
      font-weight: bold;
      gap: 8px;
      border-bottom: 1px solid rgba(255, 255, 255, 0.1);

      img {
        width: 32px;
        height: 32px;
      }
    }

    .el-menu {
      border-right: none;
    }
  }

  .top-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    background: #fff;
    border-bottom: 1px solid #e4e7ed;
    padding: 0 16px;
    height: 56px;

    .header-left {
      display: flex;
      align-items: center;
      gap: 16px;
    }

    .header-right {
      display: flex;
      align-items: center;
      gap: 20px;

      .alert-badge {
        cursor: pointer;
      }

      .user-info {
        display: flex;
        align-items: center;
        gap: 8px;
        cursor: pointer;

        .username {
          font-size: 14px;
          color: #303133;
        }
      }
    }
  }

  .main-content {
    background: #f0f2f5;
    padding: 20px;
    min-height: calc(100vh - 56px);
    overflow-y: auto;
  }
}
</style>
