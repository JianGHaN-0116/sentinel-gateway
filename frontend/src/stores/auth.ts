import { defineStore } from 'pinia'
import { ref, computed } from 'vue'
import { api } from '@/api/client'

export const useAuthStore = defineStore('auth', () => {
  const user = ref<any>(null)
  const token = ref<string | null>(localStorage.getItem('access_token'))
  const refreshTokenValue = ref<string | null>(localStorage.getItem('refresh_token'))

  const isAuthenticated = computed(() => !!token.value)
  const isAdmin = computed(() => user.value?.is_superuser ?? false)

  async function checkSetupStatus() {
    return api.getSetupStatus()
  }

  async function login(username: string, password: string) {
    const { data } = await api.login({ username, password })
    token.value = data.access_token
    refreshTokenValue.value = data.refresh_token
    localStorage.setItem('access_token', data.access_token)
    localStorage.setItem('refresh_token', data.refresh_token)
    await fetchUserInfo()
    return data
  }

  async function fetchUserInfo() {
    try {
      const { data } = await api.getMe()
      user.value = data
      return data
    } catch {
      logout()
      throw new Error('Failed to fetch user info')
    }
  }

  async function refreshAccessToken() {
    if (!refreshTokenValue.value) {
      logout()
      throw new Error('No refresh token')
    }
    try {
      const { data } = await api.refreshToken({ refresh_token: refreshTokenValue.value })
      token.value = data.access_token
      refreshTokenValue.value = data.refresh_token
      localStorage.setItem('access_token', data.access_token)
      localStorage.setItem('refresh_token', data.refresh_token)
      return data
    } catch {
      logout()
      throw new Error('Failed to refresh token')
    }
  }

  function logout() {
    token.value = null
    refreshTokenValue.value = null
    user.value = null
    localStorage.removeItem('access_token')
    localStorage.removeItem('refresh_token')
  }

  return {
    user,
    token,
    isAuthenticated,
    isAdmin,
    checkSetupStatus,
    login,
    fetchUserInfo,
    refreshAccessToken,
    logout,
  }
})
