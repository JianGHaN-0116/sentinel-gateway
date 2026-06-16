<template>
  <router-view />
</template>

<script setup lang="ts">
import { onMounted } from 'vue'
import { useAuthStore } from './stores/auth'

const authStore = useAuthStore()

onMounted(async () => {
  // Check if there's a stored token and validate it
  const token = localStorage.getItem('access_token')
  if (token) {
    try {
      await authStore.fetchUserInfo()
    } catch {
      authStore.logout()
    }
  }
})
</script>
