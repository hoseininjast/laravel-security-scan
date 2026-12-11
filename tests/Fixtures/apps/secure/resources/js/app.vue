<script setup>
import { ref } from 'vue'
import DOMPurify from 'dompurify'

const userContent = ref('<script>alert("xss")</script>')
const trustedContent = ref('<div class="safe">Trusted content</div>')
</script>

<template>
  <div>
    <!-- Safe: Using v-html with sanitized content -->
    <div v-html="DOMPurify.sanitize(userContent)"></div>

    <!-- Safe: Using interpolation (escaped by default) -->
    <div>{{ userContent }}</div>
  </div>
</template>