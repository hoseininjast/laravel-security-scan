<script setup>
import { ref } from 'vue'

const userContent = ref('<script>alert("xss")</script>')
const htmlContent = ref('<div class="user">Hello <b>World</b></div>')
</script>

<template>
  <div>
    <!-- Vulnerable: v-html with user input -->
    <div v-html="userContent"></div>

    <!-- Safe: v-html with trusted content -->
    <div v-html="htmlContent"></div>

    <!-- Also dangerous: v-html with computed -->
    <div v-html="computedHtml"></div>
  </div>
</template>

<script>
export default {
  computed: {
    computedHtml() {
      return this.$route.params.html
    }
  }
}
</script>