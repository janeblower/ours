import DefaultTheme from 'vitepress/theme'
import { onMounted, watch, nextTick } from 'vue'
import { useRoute, type Theme } from 'vitepress'
import { enhance, remember } from './ours.js'
import './ours.css'

export default {
  extends: DefaultTheme,
  setup() {
    const route = useRoute()
    onMounted(() => {
      remember()
      enhance()
    })
    watch(() => route.path, () => nextTick(enhance))
  },
} satisfies Theme
