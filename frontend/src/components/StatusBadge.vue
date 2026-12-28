<script setup lang="ts">
import { statusPresentation, type StatusKind } from '../status';
const props = defineProps<{ value?: string | null; kind?: StatusKind }>();
</script>
<template>
  <span class="status" :class="statusPresentation(props.value, props.kind).tone">{{
    statusPresentation(props.value, props.kind).label
  }}</span>
</template>
