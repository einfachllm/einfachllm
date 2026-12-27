<script setup lang="ts">
// How to start the gateway, per platform. The commands are the quickstart's
// (docs/quickstart.md, docs/deploy-kubernetes.md); keep them in step.
import { computed, ref } from "vue";
import HomeIcon from "./HomeIcon.vue";
import releases from "./history.json";

// The newest release; sync-reference.mjs checks the list against CHANGELOG.md.
const zip = `einfachllm-${releases[releases.length - 1].version}-windows-x86_64`;

const OPTIONS = [
  {
    label: "macOS & Linux",
    command: `curl -fsSL https://raw.githubusercontent.com/einfachllm/einfachllm/main/install.sh | sh
einfachllm serve`,
    note: "Checksum verified, no root needed. Opens the console at localhost:8000/admin/app.",
  },
  {
    label: "Windows",
    command: `Expand-Archive .\\${zip}.zip -DestinationPath $env:LOCALAPPDATA\\einfachllm
& "$env:LOCALAPPDATA\\einfachllm\\${zip}\\einfachllm.exe" serve`,
    note: "Download the zip first:",
    link: { text: "latest release", href: "https://github.com/einfachllm/einfachllm/releases/latest" },
  },
  {
    label: "Docker",
    command: `docker run -d --name einfachllm -p 127.0.0.1:8000:8000 \\
  -v einfachllm-data:/home/app \\
  -e EINFACHLLM_CONFIG_DIR= \\
  ghcr.io/einfachllm/einfachllm:latest \\
  einfachllm serve --host 0.0.0.0 --port 8000 --no-browser
docker exec einfachllm cat /home/app/.local/share/einfachllm/master-key`,
    note: "The last command prints the master key. Sign in with it at localhost:8000/admin/app.",
  },
  {
    label: "Kubernetes",
    command: `helm install einfachllm deploy/helm/einfachllm \\
  --set secrets.masterKey="$EINFACHLLM_MASTER_KEY" \\
  --set postgresql.auth.password="$(openssl rand -hex 24)"`,
    note: "From a checkout of the repository. Prepare the chart first:",
    link: { text: "Helm guide", href: "reference/deploy-kubernetes" },
  },
];

const picked = ref(0);
const copied = ref(false);
const option = computed(() => OPTIONS[picked.value]);

function pick(i: number) {
  picked.value = i;
  copied.value = false;
}

async function copy() {
  try {
    await navigator.clipboard.writeText(option.value.command);
    copied.value = true;
  } catch {
    // No clipboard access (plain http): the command can still be selected.
  }
}
</script>

<template>
  <div class="home-term">
    <div class="home-term-bar">
      <div class="home-tabs" role="group" aria-label="Install on">
        <button v-for="(o, i) in OPTIONS" :key="o.label" type="button" :aria-pressed="i === picked" @click="pick(i)">
          {{ o.label }}
        </button>
      </div>
      <button type="button" class="home-copy" aria-live="polite" @click="copy">
        <HomeIcon name="copy" :size="17" />{{ copied ? "Copied" : "Copy" }}
      </button>
    </div>
    <pre><code>{{ option.command }}</code></pre>
    <p class="home-note">{{ option.note }} <a v-if="option.link" :href="option.link.href">{{ option.link.text }}</a></p>
  </div>
</template>
