import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';

export default defineConfig({
  site: process.env.SITE_URL || 'https://aojea.github.io',
  base: process.env.SITE_BASE ?? '/agents.net',
  integrations: [
    starlight({
      title: 'agents.net',
      tagline: 'How AI agents use the network, tested on real Linux kernels',
      description:
        'A hands-on technical reference on AI agent networking, isolation, and identity, backed by live strace captures, runnable labs, and empirical platform audits.',
      defaultLocale: 'root',
      locales: {
        root: {
          label: 'English',
          lang: 'en',
        },
        es: {
          label: 'Español',
          lang: 'es-ES',
        },
      },
      social: [
        {
          icon: 'github',
          label: 'GitHub',
          href: 'https://github.com/aojea/agents.net',
        },
      ],
      editLink: {
        baseUrl: 'https://github.com/aojea/agents.net/edit/site/site/',
      },
      customCss: ['./src/styles/custom.css'],
      expressiveCode: {
        themes: ['github-dark-default', 'github-light-default'],
        styleOverrides: {
          borderRadius: '0.375rem',
          codeFontFamily:
            "'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace",
        },
      },
      sidebar: [
        {
          label: 'Start Here',
          translations: { es: 'Empieza aquí' },
          items: [
            {
              label: 'Guide Overview',
              translations: { es: 'Guía general' },
              slug: 'index',
            },
          ],
        },
        {
          label: 'How Agent Networking Works',
          translations: { es: 'La pila de red' },
          items: [
            {
              label: 'Six Traffic Flows',
              translations: { es: 'Seis flujos de tráfico' },
              slug: 'stack/overview',
            },
            {
              label: 'Sockets and OS Isolation',
              translations: { es: 'Sockets y aislamiento del SO' },
              slug: 'stack/sockets-and-isolation',
            },
            {
              label: 'DNS, TLS, and Proxies',
              translations: { es: 'DNS, TLS y proxies' },
              slug: 'stack/dns-tls-and-proxies',
            },
            {
              label: 'MaaS Providers and Cloud Auth',
              translations: { es: 'Proveedores MaaS y autenticación' },
              slug: 'stack/maas-providers',
            },
            {
              label: 'LLM and Agent Gateways',
              translations: { es: 'Pasarelas LLM y de agentes' },
              slug: 'stack/llm-gateways',
            },
            {
              label: 'ACP, MCP, A2A, PAP, UCP, and Cloud Calls',
              translations: { es: 'ACP, MCP, A2A, PAP, UCP y nube' },
              slug: 'stack/agent-protocols',
            },
            {
              label: 'AuthN, AuthZ, and Credentials',
              translations: { es: 'AuthN, AuthZ y credenciales' },
              slug: 'stack/identity-and-credentials',
            },
          ],
        },
        {
          label: 'Hands-On Labs',
          translations: { es: 'Laboratorios prácticos' },
          items: [
            {
              label: 'Lab 1: Empty Namespaces and Bridges',
              translations: { es: 'Lab 1: Namespaces vacíos y puentes' },
              slug: 'labs/01-namespaces-and-sockets',
            },
            {
              label: 'Lab 2: Proxy Bypasses and DNS Leaks',
              translations: { es: 'Lab 2: Evasión de proxies y fugas DNS' },
              slug: 'labs/02-proxies-dns-and-leaks',
            },
            {
              label: 'Lab 3: Secret-Injecting Boundaries',
              translations: { es: 'Lab 3: Fronteras de credenciales' },
              slug: 'labs/03-credential-boundaries',
            },
            {
              label: 'Lab 4: strace Blind Spots, eBPF, and tcpdump',
              translations: { es: 'Lab 4: Límites de strace, eBPF y tcpdump' },
              slug: 'labs/04-real-traffic-and-observability',
            },
            {
              label: 'Lab 5: TLS Keyloggers vs MITM Proxies',
              translations: { es: 'Lab 5: Keyloggers TLS frente a proxy MITM' },
              slug: 'labs/05-tls-keylog-and-mitm',
            },
          ],
        },
        {
          label: 'Live Platform Audits',
          translations: { es: 'Auditorías reales' },
          items: [
            {
              label: 'Cross-Platform Comparison',
              translations: { es: 'Comparativa de plataformas' },
              slug: 'audits/comparison',
            },
            {
              label: 'OpenAI Codex CLI',
              translations: { es: 'OpenAI Codex CLI' },
              slug: 'audits/codex',
            },
            {
              label: 'Claude Code and srt',
              translations: { es: 'Claude Code y srt' },
              slug: 'audits/claude-srt',
            },
            {
              label: 'OpenCode',
              translations: { es: 'OpenCode' },
              slug: 'audits/opencode',
            },
            {
              label: 'Google Antigravity CLI (agy)',
              translations: { es: 'Google Antigravity CLI (agy)' },
              slug: 'audits/antigravity-cli',
            },
            {
              label: 'Google Gemini CLI',
              translations: { es: 'Google Gemini CLI' },
              slug: 'audits/gemini-cli',
            },
            {
              label: 'OpenClaw and OpenShell',
              translations: { es: 'OpenClaw y OpenShell' },
              slug: 'audits/openclaw-openshell',
            },
            {
              label: 'How to Audit Any Agent',
              translations: { es: 'Cómo auditar cualquier agente' },
              slug: 'audits/methodology',
            },
          ],
        },
        {
          label: 'Case Studies',
          translations: { es: 'Casos de estudio' },
          items: [
            {
              label: 'DGT Spain and ARTEX',
              translations: { es: 'La DGT y ARTEX' },
              slug: 'case-studies/dgt-artex',
            },
            {
              label: 'Claude Desktop Umber Finch',
              translations: { es: 'Claude Desktop y Umber Finch' },
              slug: 'case-studies/anthropic-umber-finch',
            },
          ],
        },
        {
          label: 'Fixing the Stack',
          translations: { es: 'Cómo resolverlo' },
          items: [
            {
              label: 'Server Isolation and Agent Mesh',
              translations: { es: 'Aislamiento en servidor y Agent Mesh' },
              slug: 'architecture/overview',
            },
          ],
        },
      ],
      head: [
        {
          tag: 'link',
          attrs: {
            rel: 'preconnect',
            href: 'https://fonts.googleapis.com',
          },
        },
        {
          tag: 'link',
          attrs: {
            rel: 'preconnect',
            href: 'https://fonts.gstatic.com',
            crossorigin: '',
          },
        },
        {
          tag: 'link',
          attrs: {
            rel: 'stylesheet',
            href: 'https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap',
          },
        },
      ],
    }),
  ],
});
