import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';

export default defineConfig({
  site: process.env.SITE_URL || 'https://aojea.github.io',
  base: process.env.SITE_BASE ?? '/agents.net',
  integrations: [
    starlight({
      title: 'agents.net',
      logo: {
        src: './src/assets/logo.svg',
        alt: 'agents.net logo',
      },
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
          href: 'https://github.com/aojea/agents.net/tree/site',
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
            {
              label: 'Glossary and Concept Map',
              translations: { es: 'Glosario y mapa conceptual' },
              slug: 'glossary',
            },
          ],
        },
        {
          label: 'Part 1. How Agent Networking Works',
          translations: { es: 'Parte 1. La pila de red' },
          items: [
            {
              label: 'Six Traffic Flows',
              translations: { es: 'Seis flujos de tráfico' },
              slug: 'stack/overview',
            },
            {
              label: 'Threat Model and Trust Boundaries',
              translations: { es: 'Modelo de amenazas y fronteras' },
              slug: 'stack/threat-model',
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
              translations: { es: 'Proveedores MaaS y auth cloud' },
              slug: 'stack/maas-providers',
            },
            {
              label: 'LLM and Agent Gateways',
              translations: { es: 'Pasarelas LLM y de agentes' },
              slug: 'stack/llm-gateways',
            },
            {
              label: 'ACP, MCP, A2A, PAP, and UCP',
              translations: { es: 'ACP, MCP, A2A, PAP y UCP' },
              slug: 'stack/agent-protocols',
            },
            {
              label: 'Browser and Computer-Use Agents',
              translations: { es: 'Agentes de navegador y escritorio' },
              slug: 'stack/browser-and-computer-use',
            },
            {
              label: 'AuthN, AuthZ, and Credentials',
              translations: { es: 'AuthN, AuthZ y credenciales' },
              slug: 'stack/identity-and-credentials',
            },
          ],
        },
        {
          label: 'Part 2. Hands-On Labs',
          translations: { es: 'Parte 2. Laboratorios prácticos' },
          items: [
            {
              label: 'Lab 1. Empty Namespaces and Bridges',
              translations: { es: 'Lab 1. Namespaces vacíos y puentes' },
              slug: 'labs/01-namespaces-and-sockets',
              badge: { text: { en: 'No root', es: 'Sin root' }, variant: 'tip' },
            },
            {
              label: 'Lab 2. Proxy Bypasses and DNS Leaks',
              translations: { es: 'Lab 2. Evasión de proxies y DNS' },
              slug: 'labs/02-proxies-dns-and-leaks',
              badge: { text: { en: 'No root', es: 'Sin root' }, variant: 'tip' },
            },
            {
              label: 'Lab 3. Secret-Injecting Boundaries',
              translations: { es: 'Lab 3. Fronteras de credenciales' },
              slug: 'labs/03-credential-boundaries',
              badge: { text: { en: 'No root', es: 'Sin root' }, variant: 'tip' },
            },
            {
              label: 'Lab 4. strace, eBPF, and tcpdump',
              translations: { es: 'Lab 4. strace, eBPF y tcpdump' },
              slug: 'labs/04-real-traffic-and-observability',
            },
            {
              label: 'Lab 5. TLS Keyloggers vs MITM',
              translations: { es: 'Lab 5. Keyloggers TLS frente a MITM' },
              slug: 'labs/05-tls-keylog-and-mitm',
            },
          ],
        },
        {
          label: 'Part 3. Live Platform Audits',
          translations: { es: 'Parte 3. Auditorías reales' },
          items: [
            {
              label: 'Cross-Platform Comparison',
              translations: { es: 'Comparativa de plataformas' },
              slug: 'audits/comparison',
            },
            {
              label: 'How to Audit Any Agent',
              translations: { es: 'Cómo auditar cualquier agente' },
              slug: 'audits/methodology',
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
              badge: { text: { en: 'Source + CLI', es: 'Código + CLI' }, variant: 'note' },
            },
          ],
        },
        {
          label: 'Part 4. Case Studies',
          translations: { es: 'Parte 4. Casos de estudio' },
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
          label: 'Part 5. Reference Architectures and Operations',
          translations: { es: 'Parte 5. Arquitecturas y operación' },
          items: [
            {
              label: 'Topologies, Ecosystem, and Ops',
              translations: { es: 'Topologías, ecosistema y operación' },
              slug: 'architecture/topologies-and-operations',
            },
            {
              label: 'Two-Tier Isolation and Agent Mesh',
              translations: { es: 'Aislamiento en dos niveles y Agent Mesh' },
              slug: 'architecture/overview',
            },
          ],
        },
        {
          label: 'Quick Reference',
          translations: { es: 'Referencia rápida' },
          items: [
            {
              label: 'Security Checklist and Env Vars',
              translations: { es: 'Checklist de seguridad y variables' },
              slug: 'reference/security-checklist',
            },
            {
              label: 'Standards, RFCs, and Specs Index',
              translations: { es: 'Índice de estándares, RFCs y specs' },
              slug: 'reference/standards-index',
            },
          ],
        },
      ],
      head: [
        {
          tag: 'meta',
          attrs: {
            property: 'og:image',
            content: 'https://aojea.github.io/agents.net/og-card.png',
          },
        },
        {
          tag: 'meta',
          attrs: {
            property: 'og:image:width',
            content: '1200',
          },
        },
        {
          tag: 'meta',
          attrs: {
            property: 'og:image:height',
            content: '630',
          },
        },
        {
          tag: 'meta',
          attrs: {
            property: 'og:image:alt',
            content: 'agents.net: How AI Agents Use the Network, tested on real Linux kernels',
          },
        },
        {
          tag: 'meta',
          attrs: {
            name: 'twitter:image',
            content: 'https://aojea.github.io/agents.net/og-card.png',
          },
        },
        {
          tag: 'meta',
          attrs: {
            name: 'theme-color',
            content: '#0b0f17',
            media: '(prefers-color-scheme: dark)',
          },
        },
        {
          tag: 'meta',
          attrs: {
            name: 'theme-color',
            content: '#ffffff',
            media: '(prefers-color-scheme: light)',
          },
        },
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
