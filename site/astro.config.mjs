import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';

export default defineConfig({
  site: process.env.SITE_URL || 'https://aojea.github.io',
  base: process.env.SITE_BASE ?? '/agents.net',
  integrations: [
    starlight({
      title: 'agents.net',
      tagline: 'Technical reference for AI agent networking, isolation, and identity',
      description:
        'A hands-on technical guide to the AI agent networking stack, from kernel sockets and DNS to ACP, MCP, A2A, provider-side tools, OAuth, OIDC, and capability credentials.',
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
              label: 'About This Guide',
              translations: { es: 'Sobre esta guía' },
              slug: 'index',
            },
          ],
        },
        {
          label: 'The Agent Networking Stack',
          translations: { es: 'La pila de red de agentes' },
          items: [
            {
              label: 'Full Stack and Six Flows',
              translations: { es: 'Pila completa y seis flujos' },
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
              label: 'Agent Protocols and Origins',
              translations: { es: 'Protocolos y orígenes de tráfico' },
              slug: 'stack/agent-protocols',
            },
            {
              label: 'Identity, Tokens, and OIDC',
              translations: { es: 'Identidad, tokens y OIDC' },
              slug: 'stack/identity-and-credentials',
            },
            {
              label: 'Network Audit Methodology',
              translations: { es: 'Metodología de auditoría de red' },
              slug: 'stack/audit-methodology',
            },
          ],
        },
        {
          label: 'Platform Audits',
          translations: { es: 'Auditorías de plataformas' },
          items: [
            {
              label: 'Audit Roadmap',
              translations: { es: 'Hoja de ruta de auditorías' },
              slug: 'audits/roadmap',
            },
            {
              label: 'OpenAI Codex CLI',
              translations: { es: 'OpenAI Codex CLI' },
              slug: 'audits/codex',
            },
          ],
        },
        {
          label: 'Reference Architectures',
          translations: { es: 'Arquitecturas de referencia' },
          items: [
            {
              label: 'Server and Cross-Network Models',
              translations: { es: 'Modelos de servidor y entre redes' },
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
