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
        'A technical reference dissecting the full networking stack of AI agents — from kernel sockets and DNS to ACP, MCP, A2A, provider-side tools, OAuth, OIDC, and capability credentials.',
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
          items: [{ label: 'About This Reference', slug: 'index' }],
        },
        {
          label: 'The Agent Networking Stack',
          items: [
            { label: 'Full Stack and Six Flows', slug: 'stack/overview' },
            { label: 'Sockets and OS Isolation', slug: 'stack/sockets-and-isolation' },
            { label: 'DNS, TLS, and Proxies', slug: 'stack/dns-tls-and-proxies' },
            { label: 'Agent Protocols and Origins', slug: 'stack/agent-protocols' },
            { label: 'Identity, Tokens, and OIDC', slug: 'stack/identity-and-credentials' },
            { label: 'Network Audit Methodology', slug: 'stack/audit-methodology' },
          ],
        },
        {
          label: 'Platform Audits',
          items: [
            { label: 'Audit Roadmap', slug: 'audits/roadmap' },
          ],
        },
        {
          label: 'Reference Architectures',
          items: [
            { label: 'Server and Cross-Network Models', slug: 'architecture/overview' },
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
