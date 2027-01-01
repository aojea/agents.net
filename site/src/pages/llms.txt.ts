import fs from 'node:fs';
import path from 'node:path';
import type { APIRoute } from 'astro';

const SITE_BASE = 'https://aojea.github.io/agents.net';

interface DocSection {
  heading: string;
  slugs: string[];
}

const SECTIONS: DocSection[] = [
  {
    heading: 'Start Here',
    slugs: ['index', 'glossary'],
  },
  {
    heading: 'Part 1. How Agent Networking Works',
    slugs: [
      'stack/overview',
      'stack/threat-model',
      'stack/sockets-and-isolation',
      'stack/dns-tls-and-proxies',
      'stack/maas-providers',
      'stack/llm-gateways',
      'stack/agent-protocols',
      'stack/browser-and-computer-use',
      'stack/identity-and-credentials',
    ],
  },
  {
    heading: 'Part 2. Hands-On Labs',
    slugs: [
      'labs/01-namespaces-and-sockets',
      'labs/02-proxies-dns-and-leaks',
      'labs/03-credential-boundaries',
      'labs/04-real-traffic-and-observability',
      'labs/05-tls-keylog-and-mitm',
    ],
  },
  {
    heading: 'Part 3. Live Platform Audits',
    slugs: [
      'audits/comparison',
      'audits/methodology',
      'audits/codex',
      'audits/claude-srt',
      'audits/opencode',
      'audits/antigravity-cli',
      'audits/gemini-cli',
      'audits/openclaw-openshell',
    ],
  },
  {
    heading: 'Part 4. Case Studies',
    slugs: [
      'case-studies/dgt-artex',
      'case-studies/anthropic-umber-finch',
      'case-studies/openai-codex-diff-leak',
      'case-studies/xai-grok-cli-traces',
    ],
  },
  {
    heading: 'Part 5. Reference Architectures and Operations',
    slugs: ['architecture/topologies-and-operations', 'architecture/overview'],
  },
  {
    heading: 'Quick Reference',
    slugs: ['reference/security-checklist', 'reference/standards-index'],
  },
];

function parseFrontmatter(raw: string): { title: string; description: string } {
  const m = raw.match(/^---\n([\s\S]*?)\n---/);
  const fm = m ? m[1] : '';
  const titleMatch = fm.match(/^title:\s*(.+)$/m);
  const descMatch = fm.match(/^description:\s*(.+)$/m);
  const stripQuotes = (s: string) => s.trim().replace(/^["']|["']$/g, '');
  return {
    title: titleMatch ? stripQuotes(titleMatch[1]) : 'Untitled',
    description: descMatch ? stripQuotes(descMatch[1]) : '',
  };
}

export const GET: APIRoute = () => {
  const docsDir = path.resolve(process.cwd(), 'src/content/docs');
  const lines: string[] = [
    '# agents.net - How AI Agents Use the Network',
    '',
    '> An empirical, vendor-neutral technical reference on AI agent networking, OS socket isolation, DNS/TLS/proxies, MaaS and LLM gateways, ACP/MCP/A2A/PAP/UCP, browser/computer-use confinement, identity, live Linux platform audits, and production reference architectures.',
    '',
    `- Full single-file text edition: ${SITE_BASE}/llms-full.txt`,
    `- Spanish edition (es-ES): ${SITE_BASE}/es/`,
    `- Reproducible Linux probes & Go verification code: https://github.com/aojea/agents.net/tree/site/probes`,
    '',
  ];

  for (const sec of SECTIONS) {
    lines.push(`## ${sec.heading}`);
    lines.push('');
    for (const slug of sec.slugs) {
      const filePath = path.join(docsDir, `${slug}.mdx`);
      if (!fs.existsSync(filePath)) continue;
      const { title, description } = parseFrontmatter(fs.readFileSync(filePath, 'utf-8'));
      const url = slug === 'index' ? `${SITE_BASE}/` : `${SITE_BASE}/${slug}/`;
      lines.push(description ? `- [${title}](${url}): ${description}` : `- [${title}](${url})`);
    }
    lines.push('');
  }

  return new Response(lines.join('\n'), {
    headers: { 'Content-Type': 'text/plain; charset=utf-8' },
  });
};
