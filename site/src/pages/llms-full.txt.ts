import fs from 'node:fs';
import path from 'node:path';
import type { APIRoute } from 'astro';

const SITE_BASE = 'https://aojea.github.io/agents.net';

const ORDERED_SLUGS = [
  'index',
  'glossary',
  'stack/overview',
  'stack/threat-model',
  'stack/sockets-and-isolation',
  'stack/dns-tls-and-proxies',
  'stack/maas-providers',
  'stack/llm-gateways',
  'stack/agent-protocols',
  'stack/browser-and-computer-use',
  'stack/identity-and-credentials',
  'labs/01-namespaces-and-sockets',
  'labs/02-proxies-dns-and-leaks',
  'labs/03-credential-boundaries',
  'labs/04-real-traffic-and-observability',
  'labs/05-tls-keylog-and-mitm',
  'audits/comparison',
  'audits/methodology',
  'audits/codex',
  'audits/claude-srt',
  'audits/opencode',
  'audits/antigravity-cli',
  'audits/gemini-cli',
  'audits/openclaw-openshell',
  'case-studies/dgt-artex',
  'case-studies/anthropic-umber-finch',
  'case-studies/openai-codex-diff-leak',
  'case-studies/xai-grok-cli-traces',
  'architecture/topologies-and-operations',
  'architecture/overview',
  'reference/security-checklist',
  'reference/standards-index',
];

function decodeEntities(str: string): string {
  return str
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"');
}

function absUrl(href: string): string {
  if (href.startsWith('/agents.net/')) {
    return `${SITE_BASE}${href.slice('/agents.net'.length)}`;
  }
  if (href === '/agents.net') return `${SITE_BASE}/`;
  return href;
}

function cleanMdxToMarkdown(raw: string): { title: string; body: string } {
  const fmMatch = raw.match(/^---\n([\s\S]*?)\n---\n*/);
  const fm = fmMatch ? fmMatch[1] : '';
  const titleMatch = fm.match(/^title:\s*(.+)$/m);
  const title = titleMatch ? titleMatch[1].trim().replace(/^["']|["']$/g, '') : 'Untitled';
  let body = fmMatch ? raw.slice(fmMatch[0].length) : raw;

  // Strip MDX imports and visual-only diagram tags while preserving structured content.
  body = body.replace(/^import\s+.*$/gm, '');
  body = body.replace(/<[A-Z][A-Za-z0-9]*Diagram\b[^>]*\/>/g, '');
  body = body.replace(/<TerminalCast\b[^>]*title="([^"]*)"[^>]*\/>/g, '[Terminal replay: $1]');
  body = body.replace(/<div class="layer-meta">([\s\S]*?)<\/div>/g, (_m, inner) => {
    const withLinks = inner.replace(
      /<a\b[^>]*href="([^"]*)"[^>]*>([\s\S]*?)<\/a>/g,
      (_a: string, href: string, text: string) => `[${decodeEntities(text.trim())}](${absUrl(href)})`
    );
    const chips = withLinks
      .replace(/<\/span>\s*<span>/g, ' | ')
      .replace(/<\/?span>/g, '')
      .replace(/\s+/g, ' ')
      .trim();
    return decodeEntities(chips);
  });
  body = body.replace(/<LinkCard\b([\s\S]*?)\/>/g, (_m, attrs) => {
    const t = attrs.match(/title="([^"]*)"/)?.[1] || '';
    const d = attrs.match(/description="([^"]*)"/)?.[1] || '';
    const h = attrs.match(/href="([^"]*)"/)?.[1] || '';
    const link = h ? `[${decodeEntities(t)}](${absUrl(h)})` : decodeEntities(t);
    return d ? `- ${link}: ${decodeEntities(d)}` : `- ${link}`;
  });
  body = body.replace(
    /<Card\b[^>]*title="([^"]*)"[^>]*>([\s\S]*?)<\/Card>/g,
    (_m, cardTitle: string, inner: string) => {
      const dedented = inner
        .split('\n')
        .map((line: string) => line.trim())
        .join('\n')
        .trim();
      return `\n### ${cardTitle}\n\n${dedented}\n`;
    }
  );
  body = body.replace(/<Badge\b[^>]*text="([^"]*)"[^>]*\/>/g, '($1)');
  body = body.replace(/<Aside\b[^>]*title="([^"]*)"[^>]*>/g, '\n> Note ($1):');
  body = body.replace(/<Aside\b[^>]*>/g, '\n> Note:');
  body = body.replace(/<\/Aside>/g, '\n');
  body = body.replace(/<details\b[^>]*>\s*<summary>([\s\S]*?)<\/summary>/g, '\n### $1\n');
  body = body.replace(/<\/details>/g, '\n');
  body = body.replace(/<\/?(?:CardGrid|div)\b[^>]*>/g, '');
  body = body.replace(/\]\(\/agents\.net(\/[^)]*)\)/g, `](${SITE_BASE}$1)`);
  body = body.replace(/^[ \t]+(- \[)/gm, '$1');
  body = body.replace(/\n{3,}/g, '\n\n').trim();

  return { title, body };
}

export const GET: APIRoute = () => {
  const docsDir = path.resolve(process.cwd(), 'src/content/docs');
  const chunks: string[] = [
    '# agents.net - Complete Reference Text (English)',
    `Source: ${SITE_BASE}/`,
    `Index: ${SITE_BASE}/llms.txt`,
    '',
  ];

  for (const slug of ORDERED_SLUGS) {
    const filePath = path.join(docsDir, `${slug}.mdx`);
    if (!fs.existsSync(filePath)) continue;
    const { title, body } = cleanMdxToMarkdown(fs.readFileSync(filePath, 'utf-8'));
    const url = slug === 'index' ? `${SITE_BASE}/` : `${SITE_BASE}/${slug}/`;
    chunks.push('================================================================================');
    chunks.push(`# ${title}`);
    chunks.push(`URL: ${url}`);
    chunks.push('');
    chunks.push(body);
    chunks.push('');
  }

  return new Response(chunks.join('\n'), {
    headers: { 'Content-Type': 'text/plain; charset=utf-8' },
  });
};
