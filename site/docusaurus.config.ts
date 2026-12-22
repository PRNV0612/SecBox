import {themes as prismThemes} from 'prism-react-renderer';
import type {Config} from '@docusaurus/types';
import type * as Preset from '@docusaurus/preset-classic';

// This runs in Node.js - Don't use client-side code here (browser APIs, JSX...)

const REPO = 'https://github.com/PRNV0612/SecBox';

const config: Config = {
  title: 'SecBox',
  tagline: 'Look inside suspicious files. Watch what they do, safely.',
  favicon: 'img/favicon.svg',

  future: {
    v4: true,
  },

  url: 'https://prnv0612.github.io',
  baseUrl: '/SecBox/',
  trailingSlash: false,
  organizationName: 'PRNV0612',
  projectName: 'SecBox',

  onBrokenLinks: 'throw',
  onBrokenAnchors: 'throw',
  markdown: {
    // .md files are plain CommonMark (they also render on GitHub); only .mdx is MDX
    format: 'detect',
    mermaid: true,
    hooks: {onBrokenMarkdownLinks: 'throw'},
  },
  themes: [
    '@docusaurus/theme-mermaid',
    [
      '@easyops-cn/docusaurus-search-local',
      {hashed: true, indexBlog: false, docsDir: '../docs', docsRouteBasePath: '/docs', highlightSearchTermsOnTargetPage: true},
    ],
  ],

  i18n: {
    defaultLocale: 'en',
    locales: ['en'],
  },

  presets: [
    [
      'classic',
      {
        docs: {
          // The docs live in the repository's top-level docs/ folder so they read
          // the same on GitHub and on this site.
          path: '../docs',
          routeBasePath: 'docs',
          sidebarPath: './sidebars.ts',
          editUrl: ({docPath}) => `${REPO}/edit/main/docs/${docPath}`,
        },
        blog: false,
        theme: {
          customCss: './src/css/custom.css',
        },
      } satisfies Preset.Options,
    ],
  ],

  themeConfig: {
    image: 'img/social-card.png',
    colorMode: {
      defaultMode: 'dark',
      respectPrefersColorScheme: true,
    },
    navbar: {
      title: 'SecBox',
      logo: {alt: 'SecBox', src: 'img/logo.svg'},
      items: [
        {type: 'docSidebar', sidebarId: 'docs', position: 'left', label: 'Docs'},
        {to: '/demo', label: 'Live demo', position: 'left'},
        {to: '/docs/getting-started/get-the-code', label: 'Get started', position: 'left'},
        {href: REPO, label: 'GitHub', position: 'right'},
      ],
    },
    footer: {
      style: 'dark',
      links: [
        {
          title: 'Get started',
          items: [
            {label: 'Get the code', to: '/docs/getting-started/get-the-code'},
            {label: 'Install', to: '/docs/getting-started/install'},
            {label: 'Your first scan', to: '/docs/getting-started/first-scan'},
          ],
        },
        {
          title: 'Use SecBox',
          items: [
            {label: 'Static analysis UI', to: '/docs/static-analysis/web-ui'},
            {label: 'Sandbox setup', to: '/docs/sandbox/overview'},
            {label: 'Live demo', to: '/demo'},
          ],
        },
        {
          title: 'Project',
          items: [
            {label: 'GitHub', href: REPO},
            {label: 'Releases', href: `${REPO}/releases`},
            {label: 'Report an issue', href: `${REPO}/issues`},
          ],
        },
      ],
      copyright: `SecBox · open-source malware analysis · built with Docusaurus`,
    },
    prism: {
      theme: prismThemes.github,
      darkTheme: prismThemes.oneDark,
      additionalLanguages: ['bash', 'powershell', 'toml', 'json'],
    },
    mermaid: {
      theme: {light: 'neutral', dark: 'dark'},
    },
  } satisfies Preset.ThemeConfig,
};

export default config;
