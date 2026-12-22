import type {SidebarsConfig} from '@docusaurus/plugin-content-docs';

// The order of the documentation. Files live in the repository's docs/ folder.
const sidebars: SidebarsConfig = {
  docs: [
    'intro',
    {
      type: 'category',
      label: 'Getting started',
      collapsed: false,
      items: [
        'getting-started/requirements',
        'getting-started/get-the-code',
        'getting-started/install',
        'getting-started/models',
        'getting-started/first-scan',
      ],
    },
    {
      type: 'category',
      label: 'Static analysis',
      collapsed: false,
      items: ['static-analysis/web-ui', 'static-analysis/cli', 'static-analysis/reports', 'static-analysis/api'],
    },
    {
      type: 'category',
      label: 'Sandbox',
      collapsed: false,
      items: [
        'sandbox/overview',
        'sandbox/setup-macos',
        'sandbox/setup-windows',
        'sandbox/usage',
        'sandbox/operations',
        'sandbox/troubleshooting',
      ],
    },
    {
      type: 'category',
      label: 'How it works',
      items: ['concepts/how-it-works', 'concepts/design-choices', 'results'],
    },
    'contributing',
  ],
};

export default sidebars;
