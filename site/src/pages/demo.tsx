import type {ReactNode} from 'react';
import Layout from '@theme/Layout';
import useBaseUrl from '@docusaurus/useBaseUrl';
import styles from './demo.module.css';

// The demo is the real SecBox UI, built with `npm run build:demo` in web/ into
// static/demo-app/. It shows pre-generated reports and makes no network requests.
export default function Demo(): ReactNode {
  const src = useBaseUrl('/demo-app/');
  return (
    <Layout
      title="Live demo"
      description="Explore real SecBox static analysis reports: verdicts, structure, imports, IOCs, YARA matches and entropy."
      noFooter>
      <iframe className={styles.frame} src={src} title="SecBox static analysis demo" />
    </Layout>
  );
}
