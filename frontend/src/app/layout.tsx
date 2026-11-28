import type { Metadata } from 'next';
import './globals.css';
import StoreProvider from './StoreProvider';

export const metadata: Metadata = {
  title: 'SECRA v2 — Vulnerability Intelligence Platform',
  description:
    'Self-hosted enterprise CVE & security advisory intelligence platform with multi-region ingestion, Team Asset Exposure matching, proactive alerting, and native MCP Agent access.',
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-slate-950 text-slate-100 antialiased">
        <StoreProvider>{children}</StoreProvider>
      </body>
    </html>
  );
}
