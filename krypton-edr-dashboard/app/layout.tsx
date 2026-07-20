import { Analytics } from '@vercel/analytics/next'
import type { Metadata, Viewport } from 'next'
import '../src/krypton.css'

export const metadata: Metadata = {
  title: 'Krypton EDR Dashboard',
  description: 'Enterprise Endpoint Threat Detection & Response Dashboard',
  generator: 'v0.app',
  icons: {
    icon: [
      {
        url: '/icon-light-32x32.png',
        media: '(prefers-color-scheme: light)',
      },
      {
        url: '/icon-dark-32x32.png',
        media: '(prefers-color-scheme: dark)',
      },
      {
        url: '/icon.svg',
        type: 'image/svg+xml',
      },
    ],
    apple: '/apple-icon.png',
  },
}

export const viewport: Viewport = {
  colorScheme: 'dark',
  themeColor: [
    { media: '(prefers-color-scheme: light)', color: '#0a0a0a' },
    { media: '(prefers-color-scheme: dark)', color: '#030303' },
  ],
}

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode
}>) {
  return (
    <html lang="en" style={{ backgroundColor: 'var(--bg-deep)', color: 'var(--fg-primary)' }}>
      <body className="antialiased" style={{ backgroundColor: 'var(--bg-base)', color: 'var(--fg-secondary)' }}>
        {children}
        {process.env.NODE_ENV === 'production' && <Analytics />}
      </body>
    </html>
  )
}