'use client'

import React, { useState } from 'react'
import Dashboard from '@/components/Dashboard'
import Settings from '@/components/Settings'
import ThreatHunting from '@/components/ThreatHunting'
import Hardening from '@/components/Hardening'
import HeroCanvas from '@/components/HeroCanvas'

type View = 'dashboard' | 'settings' | 'hunting' | 'hardening'

const navItems: { id: View; label: string; icon: string }[] = [
  { id: 'dashboard', label: 'Dashboard', icon: '📊' },
  { id: 'hunting', label: 'Threat Hunting', icon: '🔍' },
  { id: 'settings', label: 'Settings', icon: '⚙️' },
  { id: 'hardening', label: 'Hardening', icon: '🛡️' }
]

export default function Page() {
  const [activeView, setActiveView] = useState<View>('dashboard')

  const renderContent = () => {
    switch (activeView) {
      case 'dashboard': return <Dashboard />
      case 'settings': return <Settings />
      case 'hunting': return <ThreatHunting />
      case 'hardening': return <Hardening />
    }
  }

  return (
    <div style={{ 
      backgroundColor: 'var(--bg-base)', 
      color: 'var(--fg-secondary)', 
      minHeight: '100vh',
      position: 'relative'
    }}>
      <HeroCanvas />
      
      {/* Sidebar */}
      <aside style={{
        position: 'fixed',
        top: 0,
        left: 0,
        width: '260px',
        height: '100vh',
        backgroundColor: 'var(--bg-elevated)',
        borderRight: '1px solid var(--border-visible)',
        display: 'flex',
        flexDirection: 'column',
        zIndex: 10,
        backdropFilter: 'blur(20px)',
        backgroundColor: 'rgba(17, 17, 17, 0.95)'
      }}>
        <div style={{ padding: '24px', borderBottom: '1px solid var(--border-visible)' }}>
          <h1 style={{ 
            fontSize: '20px', 
            fontWeight: 'bold', 
            color: 'var(--fg-primary)', 
            margin: 0,
            letterSpacing: '-0.5px'
          }}>
            KRYPTON
          </h1>
          <p style={{ color: 'var(--fg-muted)', margin: '4px 0 0 0', fontSize: '11px', textTransform: 'uppercase', letterSpacing: '2px' }}>
            Defense System
          </p>
        </div>

        <nav style={{ flex: 1, padding: '16px', display: 'flex', flexDirection: 'column', gap: '4px' }}>
          {navItems.map(item => (
            <button
              key={item.id}
              onClick={() => setActiveView(item.id)}
              style={{
                padding: '12px 16px',
                backgroundColor: activeView === item.id ? 'rgba(0, 255, 234, 0.1)' : 'transparent',
                border: activeView === item.id ? '1px solid var(--accent-cyan)' : '1px solid transparent',
                borderRadius: '8px',
                color: activeView === item.id ? 'var(--accent-cyan)' : 'var(--fg-secondary)',
                fontSize: '13px',
                fontWeight: activeView === item.id ? '600' : '500',
                cursor: 'pointer',
                display: 'flex',
                alignItems: 'center',
                gap: '12px',
                transition: 'all 0.2s ease',
                textAlign: 'left',
                width: '100%',
                boxShadow: activeView === item.id ? '0 0 20px rgba(0, 255, 234, 0.1)' : 'none'
              }}
              onMouseEnter={(e) => {
                if (activeView !== item.id) {
                  (e.currentTarget as HTMLButtonElement).style.backgroundColor = 'var(--bg-hover)'
                  ;(e.currentTarget as HTMLButtonElement).style.borderColor = 'var(--border-visible)'
                }
              }}
              onMouseLeave={(e) => {
                if (activeView !== item.id) {
                  (e.currentTarget as HTMLButtonElement).style.backgroundColor = 'transparent'
                  ;(e.currentTarget as HTMLButtonElement).style.borderColor = 'transparent'
                }
              }}
            >
              <span style={{ fontSize: '16px' }}>{item.icon}</span>
              {item.label}
            </button>
          ))}
        </nav>

        <div style={{ 
          padding: '16px', 
          borderTop: '1px solid var(--border-visible)',
          backgroundColor: 'rgba(0, 255, 136, 0.05)',
          borderRadius: '8px',
          margin: '16px'
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', color: 'var(--accent-green)', fontSize: '12px', fontWeight: '600' }}>
            <span style={{ 
              width: '8px', 
              height: '8px', 
              backgroundColor: 'var(--accent-green)', 
              borderRadius: '50%',
              animation: 'pulse 2s infinite'
            }} />
            Active Protection
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <main style={{ 
        marginLeft: '260px', 
        minHeight: '100vh',
        position: 'relative',
        zIndex: 2
      }}>
        <div style={{ padding: '32px', maxWidth: 'calc(100vw - 260px)' }}>
          {renderContent()}
        </div>
      </main>

      <style>{`
        @keyframes pulse {
          0%, 100% { opacity: 1; box-shadow: 0 0 8px var(--accent-green); }
          50% { opacity: 0.5; box-shadow: 0 0 20px var(--accent-green); }
        }
      `}</style>
    </div>
  )
}