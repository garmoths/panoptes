import { useState, type FormEvent } from 'react'
import { errorMessage } from '../lib/api'
import { Link, useNavigate } from 'react-router-dom'
import { motion, AnimatePresence } from 'framer-motion'
import { theme } from '../theme'
import { ShieldCheck } from 'lucide-react'
import { authAPI } from '../lib/endpoints'
import useAuthStore from '../stores/authStore'

export default function LoginPage() {
  const nav = useNavigate()
  const setAuth = useAuthStore(s => s.setAuth)
  const [mode, setMode] = useState('login') // login | register
  const [email, setEmail] = useState('')
  const [apiKey, setApiKey] = useState('')
  const [fullName, setFullName] = useState('')
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')
  const [busy, setBusy] = useState(false)

  const handleRegister = async (e: FormEvent) => {
    e.preventDefault()
    setError('')
    setSuccess('')
    setBusy(true)
    try {
      const res = await authAPI.register(email, fullName)
      const data = res.data
      if (data.api_key) {
        setSuccess(`API key oluşturuldu: ${data.api_key} — Bu anahtarı kaydedin!`)
        setApiKey(data.api_key)
        setMode('login')
      }
    } catch (err) {
      setError(errorMessage(err, 'Kayıt sırasında hata oluştu.'))
    } finally {
      setBusy(false)
    }
  }

  const handleLogin = async (e: FormEvent) => {
    e.preventDefault()
    setError('')
    setBusy(true)
    try {
      const res = await authAPI.login(email, apiKey)
      const data = res.data
      setAuth({
        role: data.role,
        email: data.email || email,
        fullName: '',
      })
      setApiKey('')
      nav('/dashboard')
    } catch (err) {
      setError(errorMessage(err, 'Giriş sırasında hata oluştu.'))
      setBusy(false)
    }
  }

  return (
    <div style={{
      minHeight: 'calc(100vh - 120px)',
      display: 'flex', alignItems: 'center', justifyContent: 'center',
      padding: 24,
    }}>
      <motion.div
        initial={{ opacity: 0 }}
        animate={{ opacity: 1 }}
        transition={{ duration: 0.2 }}
        className="panel"
        style={{
          width: '100%', maxWidth: 400,
          borderRadius: theme.radius.lg,
          padding: 28,
        }}
      >
        <ShieldCheck size={22} color={theme.textMuted} style={{ display: 'block', margin: '0 auto 14px' }} />
        <h1 style={{ fontSize: 20, fontWeight: 600, color: theme.text, margin: '0 0 6px', textAlign: 'center' }}>
          AegisNexus
        </h1>
        <p style={{ color: theme.textMuted, fontSize: 13, margin: '0 0 24px', textAlign: 'center' }}>
          Phishing keşif ve analiz platformu
        </p>

        {/* Mode toggle */}
        <div style={{
          display: 'flex', marginBottom: 24,
          background: theme.bg, border: `1px solid ${theme.border}`, borderRadius: theme.radius.sm,
          padding: 3,
        }}>
          {['login', 'register'].map(m => (
            <button
              key={m}
              type="button"
              onClick={() => { setMode(m); setError(''); setSuccess('') }}
              style={{
                flex: 1, padding: '8px 0', position: 'relative',
                background: 'transparent',
                color: mode === m ? theme.text : theme.textMuted,
                border: 'none', borderRadius: theme.radius.sm,
                fontWeight: 600, fontSize: 13, cursor: 'pointer',
                transition: 'color 0.2s',
              }}
            >
              {mode === m && <motion.span layoutId="login-mode-pill" transition={{ duration: 0.18, ease: theme.ease.out }} style={{ position: 'absolute', inset: 0, background: theme.surface2, border: `1px solid ${theme.border}`, borderRadius: 6 }} />}
              <span style={{ position: 'relative' }}>{m === 'login' ? 'Giriş' : 'Kayıt'}</span>
            </button>
          ))}
        </div>

        <AnimatePresence initial={false}>
        {error && (
          <motion.div key="err" role="alert" initial={{ opacity: 0, height: 0 }} animate={{ opacity: 1, height: 'auto' }} exit={{ opacity: 0, height: 0 }} style={{ overflow: 'hidden' }}><div style={{
            padding: 12, marginBottom: 16,
            background: `${theme.danger}12`, border: `1px solid ${theme.danger}30`,
            borderRadius: theme.radius.sm, color: theme.danger, fontSize: 13,
          }}>{error}</div></motion.div>
        )}

        {success && (
          <motion.div key="ok" role="status" initial={{ opacity: 0, height: 0 }} animate={{ opacity: 1, height: 'auto' }} exit={{ opacity: 0, height: 0 }} style={{ overflow: 'hidden' }}><div style={{
            padding: 12, marginBottom: 16,
            background: `${theme.success}12`, border: `1px solid ${theme.success}30`,
            borderRadius: theme.radius.sm, color: theme.success, fontSize: 13,
            wordBreak: 'break-all',
          }}>{success}</div></motion.div>
        )}
        </AnimatePresence>

        {mode === 'register' ? (
          <form onSubmit={handleRegister}>
            <label style={{ display: 'block', marginBottom: 16 }}>
              <span style={{ color: theme.textMuted, fontSize: 12, fontWeight: 500 }}>Email</span>
              <input
                type="email" value={email} onChange={e => setEmail(e.target.value)} required
                placeholder="ornek@email.com"
                style={{
                  width: '100%', padding: '10px 14px', marginTop: 6,
                  background: '#09090b', border: `1px solid ${theme.border}`,
                  borderRadius: theme.radius.sm, color: theme.text, fontSize: 14, outline: 'none',
                }}
              />
            </label>
            <label style={{ display: 'block', marginBottom: 20 }}>
              <span style={{ color: theme.textMuted, fontSize: 12, fontWeight: 500 }}>Ad Soyad</span>
              <input
                type="text" value={fullName} onChange={e => setFullName(e.target.value)}
                placeholder="Ad Soyad"
                style={{
                  width: '100%', padding: '10px 14px', marginTop: 6,
                  background: '#09090b', border: `1px solid ${theme.border}`,
                  borderRadius: theme.radius.sm, color: theme.text, fontSize: 14, outline: 'none',
                }}
              />
            </label>
            <button type="submit" disabled={busy} className="press" style={{
              width: '100%', padding: '12px',
              background: theme.gradientPrimary, color: theme.bgDeep,
              fontWeight: 700, border: 'none', borderRadius: theme.radius.sm,
              cursor: 'pointer', fontSize: 14,
            }}>
              {busy ? 'Kaydediliyor…' : 'Kayıt Ol & API Key Al'}
            </button>
          </form>
        ) : (
          <form onSubmit={handleLogin}>
            <label style={{ display: 'block', marginBottom: 16 }}>
              <span style={{ color: theme.textMuted, fontSize: 12, fontWeight: 500 }}>Email</span>
              <input
                type="email" value={email} onChange={e => setEmail(e.target.value)} required
                placeholder="ornek@email.com"
                style={{
                  width: '100%', padding: '10px 14px', marginTop: 6,
                  background: '#09090b', border: `1px solid ${theme.border}`,
                  borderRadius: theme.radius.sm, color: theme.text, fontSize: 14, outline: 'none',
                }}
              />
            </label>
            <label style={{ display: 'block', marginBottom: 20 }}>
              <span style={{ color: theme.textMuted, fontSize: 12, fontWeight: 500 }}>API Key</span>
              <input
                type="password" value={apiKey} onChange={e => setApiKey(e.target.value)} required
                placeholder="aeg_..."
                style={{
                  width: '100%', padding: '10px 14px', marginTop: 6,
                  background: '#09090b', border: `1px solid ${theme.border}`,
                  borderRadius: theme.radius.sm, color: theme.text, fontSize: 14, outline: 'none',
                  fontFamily: 'monospace',
                }}
              />
            </label>
            <button type="submit" disabled={busy} className="press" style={{
              width: '100%', padding: '12px',
              background: theme.gradientPrimary, color: theme.bgDeep,
              fontWeight: 700, border: 'none', borderRadius: theme.radius.sm,
              cursor: 'pointer', fontSize: 14,
            }}>
              {busy ? 'Giriş yapılıyor…' : 'Giriş Yap'}
            </button>
          </form>
        )}
        <p style={{marginTop:22,textAlign:'center',fontSize:13}}><Link to="/recovery" style={{color:theme.textMuted,textDecoration:'underline',textUnderlineOffset:3}}>Anahtarımı kaybettim →</Link></p>
      </motion.div>
    </div>
  )
}
