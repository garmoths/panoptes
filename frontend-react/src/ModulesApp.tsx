import { lazy, Suspense, useEffect, useState, type ComponentType, type LazyExoticComponent } from 'react'
import { motion, AnimatePresence } from 'framer-motion'
import { Link, Navigate, useLocation, useNavigate, useParams } from 'react-router-dom'
import { Menu, X, Activity, ScanLine, FileSearch, Crosshair, ArrowUpRight, type LucideIcon } from 'lucide-react'
import logo from './assets/logo.png'
import useEventBus from './stores/eventBus'
import LiveEventsPanel from './components/LiveEventsPanel'
import { Button } from './components/ui/button'
import { Badge } from './components/ui/badge'
import { Skeleton } from './components/ui/skeleton'
import { cn } from './lib/utils'

const EASE: [number, number, number, number] = [0.16, 1, 0.3, 1]

/** Props every module screen accepts from the shell (unused ones are ignored). */
export interface ModuleScreenProps {
  initialUrl?: string
  initialIocQuery?: string
  initialProfile?: unknown
  onNavigate?: (module: string, value?: string, profile?: unknown) => void
}

type ModuleId = 'phishing' | 'analiz' | 'ioc'
interface ModuleEntry {
  label: string
  code: string
  Icon: LucideIcon
  description: string
  Component: LazyExoticComponent<ComponentType<ModuleScreenProps>>
}

// Modül başlıkları ve açıklamaları tek yerde; her modül aynı başlık şablonuyla açılır.
const entries: Record<ModuleId, ModuleEntry> = {
  phishing: {label:'Phishing Tarayıcı', code:'PHISH', Icon:ScanLine, description:'Bir URL’yi tarayın; tehdit istihbaratı, ekran görüntüsü ve güvenilirlik puanını görün.', Component:lazy(()=>import('./modules/phishing'))},
  analiz: {label:'İçerik Analizi', code:'INTEL', Icon:FileSearch, description:'URL, SMS veya e-posta içeriğini yapıştırın; kararı ve gerekçesini görün.', Component:lazy(()=>import('./pages/AnalyzePage'))},
  ioc: {label:'IOC / Tuzak', code:'IOC', Icon:Crosshair, description:'Zararlı IP, alan adı ve URL göstergelerini sorgulayın.', Component:lazy(()=>import('./modules/ioc'))},
}
const aliases: Record<string, ModuleId> = {'phishing-detector':'phishing',honeypot:'ioc',sms:'analiz','ai-analyzer':'analiz'}
const isModule = (id: string): id is ModuleId => Object.hasOwn(entries, id)

function ModuleNav({ module, counts, onPick, layoutGroup = 'desktop' }: { module: string; counts: Record<string, number>; onPick?: () => void; layoutGroup?: string }) {
  return (
    <nav aria-label="Güvenlik modülleri" className="flex flex-col gap-0.5">
      <p className="section-label mb-1.5 px-2.5">Modüller</p>
      {Object.entries(entries).map(([id, item]) => {
        const active = id === module
        const n = counts[id] || 0
        return (
          <Link
            key={id}
            to={'/modules/' + id}
            aria-current={active ? 'page' : undefined}
            onClick={onPick}
            className={cn(
              'press relative flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm transition-colors',
              active ? 'text-foreground' : 'text-muted-foreground hover:bg-muted/60 hover:text-foreground',
            )}
          >
            {active && (
              <motion.span layoutId={'module-nav-pill-' + layoutGroup} className="absolute inset-0 rounded-lg bg-muted"
                transition={{ duration: 0.18, ease: EASE }} />
            )}
            <item.Icon className="relative size-4 shrink-0" />
            <span className="relative min-w-0 flex-1 truncate font-medium">{item.label}</span>
            {n > 0 && <span className="relative shrink-0 text-xs tabular-nums text-muted-foreground">{n}</span>}
          </Link>
        )
      })}
    </nav>
  )
}

export default function ModulesApp() {
  const {module='phishing'}=useParams()
  const nav=useNavigate()
  const location=useLocation()
  const [menuOpen,setMenuOpen]=useState(false)
  const [eventsOpen,setEventsOpen]=useState(false)
  useEffect(()=>{
    const onKey=(e: KeyboardEvent)=>{if(e.key==='Escape'){setMenuOpen(false);setEventsOpen(false)}}
    window.addEventListener('keydown',onKey)
    return ()=>window.removeEventListener('keydown',onKey)
  },[])
  const events=useEventBus(s=>s.events)
  const counts=events.reduce<Record<string, number>>((acc,e)=>{acc[e.module]=(acc[e.module]||0)+1;return acc},{})
  const entry=isModule(module)?entries[module]:null
  if (!entry) return <Navigate to={'/modules/'+(aliases[module]??'phishing')} replace />
  const Module=entry.Component
  const go=(target: string,value='',profile: unknown=null)=>{
    nav('/modules/'+(aliases[target]||target),{state:{value,profile}})
    window.scrollTo({top:0,behavior:'instant'})
  }
  const jump=(target: string)=>{ const t=aliases[target]||target; if(isModule(t)){go(t)}; setEventsOpen(false) }

  return <div className="flex min-h-screen flex-col text-foreground">
    <header className="sticky top-0 z-40 border-b border-border bg-background/90 backdrop-blur">
      <div className="mx-auto flex w-full max-w-[1600px] items-center gap-3 px-4 py-3 md:px-6">
        <Button variant="ghost" size="icon" className="lg:hidden" aria-label="Modül menüsü" aria-expanded={menuOpen} onClick={()=>setMenuOpen(v=>!v)}>{menuOpen?<X/>:<Menu/>}</Button>
        <Link to="/" className="flex items-center gap-2 text-foreground no-underline">
          <img src={logo} alt="" width="22" height="22" style={{ filter:"grayscale(1) brightness(1.4)" }}/>
          <span className="text-[15px] font-semibold tracking-tight">AegisNexus</span>
        </Link>
        <nav className="ml-auto hidden items-center gap-1 sm:flex">
          <Link to="/dashboard" className="press rounded-lg px-3 py-1.5 text-sm text-muted-foreground transition-colors hover:bg-muted hover:text-foreground">Hesabım</Link>
          <Link to="/analyze" className="press inline-flex items-center gap-1 rounded-lg border border-border px-3 py-1.5 text-sm text-foreground transition-colors hover:bg-muted">Tek Analiz <ArrowUpRight className="size-3.5 text-muted-foreground"/></Link>
        </nav>
        <Button variant="outline" size="sm" className="lg:hidden" onClick={()=>setEventsOpen(v=>!v)}>
          <Activity className="size-4"/> Olaylar {events.length>0 && <Badge variant="muted">{events.length}</Badge>}
        </Button>
      </div>
    </header>

    <AnimatePresence initial={false}>
      {menuOpen && (
        <motion.div key="mobile-menu" initial={{height:0,opacity:0}} animate={{height:'auto',opacity:1}} exit={{height:0,opacity:0}}
          transition={{duration:0.25,ease:EASE}} className="overflow-hidden border-b border-border bg-card lg:hidden">
          <div className="p-3"><ModuleNav module={module} counts={counts} layoutGroup="mobile" onPick={()=>setMenuOpen(false)}/></div>
        </motion.div>
      )}
    </AnimatePresence>

    <div className="mx-auto grid w-full max-w-[1600px] flex-1 grid-cols-1 gap-8 p-4 md:p-6 lg:grid-cols-[208px_minmax(0,1fr)_320px]">
      <aside className="hidden lg:block">
        <div className="sticky top-[80px]">
          <ModuleNav module={module} counts={counts}/>
        </div>
      </aside>

      <main className="min-w-0">
        <div className="mb-6 border-b border-border pb-5">
          <h1 className="text-2xl font-semibold tracking-tight">{entry.label}</h1>
          <p className="mt-1.5 max-w-2xl text-sm leading-relaxed text-muted-foreground">{entry.description}</p>
        </div>
        <Suspense fallback={<div role="status" aria-label="Modül yükleniyor" className="flex flex-col gap-4"><Skeleton className="h-16 w-full"/><div className="grid grid-cols-2 gap-3 sm:grid-cols-4"><Skeleton className="h-24"/><Skeleton className="h-24"/><Skeleton className="h-24"/><Skeleton className="h-24"/></div><Skeleton className="h-56 w-full"/></div>}>
          <Module key={module+location.key} initialUrl={location.state?.value||''} initialIocQuery={location.state?.value||''}
            initialProfile={location.state?.profile||null} onNavigate={go} />
        </Suspense>
      </main>

      <aside className="hidden lg:block">
        <div className="sticky top-[80px] h-[calc(100vh-104px)]">
          <LiveEventsPanel onJump={jump}/>
        </div>
      </aside>
    </div>

    <AnimatePresence>
      {eventsOpen && (
        <div key="events-drawer" className="fixed inset-0 z-50 lg:hidden" role="dialog" aria-label="Canlı olaylar">
          <motion.button type="button" aria-label="Olayları kapat" className="absolute inset-0 cursor-default bg-black/70" onClick={()=>setEventsOpen(false)}
            initial={{opacity:0}} animate={{opacity:1}} exit={{opacity:0}} transition={{duration:0.2}}/>
          <motion.div className="absolute inset-y-0 right-0 w-[min(92vw,360px)] p-3"
            initial={{x:'100%'}} animate={{x:0}} exit={{x:'100%'}} transition={{type:'spring',stiffness:420,damping:42}}>
            <LiveEventsPanel className="h-full" onJump={jump}/>
          </motion.div>
        </div>
      )}
    </AnimatePresence>

    <footer className="border-t border-border">
      <div className="mx-auto flex w-full max-w-[1600px] flex-wrap items-center justify-between gap-3 px-4 py-5 text-sm text-muted-foreground md:px-6">
        <span className="text-xs">AegisNexus · açık kaynak</span>
        <span className="flex items-center gap-5">
          <Link to="/" className="transition-colors hover:text-foreground">Ana Sayfa</Link>
          <a href="/docs" className="transition-colors hover:text-foreground">API belgeleri</a>
        </span>
      </div>
    </footer>
  </div>
}
