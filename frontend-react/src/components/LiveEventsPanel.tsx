import { motion, AnimatePresence } from 'framer-motion'
import { Trash2, Radio } from 'lucide-react'
import useEventBus, { type BusEvent, type Severity } from '@/stores/eventBus'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { cn } from '@/lib/utils'

const moduleMeta: Record<string, { label: string; short: string }> = {
  phishing: { label: 'Phishing', short: 'PH' },
  analiz: { label: 'İçerik Analizi', short: 'AN' },
  ioc: { label: 'IOC / Tuzak', short: 'IOC' },
  system: { label: 'Sistem', short: 'SYS' },
}

const severityVariant: Record<Severity, 'destructive' | 'warning' | 'default' | 'muted'> = { critical: 'destructive', high: 'destructive', medium: 'warning', low: 'muted', info: 'muted' }
const severityDot: Record<Severity, string> = { critical: 'bg-destructive', high: 'bg-destructive', medium: 'bg-[color:var(--warning)]', low: 'bg-[color:var(--muted-foreground)]', info: 'bg-muted-foreground' }

function clock(ts: number) {
  return new Date(ts).toLocaleTimeString('tr-TR', { hour: '2-digit', minute: '2-digit', second: '2-digit' })
}

export default function LiveEventsPanel({ className, onJump }: { className?: string; onJump?: (module: string, event: BusEvent) => void }) {
  const events = useEventBus(s => s.events)
  const clear = useEventBus(s => s.clear)
  const highCount = events.filter(e => e.severity === 'high' || e.severity === 'critical').length

  return (
    <aside className={cn('panel flex h-full flex-col overflow-hidden', className)}>
      <div className="flex items-center justify-between gap-2 border-b border-border px-4 py-3">
        <div className="flex min-w-0 items-center gap-2.5">
          <span className={cn('status-dot', highCount > 0 ? 'is-danger' : 'is-live')} />
          <div className="min-w-0">
            <h2 className="text-sm font-semibold leading-none">Canlı Olaylar</h2>
            <p className="mt-1 text-xs tabular-nums text-muted-foreground">{events.length} kayıt{highCount > 0 ? ` · ${highCount} yüksek` : ''}</p>
          </div>
        </div>
        {events.length > 0 && (
          <Button variant="ghost" size="icon" className="size-8 text-muted-foreground" onClick={clear} title="Temizle" aria-label="Olayları temizle">
            <Trash2 className="size-4" />
          </Button>
        )}
      </div>

      <div className="min-h-0 flex-1 overflow-y-auto p-2">
        {events.length === 0 ? (
          <div className="flex h-full flex-col items-center justify-center gap-3 px-4 py-10 text-center text-muted-foreground">
            <Radio className="size-5" />
            <p className="text-sm font-medium text-foreground">Henüz olay yok</p>
            <p className="max-w-[240px] text-xs leading-relaxed">Bir modülü çalıştırın; bulgular burada listelenir ve diğer modüllere iletilir.</p>
          </div>
        ) : (
          <ul className="flex flex-col gap-1.5">
            <AnimatePresence initial={false}>
            {events.map(e => {
              const meta = moduleMeta[e.module] || moduleMeta.system
              return (
                <motion.li key={e.id} layout="position"
                  initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}
                  transition={{ duration: 0.15 }}>
                  <button
                    type="button"
                    onClick={() => onJump?.(e.module, e)}
                    className="group relative w-full overflow-hidden rounded-lg p-2.5 text-left transition-colors hover:bg-muted/60"
                  >
                    <div className="flex items-center gap-2">
                      <span className={cn('size-2 shrink-0 rounded-full', severityDot[e.severity] || severityDot.info)} />
                      <Badge variant={severityVariant[e.severity] || 'muted'} className="px-1.5 py-0 text-[10px]">{meta.short}</Badge>
                      <span className="truncate text-xs font-medium text-foreground">{e.title}</span>
                      <span className="ml-auto shrink-0 font-mono text-[10px] text-muted-foreground">{clock(e.ts)}</span>
                    </div>
                    {e.detail && <p className="mt-1 line-clamp-2 pl-4 text-[11px] text-muted-foreground">{e.detail}</p>}
                  </button>
                </motion.li>
              )
            })}
            </AnimatePresence>
          </ul>
        )}
      </div>
    </aside>
  )
}
