import { useEffect, useRef } from 'react'
import { isMail } from './lib/file'

/** The picked file, shown as itself: a picture stays a picture. What is read from it happens behind the scenes. */
export default function Attachment({ file, onRemove }: { file: Blob; onRemove?: () => void }) {
  const img = useRef<HTMLImageElement>(null)
  useEffect(() => {
    if (!img.current) return
    const url = URL.createObjectURL(file)
    img.current.src = url
    return () => URL.revokeObjectURL(url)
  }, [file])

  return (
    <div className="attachment">
      {isMail(file) ? <span className="file">{file instanceof File ? file.name : 'E-posta dosyası'}</span> : <img ref={img} alt="Kontrol edilecek görsel" />}
      {onRemove && (
        <button type="button" className="remove" onClick={onRemove} aria-label="Dosyayı kaldır">
          <svg viewBox="0 0 16 16" aria-hidden="true"><path d="M4 4l8 8M12 4l-8 8" /></svg>
        </button>
      )}
    </div>
  )
}
